"""Telemetry sources feeding the Level 1 fleet.

A source returns an ``Observation`` per collection cycle: metric samples,
service states, configuration snapshots, open ports and discrete events.
Sources included:

* ``HostTelemetrySource``  - real measurements of the local machine using only
  the standard library (disk usage, load average, TCP/HTTP health probes,
  configuration file fingerprints).
* ``JsonlTelemetrySource`` - replays/ingests observations written by any
  external agent (Prometheus exporter bridge, Fluent Bit, custom scripts).
* ``aips.sim.environment.SimulatedInfrastructure`` - the simulator.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import shutil
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import __version__

MAX_READ = 16 * 1024 * 1024         # per file and cycle; the rest is read in the next cycles


@dataclass
class MetricSample:
    asset_id: str
    metric: str
    value: float
    ts: float


@dataclass
class Observation:
    ts: float
    metrics: list[MetricSample] = field(default_factory=list)
    service_up: dict[str, bool] = field(default_factory=dict)
    configs: dict[str, dict[str, Any]] = field(default_factory=dict)
    open_ports: dict[str, list[int]] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)

    def metric(self, asset_id: str, name: str) -> float | None:
        for m in self.metrics:
            if m.asset_id == asset_id and m.metric == name:
                return m.value
        return None

    def merge(self, other: "Observation") -> "Observation":
        self.metrics.extend(other.metrics)
        self.service_up.update(other.service_up)
        self.configs.update(other.configs)
        self.open_ports.update(other.open_ports)
        self.events.extend(other.events)
        return self


class TelemetrySource:
    name = "source"

    def collect(self, now: float) -> Observation:  # pragma: no cover - interface
        raise NotImplementedError


class HostTelemetrySource(TelemetrySource):
    """Real, dependency-free measurements of the host AIPS runs on.

    ``probes`` maps an asset id to a probe definition::

        {"type": "tcp", "host": "127.0.0.1", "port": 5432}
        {"type": "http", "url": "http://127.0.0.1:8080/healthz", "expect": 200}

    ``config_files`` maps an asset id to a list of files whose content hashes
    form the asset's configuration snapshot (used for drift detection).
    """

    name = "host"

    def __init__(self, asset_id: str, disk_paths: list[str] | None = None,
                 probes: dict[str, dict[str, Any]] | None = None,
                 config_files: dict[str, list[str]] | None = None, timeout: float = 2.0,
                 listening_ports: bool = False):
        self.asset_id = asset_id
        self.disk_paths = disk_paths or [os.path.abspath(os.sep)]
        self.probes = probes or {}
        self.config_files = config_files or {}
        self.timeout = timeout
        self.listening_ports = listening_ports

    @staticmethod
    def parse_netstat(text: str) -> list[int]:
        """Extract listening TCP ports from ``netstat -an`` output (Windows, Linux and macOS formats)."""
        ports: set[int] = set()
        for line in text.splitlines():
            parts = line.split()
            if len(parts) < 4 or not parts[0].lower().startswith("tcp"):
                continue
            if not any(p.upper() in ("LISTEN", "LISTENING") for p in parts):
                continue
            local = parts[1] if parts[0].upper() == "TCP" and len(parts) == 4 else parts[3]
            port = local.rsplit(":", 1)[-1].rsplit(".", 1)[-1]
            if port.isdigit():
                ports.add(int(port))
        return sorted(ports)

    def _ports(self) -> list[int] | None:
        import subprocess
        try:
            cp = subprocess.run(["netstat", "-an"], capture_output=True, text=True, errors="replace", timeout=10,
                                check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return self.parse_netstat(cp.stdout) if cp.returncode == 0 else None

    def _probe(self, spec: dict[str, Any]) -> tuple[bool, float]:
        import time
        t0 = time.perf_counter()
        try:
            if spec["type"] == "tcp":
                with socket.create_connection((spec["host"], int(spec["port"])), timeout=self.timeout):
                    pass
                ok = True
            elif spec["type"] == "http":
                if not str(spec["url"]).startswith(("http://", "https://")):
                    raise ValueError("probe URL must be http:// or https://")
                req = urllib.request.Request(spec["url"], headers={"User-Agent": f"aips-probe/{__version__}"})
                try:
                    with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - operator configured
                        code = resp.status
                except urllib.error.HTTPError as exc:       # a 401 or 503 is an answer, and may be the expected one
                    code = exc.code
                    exc.close()
                ok = code == int(spec.get("expect", 200))
            else:
                ok = False
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
            ok = False
        return ok, (time.perf_counter() - t0) * 1000.0

    def collect(self, now: float) -> Observation:
        obs = Observation(ts=now)
        for p in self.disk_paths:
            try:
                du = shutil.disk_usage(p)
                if du.total:
                    obs.metrics.append(MetricSample(self.asset_id, "disk_used_pct", 100.0 * du.used / du.total, now))
            except OSError:
                pass
        if hasattr(os, "getloadavg"):
            try:
                l1, _, _ = os.getloadavg()
                obs.metrics.append(MetricSample(self.asset_id, "load1_per_cpu", l1 / (os.cpu_count() or 1), now))
            except OSError:
                pass
        for asset_id, spec in self.probes.items():
            ok, ms = self._probe(spec)
            obs.service_up[asset_id] = ok
            obs.metrics.append(MetricSample(asset_id, "probe_latency_ms", ms, now))
        for asset_id, files in self.config_files.items():
            snap: dict[str, Any] = {}
            for f in files:
                try:
                    snap[f] = hashlib.sha256(Path(f).read_bytes()).hexdigest()
                except OSError:
                    snap[f] = None
            obs.configs[asset_id] = snap
        if self.listening_ports:
            ports = self._ports()
            if ports is not None:
                obs.open_ports[self.asset_id] = ports
        return obs


class JsonlTelemetrySource(TelemetrySource):
    """Tails a JSON-lines file. Each line is one of::

        {"type": "metric", "asset": "api", "metric": "error_rate", "value": 0.02}
        {"type": "service", "asset": "api", "up": true}
        {"type": "config", "asset": "api", "config": {...}}
        {"type": "ports", "asset": "api", "ports": [443]}
        {"type": "event", ...}
    """

    name = "jsonl"

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._offset = 0
        self._inode: int | None = None
        self.skipped = 0

    def collect(self, now: float) -> Observation:
        obs = Observation(ts=now)
        if not self.path.exists():
            return obs
        with self.path.open("rb") as fh:
            st = os.fstat(fh.fileno())
            if st.st_size < self._offset or (self._inode is not None and st.st_ino != self._inode):
                self._offset = 0                          # truncated or rotated: start on the new file
            self._inode = st.st_ino
            fh.seek(self._offset)
            data = fh.read(MAX_READ)
        complete = data.rfind(b"\n") + 1
        tail = data[complete:]
        if tail and (len(data) == MAX_READ and not complete or self._is_record(tail)):
            complete = len(data)                          # a whole last line without a newline, or an endless one
        # otherwise the writer is still in the middle of that line: read it next time
        self._offset += complete
        for raw in data[:complete].splitlines():
            if not raw.strip():
                continue
            try:
                self._add(obs, json.loads(raw.decode("utf-8", "replace").lstrip("\ufeff")), now)
            except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
                self.skipped += 1                         # one bad line must not lose the others
        return obs

    @staticmethod
    def _is_record(raw: bytes) -> bool:
        try:
            return isinstance(json.loads(raw), dict)
        except (ValueError, RecursionError):
            return False

    @staticmethod
    def _add(obs: Observation, rec: dict[str, Any], now: float) -> None:
        t = rec.get("type")
        ts = float(rec.get("ts", now))
        if t == "metric":
            obs.metrics.append(MetricSample(rec["asset"], rec["metric"], float(rec["value"]), ts))
        elif t == "service":
            obs.service_up[rec["asset"]] = bool(rec["up"])
        elif t == "config":
            obs.configs[rec["asset"]] = dict(rec["config"])
        elif t == "ports":
            obs.open_ports[rec["asset"]] = [int(p) for p in rec["ports"]]
        else:
            obs.events.append(rec)
