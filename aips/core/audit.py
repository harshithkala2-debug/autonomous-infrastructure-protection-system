"""Tamper-evident audit ledger.

Every decision, action, approval, freeze and appeal is appended as a record
whose hash covers the previous record's hash (a hash chain). With an HMAC key
configured, an attacker who can write the file still cannot forge a valid
chain without the key. ``verify`` reports the first broken record.

A chain alone can't show that records were cut off the *end*. So every append also updates a small head file
(``audit.jsonl.head``: the last sequence number and hash, HMAC-signed). ``verify`` then also catches a log that was
truncated or emptied. For protection against an attacker who also holds the key or an old copy of the head,
ship records or heads off the machine (SIEM, WORM storage, the AIPS web hub).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from .clock import Clock, SystemClock
from .models import to_jsonable

GENESIS = "0" * 64


@dataclass
class AuditRecord:
    seq: int
    ts: float
    actor: str
    event: str
    payload: dict[str, Any]
    prev: str
    hash: str

    def body(self) -> dict[str, Any]:
        return {"seq": self.seq, "ts": self.ts, "actor": self.actor, "event": self.event,
                "payload": self.payload, "prev": self.prev}


class AuditLedger:
    def __init__(self, path: str | os.PathLike | None = None, key: bytes | None = None,
                 clock: Clock | None = None, anchor: bool = True):
        self.path = Path(path) if path else None
        self.key = key
        self.clock = clock or SystemClock()
        self._lock = threading.Lock()
        self._records: list[AuditRecord] = []
        self.load_errors: list[str] = []
        self.recovered_torn = False
        self.anchor_created = False
        if self.path and self.path.exists():
            self._records = list(self._load())
        if anchor and self._records and self.head_path is not None and not self.head_path.exists():
            # a log from before head anchors existed (or one whose anchor was deleted): anchor it now, and say so
            self.anchor_created = True
            self.append("audit", "audit.anchor_created",
                         {"records": len(self._records), "note": "no head anchor was found at start-up"})

    # -- hashing -------------------------------------------------------------
    def _digest(self, body: dict[str, Any]) -> str:
        raw = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()
        if self.key:
            return hmac.new(self.key, raw, hashlib.sha256).hexdigest()
        return hashlib.sha256(raw).hexdigest()

    # -- persistence ---------------------------------------------------------
    def _load(self) -> Iterator[AuditRecord]:
        assert self.path is not None
        raw = self.path.read_bytes()
        if raw and not raw.endswith(b"\n"):
            # the last write never finished (crash or power loss): keep the fragment aside for forensics and cut
            # it off, so the next record starts on a clean line. Complete records are untouched.
            cut = raw.rfind(b"\n") + 1
            self.path.with_name(self.path.name + ".torn").write_bytes(raw[cut:])
            with self.path.open("r+b") as fh:
                fh.truncate(cut)
            self.recovered_torn = True
            raw = raw[:cut]
        for n, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                yield AuditRecord(**json.loads(line))
            except (ValueError, TypeError) as exc:
                # a damaged complete line is tampering or disk damage: AIPS keeps protecting, verify() reports it
                self.load_errors.append(f"line {n}: {type(exc).__name__}")

    def _persist(self, rec: AuditRecord) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec.__dict__, sort_keys=True, default=str) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._write_head(rec.seq, rec.hash)

    # -- head anchor ---------------------------------------------------------
    @property
    def head_path(self) -> Path | None:
        return self.path.with_name(self.path.name + ".head") if self.path else None

    def _head_mac(self, seq: int, digest: str) -> str:
        raw = f"{seq}:{digest}".encode()
        if self.key:
            return hmac.new(self.key, raw, hashlib.sha256).hexdigest()
        return hashlib.sha256(raw).hexdigest()

    def _write_head(self, seq: int, digest: str) -> None:
        hp = self.head_path
        if hp is None:
            return
        tmp = hp.with_name(hp.name + ".tmp")
        tmp.write_text(json.dumps({"seq": seq, "hash": digest, "mac": self._head_mac(seq, digest)}), encoding="utf-8")
        os.replace(tmp, hp)

    def _check_head(self, recs: list[AuditRecord]) -> tuple[bool, int | None, str] | None:
        hp = self.head_path
        if hp is None:
            return None
        if not hp.exists():
            return (False, None, "head anchor missing: the log may have been cut short") if recs else None
        try:
            head = json.loads(hp.read_text(encoding="utf-8"))
            seq, digest, mac = int(head["seq"]), str(head["hash"]), str(head["mac"])
        except (OSError, ValueError, KeyError, TypeError):
            return False, None, "head anchor unreadable"
        if not hmac.compare_digest(self._head_mac(seq, digest), mac):
            return False, seq, "head anchor forged or altered"
        if seq > len(recs):
            return False, len(recs) + 1, f"log truncated: the head says {seq} records, the file has {len(recs)}"
        if seq >= 1 and recs[seq - 1].hash != digest:
            return False, seq, "head anchor does not match the record it points to"
        return None

    # -- API -----------------------------------------------------------------
    def append(self, actor: str, event: str, payload: Any = None) -> AuditRecord:
        with self._lock:
            prev = self._records[-1].hash if self._records else GENESIS
            seq = len(self._records) + 1
            body = {"seq": seq, "ts": self.clock.now(), "actor": actor, "event": event,
                    "payload": to_jsonable(payload or {}), "prev": prev}
            # normalise payload through JSON so verification sees identical values
            body["payload"] = json.loads(json.dumps(body["payload"], default=str))
            rec = AuditRecord(hash=self._digest(body), **body)
            self._records.append(rec)
            self._persist(rec)
            return rec

    def records(self, event_prefix: str | None = None, limit: int | None = None) -> list[AuditRecord]:
        with self._lock:
            recs = [r for r in self._records if not event_prefix or r.event.startswith(event_prefix)]
        return recs[-limit:] if limit else recs

    def __len__(self) -> int:
        return len(self._records)

    def verify(self) -> tuple[bool, int | None, str]:
        """Return (ok, first_bad_seq, reason)."""
        if self.load_errors:
            return False, None, f"unreadable record(s) in the ledger file: {', '.join(self.load_errors[:5])}"
        prev = GENESIS
        with self._lock:
            recs = list(self._records)
        for i, rec in enumerate(recs, start=1):
            if rec.seq != i:
                return False, rec.seq, "sequence gap or reorder"
            if rec.prev != prev:
                return False, rec.seq, "chain link mismatch"
            if not hmac.compare_digest(self._digest(rec.body()), rec.hash):
                return False, rec.seq, "record hash mismatch (modified)"
            prev = rec.hash
        bad = self._check_head(recs)
        if bad:
            return bad
        note = "" if self.key else " (no HMAC key: shows accidental damage only, not deliberate tampering)"
        return True, None, f"{len(recs)} records verified{note}"

    @classmethod
    def verify_file(cls, path: str | os.PathLike, key: bytes | None = None) -> tuple[bool, int | None, str]:
        return cls(path, key=key, anchor=False).verify()          # read-only: checking never changes the evidence
