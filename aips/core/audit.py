"""Tamper-evident audit ledger.

Every decision, action, approval, freeze and appeal is appended as a record
whose hash covers the previous record's hash (a hash chain). With an HMAC key
configured, an attacker who can write the file still cannot forge a valid
chain without the key. ``verify`` reports the first broken record.

A chain alone can't show that records were cut off the *end*. So every append also
updates a small head file (``audit.jsonl.head``: the last sequence number and hash,
signed with the same key), and ``verify`` catches a log that was shortened or emptied.
Against an attacker who also holds the key or an old copy of the head, ship records off
the machine (SIEM, WORM storage).

Several processes may append to one ledger (the web hub and its command line): a lock
file and a re-read of new records keep the chain in one piece. Checking a ledger with
``verify_file`` never changes it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from .clock import Clock, SystemClock
from .models import to_jsonable

GENESIS = "0" * 64
# first link of ledgers that have a head file from their first record on: if the head is gone, somebody removed it
ANCHORED = hashlib.sha256(b"aips ledger with head anchor").hexdigest()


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
                 clock: Clock | None = None, readonly: bool = False):
        self.path = Path(path) if path else None
        self.key = key
        self.clock = clock or SystemClock()
        self._lock = threading.Lock()
        self._records: list[AuditRecord] = []
        self.load_errors: list[str] = []
        self.recovered_torn = False
        self.readonly = readonly
        self._size = 0                       # how much of the file this process has read or written
        self._checked: tuple[float, tuple[bool, int | None, str]] | None = None
        if self.path and self.path.exists():
            if readonly:
                self._records = list(self._load())
            else:
                with self._file_lock():
                    self._records = list(self._load())
                    if self._records and self.head_path and not self.head_path.exists() \
                            and self._records[0].prev != ANCHORED:
                        # a log from before 1.9: give it a head now, and say so in the log itself
                        self._append("audit", "audit.head_created", {"records": len(self._records)})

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
        if raw and not raw.endswith(b"\n") and self.readonly:
            raw = raw[:raw.rfind(b"\n") + 1]           # maybe a record being written right now: just don't count it
        elif raw and not raw.endswith(b"\n"):
            # the last write never finished (crash or power loss): keep the fragment aside for forensics and cut
            # it off, so the next record starts on a clean line. Complete records are untouched.
            cut = raw.rfind(b"\n") + 1
            self.path.with_name(self.path.name + ".torn").write_bytes(raw[cut:])
            with self.path.open("r+b") as fh:
                fh.truncate(cut)
            self.recovered_torn = True
            raw = raw[:cut]
        self._size = len(raw)
        yield from self._parse(raw)

    def _parse(self, raw: bytes) -> Iterator[AuditRecord]:
        for n, line in enumerate(raw.decode("utf-8", errors="replace").split("\n"), start=1):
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
        with self.path.open("ab") as fh:
            fh.write((json.dumps(rec.__dict__, sort_keys=True, default=str) + "\n").encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
            self._size = fh.tell()
        self._write_head(rec.seq, rec.hash)

    @contextmanager
    def _file_lock(self) -> Iterator[None]:
        """Only one process at a time adds records. Waits up to 10 s, then goes on: protection matters more."""
        if not self.path:
            yield
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path.with_name(self.path.name + ".lock"), "a+b") as fh:
            held = _lock(fh)
            try:
                yield
            finally:
                if held:
                    _unlock(fh)

    def _catch_up(self) -> None:
        """Take in records that another process appended since we last looked."""
        if not self.path or not self.path.exists():
            return
        size = self.path.stat().st_size
        if size <= self._size:
            return                                     # unchanged, or cut short: then verify() reports it
        with self.path.open("rb") as fh:
            fh.seek(self._size)
            raw = fh.read()
        raw = raw[:raw.rfind(b"\n") + 1]
        for rec in self._parse(raw):
            self._records.append(rec)
        self._size += len(raw)

    # -- head anchor ---------------------------------------------------------
    @property
    def head_path(self) -> Path | None:
        return self.path.with_name(self.path.name + ".head") if self.path else None

    def _head_mac(self, seq: int, digest: str) -> str:
        raw = f"head:{seq}:{digest}".encode()
        if self.key:
            return hmac.new(self.key, raw, hashlib.sha256).hexdigest()
        return hashlib.sha256(raw).hexdigest()

    def _write_head(self, seq: int, digest: str) -> None:
        hp = self.head_path
        if hp is None:
            return
        tmp = hp.with_name(hp.name + ".tmp")
        tmp.write_text(json.dumps({"seq": seq, "hash": digest, "mac": self._head_mac(seq, digest)}), encoding="utf-8")
        for attempt in range(5):
            try:
                os.replace(tmp, hp)
                return
            except PermissionError:                    # Windows: a reader has the old head open for a moment
                if attempt == 4:
                    raise
                time.sleep(0.02 * (attempt + 1))

    def _check_head(self, recs: list[AuditRecord]) -> tuple[bool, int | None, str] | None:
        hp = self.head_path
        if hp is None:
            return None
        if not hp.exists():
            if recs and (recs[0].prev == ANCHORED or any(r.event == "audit.head_created" for r in recs)):
                return False, None, "the head file is missing: the log may have been cut short"
            return None
        try:
            head = json.loads(hp.read_text(encoding="utf-8"))
            seq, digest, mac = int(head["seq"]), str(head["hash"]), str(head["mac"])
        except (OSError, ValueError, KeyError, TypeError):
            return False, None, "the head file is unreadable"
        if not hmac.compare_digest(self._head_mac(seq, digest).encode(), mac.encode()):
            return False, seq, "the head file was forged or altered"
        if seq > len(recs):
            return False, len(recs) + 1, f"records were cut off the end: the head says {seq}, the file has {len(recs)}"
        if seq >= 1 and recs[seq - 1].hash != digest:
            return False, seq, "the head file does not match the record it points to"
        return None

    # -- API -----------------------------------------------------------------
    def append(self, actor: str, event: str, payload: Any = None) -> AuditRecord:
        if self.readonly:
            raise RuntimeError("this ledger was opened read-only")
        with self._lock:
            if not self.path:
                return self._append(actor, event, payload)
            with self._file_lock():
                self._catch_up()
                return self._append(actor, event, payload)

    def _append(self, actor: str, event: str, payload: Any) -> AuditRecord:
        prev = self._records[-1].hash if self._records else (ANCHORED if self.path else GENESIS)
        seq = self._records[-1].seq + 1 if self._records else 1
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

    def __bool__(self) -> bool:
        return True          # an empty ledger is still a ledger: `audit or AuditLedger()` must not drop it

    def __len__(self) -> int:
        return len(self._records)

    def verify(self) -> tuple[bool, int | None, str]:
        """Return (ok, first_bad_seq, reason). A live ledger also checks that its file still says the same."""
        with self._lock:
            recs = list(self._records)
            ok, bad, reason = self._verify_records(recs)
            if not ok or self.readonly or not self.path or not recs:
                return ok, bad, reason
            if not self.path.exists():
                return False, 1, "the ledger file is gone"
            with self._file_lock():
                on_disk = AuditLedger(self.path, key=self.key, readonly=True)
                ok, bad, reason = on_disk._verify_records(on_disk._records)
            if ok and (len(on_disk) < len(recs) or on_disk._records[len(recs) - 1].hash != recs[-1].hash):
                return False, min(len(on_disk) + 1, len(recs)), "the ledger file no longer matches what was written to it"
            return ok, bad, reason

    def verify_cached(self, max_age_s: float = 60.0) -> tuple[bool, int | None, str]:
        """``verify`` for dashboards: a long chain is not read again on every status or metrics request."""
        now = time.monotonic()
        if self._checked is None or now - self._checked[0] > max_age_s:
            self._checked = (now, self.verify())
        return self._checked[1]

    def _verify_records(self, recs: list[AuditRecord]) -> tuple[bool, int | None, str]:
        if self.load_errors:
            return False, None, f"unreadable record(s) in the ledger file: {', '.join(self.load_errors[:5])}"
        prev = ANCHORED if recs and recs[0].prev == ANCHORED else GENESIS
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
        note = ""
        if self.path and recs and not (self.head_path and self.head_path.exists()):
            note = " (written before 1.9, without a head file: records cut off the end can't be ruled out)"
        return True, None, f"{len(recs)} records verified{note}"

    @classmethod
    def verify_file(cls, path: str | os.PathLike, key: bytes | None = None) -> tuple[bool, int | None, str]:
        if not Path(path).is_file():
            return False, None, f"there is no audit log at {path}"
        return cls(path, key=key, readonly=True).verify()


def _lock(fh: Any) -> bool:
    for _ in range(200):
        try:
            if os.name == "nt":
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            time.sleep(0.05)
    return False


def _unlock(fh: Any) -> None:
    try:
        if os.name == "nt":
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass
