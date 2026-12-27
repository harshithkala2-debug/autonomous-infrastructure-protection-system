"""What ``aips run`` must not forget when it restarts: one signed JSON file, replaced in a single step.

``encode`` / ``decode`` turn the dataclasses of the domain model into plain JSON and back, guided by their type
hints. No code is ever loaded from the file (it is not pickle), so a tampered file can't run anything.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import os
import types
import typing
import uuid
from collections import Counter, deque
from enum import Enum
from pathlib import Path
from typing import Any

FORMAT = 1


class StateDamaged(ValueError):
    """The state file exists but can't be trusted: unreadable, altered, or signed with another key."""


def encode(x: Any) -> Any:
    if isinstance(x, Enum):
        return x.value
    if dataclasses.is_dataclass(x) and not isinstance(x, type):
        return {f.name: encode(getattr(x, f.name)) for f in dataclasses.fields(x)}
    if isinstance(x, dict):
        return {str(k): encode(v) for k, v in x.items()}
    if isinstance(x, (set, frozenset)):
        return sorted((encode(v) for v in x), key=repr)
    if isinstance(x, (list, tuple, deque)):
        return [encode(v) for v in x]
    return x if x is None or isinstance(x, (str, int, float, bool)) else str(x)


def decode(hint: Any, x: Any) -> Any:
    """Rebuild a value of type ``hint``. Raises (TypeError, ValueError, KeyError) when it doesn't fit."""
    if hint is Any:
        return x
    origin, args = typing.get_origin(hint), typing.get_args(hint)
    if origin in (typing.Union, types.UnionType):
        if x is None and type(None) in args:
            return None
        return decode(next(a for a in args if a is not type(None)), x)
    if dataclasses.is_dataclass(hint):
        hints = typing.get_type_hints(hint)
        known = {f.name for f in dataclasses.fields(hint) if f.init}
        return hint(**{k: decode(hints[k], v) for k, v in x.items() if k in known})
    if isinstance(hint, type) and issubclass(hint, Enum):
        return hint(x)
    if hint is Counter or origin is Counter:
        return Counter({str(k): int(v) for k, v in x.items()})
    if origin is dict:
        return {decode(args[0], k): decode(args[1], v) for k, v in x.items()}
    if origin in (list, set, deque):
        return origin(decode(args[0], v) for v in x)
    if origin is tuple:
        if len(args) != len(x):
            raise ValueError("wrong number of values")
        return tuple(decode(a, v) for a, v in zip(args, x))
    if hint is float and isinstance(x, int) and not isinstance(x, bool):
        return float(x)
    if hint in (dict, list, str, int, float, bool) and (not isinstance(x, hint) or (hint is int and x is True)):
        raise TypeError(f"expected {hint.__name__}")
    return x


class StateFile:
    def __init__(self, path: str | os.PathLike, key: bytes | None = None):
        self.path = Path(path)
        self.key = key

    def _mac(self, text: str) -> str:
        raw = b"aips state\n" + text.encode()
        return hmac.new(self.key, raw, hashlib.sha256).hexdigest() if self.key else hashlib.sha256(raw).hexdigest()

    def save(self, data: dict[str, Any]) -> None:
        text = json.dumps(data, separators=(",", ":"))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f"{self.path.name}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"format": FORMAT, "mac": self._mac(text), "state": text}, fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        finally:
            tmp.unlink(missing_ok=True)

    def load(self) -> dict[str, Any] | None:
        """The saved state, or None if there is no file."""
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except (OSError, UnicodeDecodeError) as exc:
            raise StateDamaged(f"unreadable: {exc}") from exc
        try:
            box = json.loads(raw)
            text, mac, fmt = str(box["state"]), str(box["mac"]), box["format"]
        except (ValueError, KeyError, TypeError) as exc:
            raise StateDamaged("not a state file") from exc
        if not hmac.compare_digest(self._mac(text).encode(), mac.encode()):
            raise StateDamaged("altered, or signed with another key")
        if fmt != FORMAT:
            raise StateDamaged(f"format {fmt} is not supported by this version")
        return json.loads(text)

    def set_aside(self) -> Path:
        """Keep a damaged file for a human to look at."""
        to = self.path.with_name(f"{self.path.name}.damaged-{uuid.uuid4().hex[:6]}")
        os.replace(self.path, to)
        return to
