"""Tamper-evident activity log.

Every request the proxy sees (allowed or blocked) is appended as one JSON line
that carries the SHA-256 of the previous line. Editing or deleting any line
breaks the chain, which ``huntleash verify-log`` detects. Attach the log to a
report to show exactly what your agent did, and that it stayed in scope.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _digest(prev: str, record: dict[str, Any]) -> str:
    body = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev + body).encode()).hexdigest()


class EvidenceLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._prev = self._last_hash()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with self.path.open() as f:
            for line in f:
                line = line.strip()
                if line:
                    last = json.loads(line).get("hash", last)
        return last

    def append(self, **fields: Any) -> dict[str, Any]:
        with self._lock:
            record = {"ts": round(time.time(), 3), **fields, "prev": self._prev}
            record["hash"] = _digest(self._prev, record)
            with self.path.open("a") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
            self._prev = record["hash"]
            return record


def verify(path: str | Path) -> tuple[bool, int, str]:
    """Return (ok, lines_checked, message)."""
    prev = GENESIS
    n = 0
    with Path(path).open() as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            h = rec.pop("hash", None)
            if rec.get("prev") != prev:
                return False, n, f"line {n}: chain broken (prev hash does not match line {n - 1})"
            if _digest(prev, rec) != h:
                return False, n, f"line {n}: content was modified"
            prev = h
    return True, n, f"ok: {n} entries, chain intact, head {prev[:16]}"
