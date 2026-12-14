"""Egress enforcement: a mitmproxy addon plus the testable core behind it.

Run it with ``huntleash proxy`` (wraps ``mitmdump -s``), then point your agent,
browser or tools at it (``HTTPS_PROXY=http://127.0.0.1:8080``). Every request
and every CONNECT tunnel is checked against the policy *after* the URL has been
normalised, so userinfo tricks, odd IP spellings and redirect chains to
out-of-scope hosts are all stopped at the wire, whatever tool made the request.
"""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache

from .evidence import EvidenceLog
from .policy import ALLOW, Decision, Policy, Resolver, default_resolver, find_policy_path


@dataclass
class _Bucket:
    rate: float
    tokens: float
    last: float


@dataclass
class Enforcer:
    policy: Policy
    log: EvidenceLog | None = None
    resolver: Resolver | None = None
    clock: Callable[[], float] = time.monotonic
    _buckets: dict[str, _Bucket] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        base = self.resolver or default_resolver
        self.resolver = lru_cache(maxsize=4096)(base)

    def check(self, url: str, method: str = "GET") -> tuple[Decision, float]:
        """Return the decision and how many seconds to wait (rate limiting)."""
        d = self.policy.decide(url, resolver=self.resolver)
        wait = 0.0
        if d.verdict == ALLOW and d.rate_limit_rps:
            wait = self._take(d.program or "default", d.rate_limit_rps)
        if self.log is not None:
            self.log.append(
                event="request",
                method=method,
                url=url,
                verdict=d.verdict,
                reason=d.reason,
                program=d.program,
                throttled=round(wait, 3),
            )
        return d, wait

    def _take(self, key: str, rps: float) -> float:
        with self._lock:
            now = self.clock()
            b = self._buckets.get(key)
            if b is None:
                b = self._buckets[key] = _Bucket(rate=rps, tokens=rps, last=now)
            b.tokens = min(b.rate, b.tokens + (now - b.last) * b.rate)
            b.last = now
            if b.tokens >= 1:
                b.tokens -= 1
                return 0.0
            wait = (1 - b.tokens) / b.rate
            b.tokens -= 1  # reserve the slot
            return wait


def block_body(d: Decision) -> bytes:
    return json.dumps(
        {
            "blocked_by": "huntleash",
            "verdict": d.verdict,
            "target": d.target,
            "reason": d.reason,
            "hint": "This target is not confirmed in scope. Do not retry through another route; "
            "ask the human to add it with `huntleash scope add-in` if the program allows it.",
        },
        indent=2,
    ).encode()


class HuntleashAddon:
    """mitmproxy addon. Loaded by ``mitmdump -s huntleash/proxy.py``."""

    def __init__(self) -> None:
        path = find_policy_path()
        if path is None:
            raise SystemExit("huntleash: no policy found. Run `huntleash import ...` first or set HUNTLEASH_POLICY.")
        log_path = os.environ.get("HUNTLEASH_LOG", str(path.parent / "evidence.jsonl"))
        self.enforcer = Enforcer(Policy.load(path), EvidenceLog(log_path))

    def _block(self, flow, d: Decision) -> None:  # pragma: no cover - needs mitmproxy
        from mitmproxy import http

        flow.response = http.Response.make(
            403, block_body(d), {"Content-Type": "application/json", "X-Blocked-By": "huntleash"}
        )

    def http_connect(self, flow) -> None:  # pragma: no cover - needs mitmproxy
        target = f"{flow.request.host}:{flow.request.port}"
        d, _ = self.enforcer.check(target, "CONNECT")
        if d.verdict != ALLOW:
            self._block(flow, d)

    async def request(self, flow) -> None:  # pragma: no cover - needs mitmproxy
        if flow.response is not None:
            return
        d, wait = self.enforcer.check(flow.request.pretty_url, flow.request.method)
        if d.verdict != ALLOW:
            self._block(flow, d)
            return
        for k, v in d.headers.items():
            if k not in flow.request.headers:
                flow.request.headers[k] = v
        if wait:
            await asyncio.sleep(wait)

    def response(self, flow) -> None:  # pragma: no cover - needs mitmproxy
        log = self.enforcer.log
        if log is None or flow.response is None:
            return
        loc = flow.response.headers.get("location")
        extra = {}
        if loc:
            from urllib.parse import urljoin

            nd = self.enforcer.policy.decide(urljoin(flow.request.pretty_url, loc))
            extra = {"redirect": loc, "redirect_verdict": nd.verdict}
        log.append(event="response", url=flow.request.pretty_url, status=flow.response.status_code, **extra)
