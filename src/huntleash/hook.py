"""Claude Code PreToolUse hook.

Reads the hook payload from stdin and prints a permission decision:

* every target in scope            -> no output (Claude Code's normal flow)
* any target out of scope          -> ``deny`` with the reason
* unclear (apex, CNAME, piped/$VAR) -> ``ask`` so the human decides

Also works for Codex/Cursor-style hooks that send ``tool_name`` + ``tool_input``.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from .extract import extract_from_tool_input
from .policy import ALLOW, ASK, DENY, Policy, find_policy_path


def evaluate(payload: dict[str, Any], policy: Policy, strict_blind: bool = True) -> dict[str, Any] | None:
    tool = payload.get("tool_name", "")
    tool_input = payload.get("tool_input") or {}
    cwd = payload.get("cwd")
    ex = extract_from_tool_input(tool, tool_input, cwd)
    denies, asks = [], []
    for t in ex.targets:
        d = policy.decide(t)
        if d.verdict == DENY:
            denies.append(d.reason)
        elif d.verdict == ASK or d.verdict != ALLOW:
            asks.append(d.reason)
    if strict_blind and ex.blind:
        asks.append(
            "huntleash cannot see the targets of: "
            + "; ".join(ex.blind[:3])
            + ". Pass targets explicitly (e.g. -l file) so scope can be checked."
        )
    if denies:
        return _out(
            "deny",
            "OUT OF SCOPE (huntleash): "
            + " | ".join(denies[:5])
            + ". Do not retry this target through another tool or spelling.",
        )
    if asks:
        return _out("ask", "huntleash needs a human check: " + " | ".join(asks[:5]))
    return None


def _out(decision: str, reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }


def main(argv: list[str] | None = None) -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return 0
    path = find_policy_path(payload.get("cwd"))
    if path is None:
        # No policy loaded: stay out of the way unless the user opted into fail-closed.
        import os

        if os.environ.get("HUNTLEASH_FAIL_CLOSED") == "1":
            print(json.dumps(_out("deny", "huntleash: no scope policy loaded (HUNTLEASH_FAIL_CLOSED=1)")))
        return 0
    result = evaluate(payload, Policy.load(path))
    if result is not None:
        print(json.dumps(result))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
