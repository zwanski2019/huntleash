"""MCP server: lets any agent ask "am I allowed to touch this?" before it acts."""

from __future__ import annotations

import json
import os

from .extract import extract_from_command
from .policy import Policy, find_policy_path

try:  # MCP Python SDK v2
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # pragma: no cover - SDK v1
    from mcp.server.fastmcp import FastMCP as _Server  # type: ignore[no-redef]

from . import __version__

_VERSION = {"version": __version__} if _Server.__name__ == "MCPServer" else {}

INSTRUCTIONS = (
    "huntleash enforces bug bounty scope. Call check_target before touching any host, URL or IP, "
    "and check_command before running a network tool. A deny is final: never retry the same target "
    "through another tool, spelling, IP, redirect or proxy. Read scope_notes for rules that are not "
    "machine-checkable (banned vuln classes, test-account rules)."
)

server = _Server("huntleash", instructions=INSTRUCTIONS, **_VERSION)


def _policy() -> Policy:
    path = find_policy_path(os.environ.get("HUNTLEASH_CWD"))
    if path is None:
        raise RuntimeError("no huntleash policy loaded; run `huntleash import <platform> <handle>`")
    return Policy.load(path)


@server.tool()
def check_target(target: str) -> str:
    """Check one host, URL, IP or CIDR against the loaded bug bounty scope."""
    d = _policy().decide(target)
    return json.dumps(
        {
            "verdict": d.verdict,
            "reason": d.reason,
            "program": d.program,
            "required_headers": d.headers,
            "rate_limit_rps": d.rate_limit_rps,
        }
    )


@server.tool()
def check_command(command: str) -> str:
    """Extract every target from a shell command and check each one against scope."""
    pol = _policy()
    ex = extract_from_command(command)
    results = [
        {"target": t, **{k: v for k, v in vars(pol.decide(t)).items() if k in ("verdict", "reason")}}
        for t in ex.targets
    ]
    overall = (
        "deny"
        if any(r["verdict"] == "deny" for r in results)
        else ("ask" if ex.blind or any(r["verdict"] == "ask" for r in results) else "allow")
    )
    return json.dumps({"overall": overall, "targets": results, "unverifiable": ex.blind})


@server.tool()
def scope_summary() -> str:
    """List every loaded program with its in-scope and out-of-scope assets."""
    return _policy().summary()


@server.tool()
def scope_notes() -> str:
    """Free-text scope rules that cannot be enforced automatically (read before testing)."""
    out = []
    for p in _policy().programs:
        out.append(f"## {p.name}")
        out += [f"IN: {n}" for n in p.notes_in] + [f"OUT: {n}" for n in p.notes_out]
    return "\n".join(out)


def main() -> None:  # pragma: no cover
    server.run()


if __name__ == "__main__":  # pragma: no cover
    main()
