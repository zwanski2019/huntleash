"""huntleash command line."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import __version__
from .evidence import verify
from .extract import extract_from_command
from .importers import import_btd, import_h1_api
from .policy import Policy, Program, find_policy_path, rules_from_asset

DEFAULT_POLICY = Path(".huntleash/policy.json")
COLORS = {"allow": "\033[32m", "deny": "\033[31m", "ask": "\033[33m"}


def _color(verdict: str) -> str:
    if not sys.stdout.isatty():
        return verdict.upper()
    return f"{COLORS.get(verdict, '')}{verdict.upper()}\033[0m"


def _load(args) -> tuple[Policy, Path]:
    path = Path(args.policy) if args.policy else (find_policy_path() or DEFAULT_POLICY)
    return (Policy.load(path) if path.exists() else Policy()), path


def cmd_import(args) -> int:
    pol, path = _load(args)
    if args.platform in ("h1-api", "hackerone-api"):
        prog = import_h1_api(args.handle)
    else:
        prog = import_btd(args.platform, args.handle, args.data)
    if args.header:
        for h in args.header:
            k, _, v = h.partition(":")
            prog.rules.headers[k.strip()] = v.strip()
    if args.rate:
        prog.rules.rate_limit_rps = args.rate
    pol.upsert(prog)
    pol.save(path)
    print(
        f"imported {prog.name}: {len(prog.in_scope)} in-scope rules, {len(prog.out_of_scope)} out-of-scope rules, "
        f"{len(prog.notes_in) + len(prog.notes_out)} notes -> {path}"
    )
    return 0


def cmd_scope(args) -> int:
    pol, path = _load(args)
    if args.action == "show":
        print(pol.summary())
        return 0
    prog = next((p for p in pol.programs if p.name == args.program), None)
    if prog is None:
        prog = Program(name=args.program)
        pol.programs.append(prog)
    if args.action in ("add-in", "add-out"):
        rules = rules_from_asset(args.asset)
        if not rules:
            print(f"could not parse {args.asset!r} as a host, wildcard, URL or CIDR", file=sys.stderr)
            return 2
        (prog.in_scope if args.action == "add-in" else prog.out_of_scope).extend(rules)
    elif args.action == "header":
        k, _, v = args.asset.partition(":")
        prog.rules.headers[k.strip()] = v.strip()
    elif args.action == "rate":
        prog.rules.rate_limit_rps = float(args.asset)
    pol.save(path)
    print(f"{args.action} {args.asset} -> {prog.name} ({path})")
    return 0


def cmd_check(args) -> int:
    pol, _ = _load(args)
    pol.resolve = pol.resolve or args.resolve
    worst = 0
    for t in args.targets:
        d = pol.decide(t)
        print(f"{_color(d.verdict):>6}  {t}  - {d.reason}")
        worst = max(worst, {"allow": 0, "ask": 1, "deny": 2}[d.verdict])
    return worst


def cmd_check_cmd(args) -> int:
    pol, _ = _load(args)
    ex = extract_from_command(args.command)
    worst = 0
    if not ex.targets and not ex.blind:
        print("no network targets found")
    for t in ex.targets:
        d = pol.decide(t)
        print(f"{_color(d.verdict):>6}  {t}  - {d.reason}")
        worst = max(worst, {"allow": 0, "ask": 1, "deny": 2}[d.verdict])
    for b in ex.blind:
        print(f"{_color('ask'):>6}  {b}  - targets not visible (stdin or variable)")
        worst = max(worst, 1)
    return worst


def cmd_hook(args) -> int:
    from .hook import main as hook_main

    return hook_main()


def cmd_mcp(args) -> int:
    from .mcp_server import main as mcp_main

    mcp_main()
    return 0


def cmd_proxy(args) -> int:
    mitmdump = shutil.which("mitmdump")
    if not mitmdump:
        print(
            "mitmproxy is not installed: pipx inject huntleash mitmproxy  (or pip install 'huntleash[proxy]')",
            file=sys.stderr,
        )
        return 2
    addon = Path(__file__).with_name("mitm_addon.py")
    env = dict(os.environ)
    pol_path = Path(args.policy) if args.policy else find_policy_path()
    if pol_path is None:
        print("no policy found; run `huntleash import` first", file=sys.stderr)
        return 2
    env["HUNTLEASH_POLICY"] = str(pol_path.resolve())
    cmd = [mitmdump, "-q", "-s", str(addon), "--listen-host", args.host, "--listen-port", str(args.port)]
    print(f"huntleash proxy on http://{args.host}:{args.port}  policy={pol_path}")
    print(f"  export HTTPS_PROXY=http://{args.host}:{args.port} HTTP_PROXY=http://{args.host}:{args.port}")
    return subprocess.call(cmd, env=env)


def cmd_verify_log(args) -> int:
    ok, _, msg = verify(args.log)
    print(msg)
    return 0 if ok else 1


def cmd_init_claude(args) -> int:
    """Print the Claude Code settings snippet (does not edit any file)."""
    snippet = {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash|WebFetch|mcp__.*",
                    "hooks": [{"type": "command", "command": "huntleash hook"}],
                }
            ]
        },
        "mcpServers": {"huntleash": {"command": "huntleash", "args": ["mcp"]}},
    }
    print("# Add to .claude/settings.json (hooks) and .mcp.json (mcpServers):")
    print(json.dumps(snippet, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="huntleash", description="Keep AI hacking agents inside bug bounty scope.")
    p.add_argument("--version", action="version", version=f"huntleash {__version__}")
    p.add_argument("--policy", help="policy file (default: nearest .huntleash/policy.json)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("import", help="import a program's scope (hackerone|bugcrowd|intigriti|yeswehack|h1-api)")
    s.add_argument("platform")
    s.add_argument("handle", help="program handle, id or URL")
    s.add_argument("--data", help="local bounty-targets-data JSON instead of downloading")
    s.add_argument("--header", action="append", help='required header, e.g. "X-HackerOne-Research: you"')
    s.add_argument("--rate", type=float, help="max requests per second for this program")
    s.set_defaults(fn=cmd_import)

    s = sub.add_parser("scope", help="show or edit scope")
    s.add_argument("action", choices=["show", "add-in", "add-out", "header", "rate"])
    s.add_argument("asset", nargs="?", default="")
    s.add_argument("--program", default="manual")
    s.set_defaults(fn=cmd_scope)

    s = sub.add_parser("check", help="check targets (exit 0 allow, 1 ask, 2 deny)")
    s.add_argument("targets", nargs="+")
    s.add_argument("--resolve", action="store_true", help="also resolve DNS (CNAME / internal IP checks)")
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("check-cmd", help="check every target inside a shell command")
    s.add_argument("command")
    s.set_defaults(fn=cmd_check_cmd)

    sub.add_parser("hook", help="Claude Code PreToolUse hook (reads stdin)").set_defaults(fn=cmd_hook)
    sub.add_parser("mcp", help="run the MCP server (stdio)").set_defaults(fn=cmd_mcp)

    s = sub.add_parser("proxy", help="run the enforcing proxy (needs mitmproxy)")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.set_defaults(fn=cmd_proxy)

    s = sub.add_parser("verify-log", help="verify a tamper-evident evidence log")
    s.add_argument("log")
    s.set_defaults(fn=cmd_verify_log)

    sub.add_parser("init-claude", help="print Claude Code hook + MCP config").set_defaults(fn=cmd_init_claude)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (LookupError, ValueError, RuntimeError) as e:
        print(f"huntleash: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
