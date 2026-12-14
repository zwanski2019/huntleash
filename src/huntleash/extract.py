"""Find the network targets hidden in shell commands and agent tool calls."""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .normalize import parse_target

URL_RE = re.compile(r"""(?i)\b(?:https?|wss?|ftp)://[^\s'"`<>|;)]+""")

# Tools whose positional arguments are hosts/IPs/URLs.
NETWORK_TOOLS = {
    "curl",
    "wget",
    "http",
    "https",
    "xh",
    "httpx",
    "nuclei",
    "ffuf",
    "gobuster",
    "feroxbuster",
    "dirsearch",
    "wfuzz",
    "sqlmap",
    "ghauri",
    "commix",
    "dalfox",
    "arjun",
    "x8",
    "katana",
    "gospider",
    "hakrawler",
    "nmap",
    "masscan",
    "rustscan",
    "naabu",
    "ping",
    "ping6",
    "traceroute",
    "nc",
    "ncat",
    "netcat",
    "telnet",
    "ssh",
    "scp",
    "sftp",
    "ftp",
    "dig",
    "host",
    "nslookup",
    "whois",
    "dnsx",
    "testssl",
    "testssl.sh",
    "sslscan",
    "sslyze",
    "nikto",
    "wpscan",
    "hydra",
    "medusa",
    "crackmapexec",
    "netexec",
    "nxc",
    "smbclient",
    "rpcclient",
    "enum4linux",
    "subfinder",
    "amass",
    "assetfinder",
    "gau",
    "waybackurls",
    "jaeles",
    "interactsh-client",
    "websocat",
    "grpcurl",
    "openssl",
    "wafw00f",
    "whatweb",
    "zgrab2",
    "s3scanner",
    "tlsx",
    "kiterunner",
    "kr",
    "trufflehog",
    "gitleaks",
    "playwright",
    "chromium",
    "google-chrome",
    "firefox",
    "lynx",
    "links",
    "aria2c",
    "axel",
    "proxychains",
    "proxychains4",
}

# Flags whose value is a target.
TARGET_FLAGS = {
    "-u",
    "--url",
    "-url",
    "-target",
    "--target",
    "-t",
    "-host",
    "--host",
    "-h",
    "-d",
    "-domain",
    "--domain",
    "-connect",
    "--connect",
    "--hostname",
    "-site",
    "--site",
    "-r",
    "--request-url",
}
# Flags whose value is a file of targets.
LIST_FLAGS = {"-l", "-list", "--list", "-iL", "-L", "--targets", "-targets", "-urls", "--urls", "-m"}
# Flags whose value is definitely not a target (avoid false positives).
NON_TARGET_FLAGS = {
    "-o",
    "-oN",
    "-oX",
    "-oG",
    "-oA",
    "--output",
    "-output",
    "-w",
    "--wordlist",
    "-wordlist",
    "-x",
    "--data",
    "--data-binary",
    "-H",
    "-A",
    "--user-agent",
    "-e",
    "--cookie",
    "-b",
    "-c",
    "-config",
    "--config",
    "-p",
    "--ports",
    "-port",
    "-rate",
    "-rl",
    "--rate",
    "-threads",
    "-T",
    "-t-workers",
    "-mc",
    "-fc",
    "-fs",
    "-fw",
    "-ms",
    "-s",
    "-k",
    "-tags",
    "-severity",
    "-id",
    "-template",
    "-templates",
    "-et",
    "-exclude-tags",
    "-json",
    "-jsonl",
    "-silent",
    "--header",
    "-header",
    "-proxy",
    "--proxy",
    "-x-proxy",
}
# curl uses -H for headers and -h for help; tools differ. Per-tool overrides:
TOOL_FLAG_OVERRIDES = {
    "curl": {"-H": "skip", "-d": "skip", "-h": "skip", "-u": "skip", "-x": "skip", "-T": "skip", "-r": "skip"},
    "wget": {"-O": "skip", "-H": "skip", "-h": "skip"},
    "nmap": {"-p": "skip"},
    "ffuf": {"-H": "skip", "-d": "skip"},
    "sqlmap": {"-H": "skip"},
    "hydra": {"-l": "skip", "-L": "skip", "-p": "skip", "-P": "skip", "-t": "skip"},
    "nuclei": {"-H": "skip", "-t": "skip"},
    "httpx": {"-H": "skip", "-t": "skip"},
    "ssh": {"-p": "skip", "-i": "skip", "-L": "skip", "-R": "skip", "-D": "skip", "-l": "skip"},
}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
WRAPPERS = {
    "sudo",
    "time",
    "timeout",
    "nohup",
    "env",
    "nice",
    "torsocks",
    "proxychains",
    "proxychains4",
    "doas",
    "stdbuf",
}
# Extensions that are never TLDs. (.sh, .py, .md, .zip ARE TLDs, so they are not here.)
FILE_EXT_RE = re.compile(
    r"\.(txt|json|jsonl|ya?ml|csv|log|html?|out|lst|conf|cfg|ini|toml|pem|crt|tar|gz|tgz|sqlite|png|jpe?g|gif|svg|pdf|xlsx?|docx?)$",
    re.IGNORECASE,
)
CONTROL = {"|", "||", "&&", ";", "&", "(", ")", "\n"}
TARGET_KEYS = {
    "url",
    "urls",
    "target",
    "targets",
    "host",
    "hosts",
    "hostname",
    "domain",
    "domains",
    "ip",
    "ips",
    "uri",
    "endpoint",
    "address",
}


@dataclass
class Extraction:
    targets: list[str] = field(default_factory=list)
    # Network commands whose targets we could not see (e.g. piped via stdin).
    blind: list[str] = field(default_factory=list)

    def add(self, t: str) -> None:
        if t not in self.targets:
            self.targets.append(t)


def looks_like_target(tok: str, cwd: str | None = None) -> bool:
    tok = tok.strip().strip("'\"")
    if not tok or tok.startswith(("-", "@", "/", "./", "../", "~", "$")):
        return False
    if URL_RE.match(tok):
        return True
    if _is_cidr(tok):
        return True
    if FILE_EXT_RE.search(tok.split("?", 1)[0]):
        return False
    p = Path(tok)
    if cwd and not p.is_absolute():
        p = Path(cwd) / p
    try:
        if p.exists():
            return False
    except OSError:
        pass
    t = parse_target(tok)
    if t is None:
        return False
    if t.is_ip:
        return True
    labels = t.host.split(".")
    return len(labels) >= 2 and labels[-1].isalpha() and len(labels[-1]) >= 2


def _is_cidr(tok: str) -> bool:
    import ipaddress

    if "/" not in tok:
        return False
    try:
        ipaddress.ip_network(tok, strict=False)
        return True
    except ValueError:
        return False


def _read_list(path: str, cwd: str | None) -> list[str]:
    p = Path(path)
    if not p.is_absolute() and cwd:
        p = Path(cwd) / p
    try:
        if p.stat().st_size > 20_000_000:
            return []
        return [ln.strip() for ln in p.read_text(errors="ignore").splitlines() if ln.strip() and not ln.startswith("#")]
    except OSError:
        return []


def _split_commands(command: str) -> list[tuple[str, list[str]]]:
    """Split a shell line into (separator_before, argv) pieces."""
    lex = shlex.shlex(command, posix=True, punctuation_chars=";&|()")
    lex.whitespace_split = True
    lex.commenters = ""
    cmds: list[tuple[str, list[str]]] = [("", [])]
    try:
        for tok in lex:
            if tok in CONTROL or set(tok) <= set(";&|()"):
                cmds.append((tok, []))
            else:
                cmds[-1][1].append(tok)
    except ValueError:  # unbalanced quotes: fall back to whitespace split
        return [("", command.split())]
    return [c for c in cmds if c[1]]


def extract_from_command(command: str, cwd: str | None = None, _depth: int = 0) -> Extraction:
    ex = Extraction()
    for m in URL_RE.finditer(command):
        ex.add(m.group(0).rstrip(".,"))
    pieces = _split_commands(command)
    for sep, argv in pieces:
        # strip env assignments and wrappers
        while argv and ("=" in argv[0] and not argv[0].startswith("-") and "/" not in argv[0].split("=")[0]):
            argv = argv[1:]
        while argv and os.path.basename(argv[0]) in WRAPPERS:
            argv = argv[1:]
            while argv and (argv[0].startswith("-") or argv[0][:1].isdigit()):
                argv = argv[1:]
        if not argv:
            continue
        tool = os.path.basename(argv[0])
        if tool in SHELLS and "-c" in argv and _depth < 3:
            i = argv.index("-c")
            if i + 1 < len(argv):
                sub = extract_from_command(argv[i + 1], cwd, _depth + 1)
                for t in sub.targets:
                    ex.add(t)
                ex.blind.extend(sub.blind)
            continue
        if tool == "python" or tool.startswith("python3") or tool in ("node", "ruby", "perl", "php", "deno", "bun"):
            continue  # URLs inside inline code were already captured above
        if tool not in NETWORK_TOOLS:
            continue
        found = _targets_from_argv(tool, argv[1:], cwd, ex)
        if not found and sep == "|":
            ex.blind.append(" ".join(argv)[:120])
    return ex


def _targets_from_argv(tool: str, args: list[str], cwd: str | None, ex: Extraction) -> int:
    overrides = TOOL_FLAG_OVERRIDES.get(tool, {})
    found = 0
    i = 0
    while i < len(args):
        a = args[i]
        flag, eq, inline_val = a.partition("=") if a.startswith("--") else (a, "", "")
        nxt = inline_val if eq else (args[i + 1] if i + 1 < len(args) else None)
        step = 1 if eq else 2
        if a.startswith("-") and len(a) > 1:
            role = overrides.get(flag)
            if role == "skip" or (role is None and flag in NON_TARGET_FLAGS):
                i += step if nxt is not None and not (nxt or "").startswith("-") else 1
                continue
            if flag in LIST_FLAGS and nxt:
                lines = _read_list(nxt, cwd)
                if nxt == "-" or not lines:
                    ex.blind.append(f"{tool} {flag} {nxt}")
                for line in lines:
                    if looks_like_target(line, cwd):
                        ex.add(line)
                        found += 1
                i += step
                continue
            if flag in TARGET_FLAGS and nxt:
                if looks_like_target(nxt, cwd):
                    ex.add(nxt)
                    found += 1
                i += step
                continue
            if tool == "openssl" and flag == "-connect" and nxt:
                ex.add(nxt)
                found += 1
                i += step
                continue
            i += 1
            continue
        if a.startswith("$") or "$(" in a or "`" in a:
            ex.blind.append(f"{tool} {a}")
        elif tool == "ssh" or tool == "scp" or tool == "sftp":
            host = a.split("@", 1)[-1].split(":", 1)[0]
            if looks_like_target(host, cwd):
                ex.add(host)
                found += 1
        elif looks_like_target(a, cwd):
            ex.add(a)
            found += 1
        i += 1
    return found


def extract_from_tool_input(tool_name: str, tool_input: dict[str, Any], cwd: str | None = None) -> Extraction:
    """Targets from a Claude Code (or any agent) tool call."""
    if tool_name == "Bash":
        return extract_from_command(str(tool_input.get("command", "")), cwd)
    ex = Extraction()
    if tool_name in ("WebSearch", "Read", "Write", "Edit", "Glob", "Grep", "TodoWrite", "NotebookEdit"):
        return ex

    def walk(v: Any, key: str = "") -> None:
        if isinstance(v, dict):
            for k, vv in v.items():
                walk(vv, k.lower())
        elif isinstance(v, list):
            for vv in v:
                walk(vv, key)
        elif isinstance(v, str):
            for m in URL_RE.finditer(v):
                ex.add(m.group(0).rstrip(".,"))
            if key in TARGET_KEYS and not URL_RE.search(v):
                for tok in re.split(r"[\s,]+", v):
                    if looks_like_target(tok):
                        ex.add(tok)
            if key == "command" and tool_name != "Bash":
                sub = extract_from_command(v, cwd)
                for t in sub.targets:
                    ex.add(t)

    walk(tool_input)
    return ex
