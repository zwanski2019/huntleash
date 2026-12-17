"""Scope policy: rules, programs and the decision engine."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import posixpath
import os
import re
import socket
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import unquote

from .normalize import Target, normalize_host, parse_target, registrable_domain

ALLOW, DENY, ASK = "allow", "deny", "ask"

Resolver = Callable[[str], tuple[str, list[str], list[str]]]


def _canonical_scope_path(path: str) -> str | None:
    """Canonicalise a URL path for conservative scope-prefix matching.

    Decode percent-encoding repeatedly so encoded separators and traversal
    markers cannot bypass a path rule. Dot segments and malformed or
    excessively nested encodings fail closed rather than being guessed at.
    """
    for _ in range(8):
        if re.search(r"%(?![0-9a-fA-F]{2})", path):
            return None
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    else:
        if re.search(r"%[0-9a-fA-F]{2}", path):
            return None

    path = path.replace("\\\\", "/")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in path):
        return None
    if not path.startswith("/"):
        path = "/" + path
    if any(segment in (".", "..") for segment in path.split("/")):
        return None
    return posixpath.normpath(path)


@dataclass
class Rule:
    """One scope entry. ``kind`` is host, wildcard, cidr or url."""

    kind: str
    pattern: str
    source: str = ""
    bounty: bool | None = None
    path: str = "/"
    port: int | None = None

    # -- matching -----------------------------------------------------------
    def matches(self, t: Target, apex: bool = False) -> bool:
        if self.kind == "cidr":
            ip = t.ip
            if ip is None:
                return False
            try:
                return ip in ipaddress.ip_network(self.pattern, strict=False)
            except ValueError:
                return False
        if not self._host_matches(t.host, apex):
            return False
        if self.port is not None and t.port is not None and t.port != self.port:
            return False
        if self.kind == "url" and self.path not in ("", "/"):
            if t.scheme is None:
                return False
            target_path = _canonical_scope_path(t.path)
            allowed_path = _canonical_scope_path(self.path)
            if target_path is None or allowed_path is None:
                return False
            base = allowed_path.rstrip("/") or "/"
            return base == "/" or target_path == base or target_path.startswith(base + "/")
        return True

    def path_limited(self) -> bool:
        return self.kind == "url" and self.path not in ("", "/")

    def _host_matches(self, host: str, apex: bool) -> bool:
        pat = self.pattern
        if "*" not in pat:
            return host == pat
        if pat.startswith("*.") and "*" not in pat[2:]:
            base = pat[2:]
            return host.endswith("." + base) or (apex and host == base)
        return fnmatch.fnmatchcase(host, pat)

    def specificity(self) -> tuple[int, int]:
        if self.kind == "url" and self.path_limited():
            return (5, len(self.pattern) + len(self.path))
        if "*" not in self.pattern and self.kind in ("host", "url"):
            return (4, len(self.pattern))
        if self.kind == "cidr":
            try:
                return (3, ipaddress.ip_network(self.pattern, strict=False).prefixlen)
            except ValueError:
                return (0, 0)
        return (2, len(self.pattern.replace("*", "")))


@dataclass
class ProgramRules:
    headers: dict[str, str] = field(default_factory=dict)
    rate_limit_rps: float | None = None


@dataclass
class Program:
    name: str
    platform: str = "manual"
    url: str = ""
    in_scope: list[Rule] = field(default_factory=list)
    out_of_scope: list[Rule] = field(default_factory=list)
    notes_in: list[str] = field(default_factory=list)
    notes_out: list[str] = field(default_factory=list)
    rules: ProgramRules = field(default_factory=ProgramRules)


@dataclass
class Decision:
    verdict: str
    target: str
    reason: str
    program: str | None = None
    rule: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    rate_limit_rps: float | None = None

    @property
    def allowed(self) -> bool:
        return self.verdict == ALLOW


# ---------------------------------------------------------------------------
# Building rules from the free-form asset strings platforms publish
# ---------------------------------------------------------------------------
_PLACEHOLDER_RE = re.compile(r"<[^<>]*>|\{[^{}]*\}")
_SPLIT_RE = re.compile(r"[,\s;|]+")


def rules_from_asset(text: str, source: str | None = None, bounty: bool | None = None) -> list[Rule]:
    """Parse one platform asset string into zero or more rules.

    Returns an empty list for free text (for example "Social engineering"),
    which the caller keeps as a note.
    """
    src = source if source is not None else text
    cleaned = _PLACEHOLDER_RE.sub("*", text.strip())
    # Free text with several words is a note, unless every token is a target.
    tokens = [t for t in _SPLIT_RE.split(cleaned) if t]
    rules: list[Rule] = []
    failed = 0
    for tok in tokens:
        r = _rule_from_token(tok, src, bounty)
        if r is None:
            failed += 1
        else:
            rules.append(r)
    if failed and _looks_like_prose(tokens):
        return []
    return rules


def _looks_like_prose(tokens: list[str]) -> bool:
    return sum(1 for t in tokens if "." not in t and "/" not in t) >= 2


def _rule_from_token(tok: str, source: str, bounty: bool | None) -> Rule | None:
    tok = tok.strip().strip("'\"()")
    if not tok:
        return None
    if tok.endswith("/*"):
        tok = tok[:-1]
    # CIDR / IP
    if "/" in tok and "://" not in tok:
        try:
            net = ipaddress.ip_network(tok, strict=False)
            return Rule("cidr", str(net), source, bounty)
        except ValueError:
            pass
    if "-" in tok and "://" not in tok and tok.count(".") >= 6:
        rng = _ip_range(tok)
        if rng:
            return Rule("cidr", rng, source, bounty)
    if "*" in tok:
        has_scheme = "://" in tok
        rest = tok.split("://", 1)[1] if has_scheme else tok
        host, _, path = rest.partition("/")
        host, _, port_s = host.partition(":")
        host = host.lower().rstrip(".")
        if not host or not all(re.match(r"^[a-z0-9_*-]+$", lbl) for lbl in host.split(".")):
            return None
        if "." not in host:
            return None
        port = int(port_s) if port_s.isdigit() else None
        path = "/" + path if path else "/"
        kind = "url" if path != "/" else "wildcard"
        return Rule(kind, host, source, bounty, path=path, port=port)
    t = parse_target(tok)
    if t is None:
        return None
    if t.is_ip:
        net = ipaddress.ip_network(t.host)
        return Rule("cidr", str(net), source, bounty)
    if "." not in t.host:
        return None
    if t.scheme and t.path not in ("", "/"):
        return Rule("url", t.host, source, bounty, path=t.path)
    explicit_port = t.port if (t.scheme is None and t.port) else None
    return Rule("host", t.host, source, bounty, port=explicit_port)


def _ip_range(tok: str) -> str | None:
    a, _, b = tok.partition("-")
    try:
        start, end = ipaddress.ip_address(a.strip()), ipaddress.ip_address(b.strip())
    except ValueError:
        return None
    nets = list(ipaddress.summarize_address_range(start, end))
    return str(nets[0]) if len(nets) == 1 else None


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------
INTERNAL_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "0.0.0.0/8",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
]


def default_resolver(host: str) -> tuple[str, list[str], list[str]]:
    canonical, aliases, _ = socket.gethostbyname_ex(host)
    infos = socket.getaddrinfo(host, None)
    ips = sorted({i[4][0] for i in infos})
    return canonical, aliases, ips


@dataclass
class Policy:
    programs: list[Program] = field(default_factory=list)
    default: str = DENY
    resolve: bool = False
    wildcard_includes_apex: bool = False

    # -- persistence ---------------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "version": 1,
            "default": self.default,
            "resolve": self.resolve,
            "wildcard_includes_apex": self.wildcard_includes_apex,
            "programs": [asdict(p) for p in self.programs],
        }

    @classmethod
    def from_dict(cls, data: dict) -> Policy:
        progs = []
        for p in data.get("programs", []):
            progs.append(
                Program(
                    name=p["name"],
                    platform=p.get("platform", "manual"),
                    url=p.get("url", ""),
                    in_scope=[Rule(**r) for r in p.get("in_scope", [])],
                    out_of_scope=[Rule(**r) for r in p.get("out_of_scope", [])],
                    notes_in=list(p.get("notes_in", [])),
                    notes_out=list(p.get("notes_out", [])),
                    rules=ProgramRules(**p.get("rules", {})),
                )
            )
        return cls(
            programs=progs,
            default=data.get("default", DENY),
            resolve=bool(data.get("resolve", False)),
            wildcard_includes_apex=bool(data.get("wildcard_includes_apex", False)),
        )

    def save(self, path: str | os.PathLike) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2) + "\n")

    @classmethod
    def load(cls, path: str | os.PathLike) -> Policy:
        p = Path(path)
        if p.suffix == ".toml":
            import tomllib

            return cls.from_toml(tomllib.loads(p.read_text()))
        return cls.from_dict(json.loads(p.read_text()))

    @classmethod
    def from_toml(cls, data: dict) -> Policy:
        """Hand-written policy. See examples/policy.toml."""
        progs = []
        for name, p in data.get("program", {}).items():
            prog = Program(name=name, platform=p.get("platform", "manual"), url=p.get("url", ""))
            for kind, bucket, notes in (
                ("in", prog.in_scope, prog.notes_in),
                ("out", prog.out_of_scope, prog.notes_out),
            ):
                for asset in p.get(kind, []):
                    rs = rules_from_asset(asset)
                    (bucket.extend(rs) if rs else notes.append(asset))
            prog.rules = ProgramRules(headers=dict(p.get("headers", {})), rate_limit_rps=p.get("rate_limit_rps"))
            progs.append(prog)
        return cls(
            programs=progs,
            default=data.get("default", DENY),
            resolve=bool(data.get("resolve", False)),
            wildcard_includes_apex=bool(data.get("wildcard_includes_apex", False)),
        )

    def upsert(self, program: Program) -> None:
        self.programs = [p for p in self.programs if p.name != program.name] + [program]

    # -- decisions -----------------------------------------------------------
    def decide(self, raw: str, resolver: Resolver | None = None) -> Decision:
        t = parse_target(raw)
        if t is None:
            return Decision(DENY, raw, "could not parse target")
        best: Decision | None = None
        denials: list[Decision] = []
        for prog in self.programs:
            d = self._decide_program(prog, t)
            if d.verdict == ALLOW and (best is None or best.verdict != ALLOW) or d.verdict == ASK and best is None:
                best = d
            elif d.rule:
                denials.append(d)
        if best is None:
            if denials:
                return denials[0]
            return Decision(self.default, raw, f"{t.host} is not in any loaded program's scope")
        if best.verdict == ALLOW and self.resolve and not t.is_ip:
            return self._resolution_check(best, t, resolver or default_resolver)
        return best

    def _decide_program(self, prog: Program, t: Target) -> Decision:
        apex = self.wildcard_includes_apex
        ins = [r for r in prog.in_scope if r.matches(t, apex)]
        outs = [r for r in prog.out_of_scope if r.matches(t, apex)]
        top_in = max(ins, key=Rule.specificity, default=None)
        top_out = max(outs, key=Rule.specificity, default=None)
        if top_out and (top_in is None or top_out.specificity() >= top_in.specificity()):
            return Decision(
                DENY,
                t.raw,
                f"{t.host} is OUT of scope for {prog.name} ({top_out.source or top_out.pattern})",
                prog.name,
                top_out.source or top_out.pattern,
            )
        if top_in:
            reason = f"{t.host} is in scope for {prog.name} ({top_in.source or top_in.pattern})"
            return Decision(
                ALLOW,
                t.raw,
                reason,
                prog.name,
                top_in.source or top_in.pattern,
                dict(prog.rules.headers),
                prog.rules.rate_limit_rps,
            )
        # Host-level match for a path-limited URL rule that the path missed.
        for r in prog.in_scope:
            if r.path_limited() and r._host_matches(t.host, apex):
                if t.scheme is None:
                    return Decision(
                        ASK,
                        t.raw,
                        f"{prog.name} only allows {r.pattern}{r.path}; a host-wide action on {t.host} "
                        "goes beyond that path",
                        prog.name,
                        r.source or r.pattern,
                        dict(prog.rules.headers),
                        prog.rules.rate_limit_rps,
                    )
                return Decision(
                    DENY,
                    t.raw,
                    f"{t.path} is outside the allowed path {r.path} on {t.host} ({prog.name})",
                    prog.name,
                    r.source or r.pattern,
                )
        for r in prog.in_scope:
            if r.kind == "wildcard" and r.pattern.startswith("*.") and t.host == r.pattern[2:]:
                return Decision(
                    ASK,
                    t.raw,
                    f"{prog.name} lists {r.pattern}; whether the bare domain {t.host} is included "
                    "varies by program, so check the program page",
                    prog.name,
                    r.source or r.pattern,
                    dict(prog.rules.headers),
                    prog.rules.rate_limit_rps,
                )
        return Decision(DENY, t.raw, f"{t.host} not listed by {prog.name}", None, None)

    def _resolution_check(self, d: Decision, t: Target, resolver: Resolver) -> Decision:
        try:
            canonical, _aliases, ips = resolver(t.host)
        except OSError as e:
            return Decision(
                ASK,
                d.target,
                f"{t.host} did not resolve ({e}); check before testing",
                d.program,
                d.rule,
                d.headers,
                d.rate_limit_rps,
            )
        for ip_s in ips:
            ip_t = parse_target(ip_s)
            if ip_t is None:
                continue
            for prog in self.programs:
                for r in prog.out_of_scope:
                    if r.kind == "cidr" and r.matches(ip_t):
                        return Decision(
                            DENY,
                            d.target,
                            f"{t.host} resolves to {ip_s}, which {prog.name} lists as out of scope",
                            prog.name,
                            r.source or r.pattern,
                        )
            ip = ipaddress.ip_address(ip_s)
            if any(ip in n for n in INTERNAL_NETS) and not self._ip_explicitly_in_scope(ip_t):
                return Decision(
                    ASK,
                    d.target,
                    f"{t.host} resolves to internal address {ip_s} (your own network, not the target's)",
                    d.program,
                    d.rule,
                    d.headers,
                    d.rate_limit_rps,
                )
        canonical = normalize_host(canonical) or t.host
        if canonical != t.host and registrable_domain(canonical) != registrable_domain(t.host):
            ct = parse_target(canonical)
            if ct is not None and not any(self._decide_program(p, ct).verdict == ALLOW for p in self.programs):
                return Decision(
                    ASK,
                    d.target,
                    f"{t.host} is a CNAME to {canonical}, a third party ({registrable_domain(canonical)}). "
                    "Most programs exclude third-party infrastructure.",
                    d.program,
                    d.rule,
                    d.headers,
                    d.rate_limit_rps,
                )
        return d

    def _ip_explicitly_in_scope(self, ip_t: Target) -> bool:
        return any(r.kind == "cidr" and r.matches(ip_t) for p in self.programs for r in p.in_scope)

    # -- summaries -----------------------------------------------------------
    def summary(self) -> str:
        lines = []
        for p in self.programs:
            lines.append(f"# {p.name} [{p.platform}] {p.url}".rstrip())
            for label, rules, notes in (("IN", p.in_scope, p.notes_in), ("OUT", p.out_of_scope, p.notes_out)):
                for r in rules:
                    extra = r.path if r.path_limited() else ""
                    bounty = "" if r.bounty is None else (" $" if r.bounty else " (no bounty)")
                    lines.append(f"  {label:3} {r.kind:8} {r.pattern}{extra}{bounty}")
                for n in notes:
                    lines.append(f"  {label:3} note     {n[:110]}")
            if p.rules.headers:
                lines.append(f"  headers: {p.rules.headers}")
            if p.rules.rate_limit_rps:
                lines.append(f"  rate limit: {p.rules.rate_limit_rps} req/s")
        return "\n".join(lines) or "(no programs loaded)"


def find_policy_path(start: str | os.PathLike | None = None) -> Path | None:
    env = os.environ.get("HUNTLEASH_POLICY")
    if env:
        return Path(env)
    cur = Path(start or os.getcwd()).resolve()
    for d in (cur, *cur.parents):
        for name in (".huntleash/policy.json", ".huntleash.toml"):
            if (d / name).is_file():
                return d / name
    home = Path.home() / ".config" / "huntleash" / "policy.json"
    return home if home.is_file() else None


def iter_rules(policy: Policy) -> Iterable[tuple[str, Rule]]:
    for p in policy.programs:
        for r in p.in_scope:
            yield p.name, r
