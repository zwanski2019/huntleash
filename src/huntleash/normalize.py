"""Turn messy target strings into canonical (scheme, host, port, path) tuples.

Agents (and attackers trying to trick agents) spell targets in many ways:
``HTTP://Example.COM.``, ``http://in-scope.com@evil.com``, ``http:\\\\evil.com``,
``http://2130706433/``, ``0x7f.1``, ``[::ffff:10.0.0.1]``. Scope checks that
compare raw strings get bypassed by all of these, so everything goes through
here first.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_*-]{1,63}(?<!-)$")


@dataclass(frozen=True)
class Target:
    """A normalised network target."""

    host: str  # lower-case hostname (punycode) or canonical IP string
    scheme: str | None = None
    port: int | None = None
    path: str = "/"
    raw: str = ""

    @property
    def ip(self) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        try:
            return ipaddress.ip_address(self.host)
        except ValueError:
            return None

    @property
    def is_ip(self) -> bool:
        return self.ip is not None

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        s = f"{self.scheme}://" if self.scheme else ""
        h = f"[{self.host}]" if ":" in self.host else self.host
        p = f":{self.port}" if self.port else ""
        return f"{s}{h}{p}{self.path if self.scheme else ''}"


def parse_loose_ipv4(text: str) -> ipaddress.IPv4Address | None:
    """Parse IPv4 the way inet_aton / browsers do.

    Accepts decimal (``2130706433``), hex (``0x7f000001``), octal parts
    (``0177.0.0.1``) and short forms (``127.1``, ``10.1.2``).
    """
    text = text.rstrip(".")
    if not text:
        return None
    parts = text.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.lower().startswith("0x"):
                n = int(part[2:] or "0", 16)
            elif len(part) > 1 and part.startswith("0"):
                n = int(part, 8)
            else:
                if not part.isdigit():
                    return None
                n = int(part, 10)
        except ValueError:
            return None
        nums.append(n)
    *head, last = nums
    if any(n > 255 for n in head):
        return None
    if last >= 256 ** (5 - len(nums)):
        return None
    value = 0
    for n in head:
        value = value * 256 + n
    value = value * 256 ** (5 - len(nums)) + last
    try:
        return ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return None


def normalize_host(host: str) -> str | None:
    """Canonicalise a host: IPs to their canonical form, names to punycode."""
    host = unquote(host).strip().strip("[]").rstrip(".").lower()
    if not host:
        return None
    # IPv6 (incl. IPv4-mapped)
    if ":" in host:
        try:
            ip6 = ipaddress.IPv6Address(host.split("%")[0])
        except ValueError:
            return None
        if ip6.ipv4_mapped:
            return str(ip6.ipv4_mapped)
        return str(ip6)
    v4 = parse_loose_ipv4(host)
    if v4 is not None:
        return str(v4)
    try:
        host = host.encode("idna").decode("ascii") if not host.isascii() else host
    except UnicodeError:
        return None
    labels = host.split(".")
    if not all(_LABEL_RE.match(lbl) for lbl in labels):
        return None
    return host


def parse_target(raw: str) -> Target | None:
    """Parse a URL, ``host``, ``host:port`` or IP into a :class:`Target`.

    Returns ``None`` when the string is clearly not a network target.
    """
    text = raw.strip().strip("'\"")
    if not text:
        return None
    # Browsers treat backslashes in http(s) URLs as slashes.
    text = text.replace("\\", "/")
    if text.startswith("//"):
        text = "http:" + text
    has_scheme = bool(_SCHEME_RE.match(text))
    if not has_scheme:
        text = "noscheme://" + text
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    scheme = parts.scheme.lower() if has_scheme else None
    netloc = parts.netloc
    # Drop userinfo: http://good.com@evil.com goes to evil.com.
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    host_part, port = netloc, None
    if netloc.startswith("["):
        end = netloc.find("]")
        if end == -1:
            return None
        host_part = netloc[1:end]
        rest = netloc[end + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
    elif netloc.count(":") == 1:
        host_part, _, port_s = netloc.partition(":")
        if port_s:
            if not port_s.isdigit():
                return None
            port = int(port_s)
    elif netloc.count(":") > 1:  # bare IPv6 without brackets
        host_part = netloc
    host = normalize_host(host_part)
    if host is None:
        return None
    if port is None and scheme in DEFAULT_PORTS:
        port = DEFAULT_PORTS[scheme]
    path = parts.path or "/"
    return Target(host=host, scheme=scheme, port=port, path=path, raw=raw)


# Small list of multi-label public suffixes, enough to group CNAME owners.
_MULTI_SUFFIXES = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.nz",
    "co.jp",
    "ne.jp",
    "com.br",
    "com.cn",
    "com.tn",
    "com.tr",
    "co.in",
    "co.za",
    "com.mx",
    "com.sg",
    "com.hk",
    "co.kr",
    "com.ar",
    "com.co",
    "com.pl",
    "github.io",
    "herokuapp.com",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "appspot.com",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "workers.dev",
    "fastly.net",
    "akamaiedge.net",
    "edgekey.net",
}


def registrable_domain(host: str) -> str:
    """Approximate eTLD+1 (no full Public Suffix List, by design: zero deps)."""
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last2 = ".".join(labels[-2:])
    if last2 in _MULTI_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last2
