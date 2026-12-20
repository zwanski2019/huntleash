import pytest

from huntleash.policy import ALLOW, ASK, DENY, Policy, Program, rules_from_asset


@pytest.mark.parametrize(
    "target,verdict",
    [
        ("https://www.acme.com/login", ALLOW),
        ("deep.sub.acme.com", ALLOW),
        ("api.acme.io", ALLOW),
        ("https://blog.acme.com/", DENY),  # OOS host beats wildcard
        ("vpn.corp.acme.com", DENY),  # OOS wildcard more specific
        ("203.0.113.10", ALLOW),
        ("203.0.113.66", DENY),  # OOS single IP inside in-scope CIDR
        ("http://www.acme.com@evil.example/", DENY),  # userinfo trick
        ("http://3405803786/", ALLOW),  # 203.0.113.10 as an integer
        ("http://0xcb007142/", DENY),  # 203.0.113.66 in hex
        ("evil.example", DENY),
        ("acme.com", ASK),  # apex of *.acme.com is ambiguous
        ("https://partners.acme.net/portal/users", ALLOW),
        ("https://partners.acme.net/portal/users/123", ALLOW),  # child path
        ("https://partners.acme.net/portal-admin", DENY),  # "/portal" prefix without the slash is not in scope
        ("https://partners.acme.net/portal/users/../admin", DENY),  # dot-segment traversal
        ("https://partners.acme.net/portal/users/%2e%2e/admin", DENY),  # encoded traversal
        ("https://partners.acme.net/portal/users/%252e%252e/admin", DENY),  # double-encoded traversal
        ("https://partners.acme.net/portal/users%2f..%2fadmin", DENY),  # encoded separators
        ("https://partners.acme.net/admin", DENY),  # outside allowed path
        ("partners.acme.net", ASK),  # host-wide action vs path-limited scope
    ],
)
def test_decisions(acme, target, verdict):
    assert acme.decide(target).verdict == verdict, acme.decide(target).reason


def test_headers_and_rate_returned(acme):
    d = acme.decide("https://www.acme.com/")
    assert d.headers == {"X-HackerOne-Research": "zwanski"}
    assert d.rate_limit_rps == 2


def test_apex_flag(acme):
    acme.wildcard_includes_apex = True
    assert acme.decide("acme.com").verdict == ALLOW


def test_non_web_assets_become_notes(acme):
    prog = acme.programs[0]
    assert any("GOOGLE_PLAY_APP_ID" in n for n in prog.notes_in)


def test_rules_from_asset_variants():
    assert [r.kind for r in rules_from_asset("a.example, b.example")] == ["host", "host"]
    assert rules_from_asset("*.x.example")[0].kind == "wildcard"
    r = rules_from_asset("<your-tenant>.app.example")[0]
    assert (r.kind, r.pattern) == ("wildcard", "*.app.example")
    assert rules_from_asset("10.0.0.0/8")[0].kind == "cidr"
    assert rules_from_asset("192.0.2.0-192.0.2.255")[0].pattern == "192.0.2.0/24"
    assert rules_from_asset("Denial of service attacks") == []
    assert rules_from_asset("Other subdomains on cloudy.example (wiki.cloudy.example)") == []


def test_multi_program_allow_wins(acme):
    other = Program(name="other", in_scope=rules_from_asset("evil.example"))
    acme.programs.append(other)
    assert acme.decide("evil.example").verdict == ALLOW


def test_roundtrip(tmp_path, acme):
    p = tmp_path / "policy.json"
    acme.save(p)
    again = Policy.load(p)
    assert again.decide("blog.acme.com").verdict == DENY
    assert again.decide("www.acme.com").headers == {"X-HackerOne-Research": "zwanski"}


def test_toml_policy(tmp_path):
    p = tmp_path / ".huntleash.toml"
    p.write_text("""
[program.mine]
in = ["*.target.example", "198.51.100.0/24"]
out = ["admin.target.example", "No DoS"]
headers = { "X-Bug-Bounty" = "zwanski" }
rate_limit_rps = 5
""")
    pol = Policy.load(p)
    assert pol.decide("www.target.example").verdict == ALLOW
    assert pol.decide("admin.target.example").verdict == DENY
    assert pol.programs[0].notes_out == ["No DoS"]


def _resolver(table):
    def r(host):
        if host not in table:
            raise OSError("NXDOMAIN")
        return table[host]

    return r


def test_resolution_checks(acme):
    acme.resolve = True
    res = _resolver(
        {
            "help.acme.com": ("acme.zendesk.com", ["help.acme.com"], ["104.16.0.1"]),
            "dev.acme.com": ("dev.acme.com", [], ["127.0.0.1"]),
            "edge.acme.com": ("edge.acme.com", [], ["203.0.113.66"]),
            "www.acme.com": ("www.acme.com", [], ["93.184.216.34"]),
        }
    )
    assert acme.decide("help.acme.com", res).verdict == ASK  # CNAME to third party
    assert "zendesk.com" in acme.decide("help.acme.com", res).reason
    assert acme.decide("dev.acme.com", res).verdict == ASK  # internal IP
    assert acme.decide("edge.acme.com", res).verdict == DENY  # resolves into OOS IP
    assert acme.decide("www.acme.com", res).verdict == ALLOW
    assert acme.decide("gone.acme.com", res).verdict == ASK  # NXDOMAIN
