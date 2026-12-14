import pytest

from huntleash.normalize import parse_loose_ipv4, parse_target, registrable_domain


@pytest.mark.parametrize(
    "raw,ip",
    [
        ("2130706433", "127.0.0.1"),
        ("0x7f000001", "127.0.0.1"),
        ("0177.0.0.1", "127.0.0.1"),
        ("127.1", "127.0.0.1"),
        ("10.1.2", "10.1.0.2"),
        ("0xcb.0x0.0x71.0x2a", "203.0.113.42"),
    ],
)
def test_loose_ipv4(raw, ip):
    assert str(parse_loose_ipv4(raw)) == ip


@pytest.mark.parametrize("raw", ["256.1.1.1", "1.2.3.4.5", "abc", "1..2"])
def test_loose_ipv4_rejects(raw):
    assert parse_loose_ipv4(raw) is None


@pytest.mark.parametrize(
    "raw,host",
    [
        ("HTTPS://API.Acme.COM./x", "api.acme.com"),
        ("http://api.acme.com@evil.example/", "evil.example"),
        ("http://user:pw@evil.example:8443/", "evil.example"),
        ("https:\\\\evil.example\\path", "evil.example"),
        ("//evil.example/x", "evil.example"),
        ("http://[::ffff:203.0.113.5]/", "203.0.113.5"),
        ("http://%65vil.example/", "evil.example"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("evil.example:8080", "evil.example"),
    ],
)
def test_parse_target_host(raw, host):
    assert parse_target(raw).host == host


def test_ports_and_paths():
    t = parse_target("https://a.example/x/y?q=1")
    assert (t.scheme, t.port, t.path) == ("https", 443, "/x/y")
    assert parse_target("a.example:8443").port == 8443


def test_registrable_domain():
    assert registrable_domain("a.b.acme.com") == "acme.com"
    assert registrable_domain("x.acme.co.uk") == "acme.co.uk"
    assert registrable_domain("foo.zendesk.com") == "zendesk.com"
