# Contributing to huntleash

Bug reports, fixes and new detection cases are welcome.

## Dev setup

Python 3.11+.

```bash
git clone https://github.com/zwanski2019/huntleash
cd huntleash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Before you open a PR

```bash
ruff check src tests
pytest -q
huntleash --help
```

CI runs the same lint and tests on Python 3.11, 3.12 and 3.13.

A fix to scope matching needs a regression test for the verdict it changes (`allow`, `deny` or `ask`), including the bypass spelling that triggered it.

## Where things live

| Path | What it does |
|---|---|
| `src/huntleash/importers.py` | Scope import from HackerOne, Bugcrowd, Intigriti, YesWeHack |
| `src/huntleash/policy.py` | Policy model and allow / deny / ask decisions |
| `src/huntleash/normalize.py` | URL and host normalisation (userinfo, IP encodings, IDN...) |
| `src/huntleash/extract.py` | Pulls targets out of shell commands |
| `src/huntleash/hook.py` | Claude Code `PreToolUse` hook |
| `src/huntleash/proxy.py`, `mitm_addon.py` | mitmproxy enforcement |
| `src/huntleash/evidence.py` | Hash-chained evidence log |
| `src/huntleash/mcp_server.py` | MCP server |
| `skills/huntleash` | Claude Code skill |
| `tests/fixtures` | Offline copies of platform scope data (`acme` test program) |

## Ground rules

- One change per PR. Keep the diff small and say how you tested it.
- Tests and fixtures use placeholder targets (`example.com`, `acme`, documentation IP ranges). Never commit real program data, tokens or third-party output.
- Update `CHANGELOG.md` under a new "Unreleased" heading when behaviour or flags change.
- Security issues in huntleash itself go through [private vulnerability reporting](https://github.com/zwanski2019/huntleash/security/advisories/new), not public issues. See [SECURITY.md](SECURITY.md).

By contributing you agree that your work is released under the project's [MIT license](LICENSE).
