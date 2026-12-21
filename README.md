<!-- mcp-name: io.github.zwanski2019/huntleash -->
# huntleash

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![MCP server](https://img.shields.io/badge/MCP-server-8A2BE2.svg)](#install-in-30-seconds)
[![Claude Code plugin](https://img.shields.io/badge/Claude_Code-plugin-D97757.svg)](#install-in-30-seconds)
[![Release](https://img.shields.io/github/v/release/zwanski2019/huntleash?include_prereleases)](https://github.com/zwanski2019/huntleash/releases)
[![GitHub stars](https://img.shields.io/github/stars/zwanski2019/huntleash?style=social)](https://github.com/zwanski2019/huntleash/stargazers)

**A scope firewall for AI hacking agents.** It pulls a bug bounty program's live scope from HackerOne, Bugcrowd, Intigriti or YesWeHack, then stops your agent from touching anything outside it. It checks at the tool call (Claude Code hook), at the wire (mitmproxy) and on request (MCP).

AI agents are fast, literal and happy to follow a redirect into someone else's infrastructure. One out-of-scope scan can get a report closed or an account banned. Scope written in a prompt gets forgotten. huntleash enforces it in code instead.

![huntleash blocking an out-of-scope target](docs/demo.gif)

<sub>Recorded against the `acme` test program in [`tests/fixtures`](tests/fixtures), hence the `--data` flags. On a real program, drop them and huntleash downloads the live scope.</sub>

## Install in 30 seconds

You need Python 3.11+ and git. [uv](https://docs.astral.sh/uv/) makes everything below a one-liner (`curl -LsSf https://astral.sh/uv/install.sh | sh`).

**Try it without installing**

```bash
uvx --from git+https://github.com/zwanski2019/huntleash huntleash --help
```

**Install the CLI**

```bash
uv tool install git+https://github.com/zwanski2019/huntleash
# or
pipx install git+https://github.com/zwanski2019/huntleash
```

**Claude Code plugin** (skill + MCP server, + hook)

```
/plugin marketplace add zwanski2019/huntleash
/plugin install huntleash@huntleash
```

This gives you the `PreToolUse` hook that blocks out-of-scope tool calls, the hunting skill and the MCP server. The hook has zero dependencies and runs even if `huntleash` is not on your PATH.

Prefer to wire it yourself? `huntleash init-claude` prints the hook and MCP entries to paste into `.claude/settings.json` and `.mcp.json`. It never edits your files.

**Wire-level enforcement** (optional, for `huntleash proxy`)

```bash
uv tool install "huntleash[proxy] @ git+https://github.com/zwanski2019/huntleash"
```

<details>
<summary><b>MCP server for Claude Code, Claude Desktop, Cursor, Windsurf, VS Code, Codex, Gemini CLI</b></summary>

**Claude Code** (MCP only, without the plugin)

```bash
claude mcp add huntleash -- uvx --from git+https://github.com/zwanski2019/huntleash huntleash mcp
```

**Claude Desktop, Cursor, Windsurf, Gemini CLI.** Add this to `claude_desktop_config.json`, `~/.cursor/mcp.json`, `~/.codeium/windsurf/mcp_config.json` or `~/.gemini/settings.json`:

```json
{
  "mcpServers": {
    "huntleash": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/zwanski2019/huntleash",
        "huntleash",
        "mcp"
      ]
    }
  }
}
```

**VS Code** (`.vscode/mcp.json`)

```json
{
  "servers": {
    "huntleash": {
      "type": "stdio",
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/zwanski2019/huntleash",
        "huntleash",
        "mcp"
      ]
    }
  }
}
```

**Codex** (`~/.codex/config.toml`)

```toml
[mcp_servers.huntleash]
command = "uvx"
args = ["--from", "git+https://github.com/zwanski2019/huntleash", "huntleash", "mcp"]
```

If you installed the CLI, `"command": "huntleash", "args": ["mcp"]` works everywhere too.

</details>

**Quickstart**

```bash
huntleash search acme                        # find the program's handle
huntleash import hackerone acme --rate 5     # load its live scope
huntleash check-cmd "nuclei -u https://blog.acme.com"
huntleash doctor                             # check that policy, hook, MCP and proxy are set up
```

```
$ huntleash import hackerone acme --header "X-HackerOne-Research: zwanski" --rate 5
imported hackerone:acme: 4 in-scope rules, 3 out-of-scope rules, 2 notes -> .huntleash/policy.json

$ huntleash check-cmd "nuclei -u https://www.acme.com -u https://blog.acme.com"
 ALLOW  https://www.acme.com   - www.acme.com is in scope for hackerone:acme (*.acme.com)
  DENY  https://blog.acme.com  - blog.acme.com is OUT of scope for hackerone:acme (blog.acme.com)

$ huntleash check "http://www.acme.com@evil.example/" "http://0xcb007142/"
  DENY  http://www.acme.com@evil.example/  - evil.example is not in any loaded program's scope
  DENY  http://0xcb007142/                 - 203.0.113.66 is OUT of scope for hackerone:acme (203.0.113.66)
```

## Why this doesn't exist yet

| | live program scope | enforces it | bypass-aware | rules (headers, rate) | evidence log |
|---|---|---|---|---|---|
| bbscope, bounty-targets-data | yes | no | - | no | no |
| Burp / Caido scope | manual | for proxied traffic | partly | no | no |
| MITM proxies with an allowlist | manual | yes | no | rate only | no |
| ScopeJudge (paper) | no | LLM judge benchmark | - | no | no |
| **huntleash** | **yes** | **hook + proxy + MCP** | **yes** | **yes** | **hash-chained** |

## What it catches

- **Out-of-scope hosts, wildcards, CIDRs and paths.** The most specific rule wins, so `*.acme.com` in scope with `blog.acme.com` out works the way the program means it, and so does the reverse.
- **Spelling tricks.** userinfo (`in-scope.com@evil.com`), backslashes, `//host`, trailing dots, percent-encoding, IDN, and integer, hex, octal and short IPs (`2130706433`, `0x7f.1`). IPv4-mapped IPv6 too.
- **DNS surprises** (`resolve = true` or `--resolve`). A subdomain that is a CNAME to a third party (Zendesk, Heroku, S3...), a name that resolves into an out-of-scope range, or one that points at your own internal network.
- **Hidden targets.** Targets inside `bash -c`, `sudo`/`timeout`/`proxychains` wrappers, `-l`/`-iL` list files, ssh `user@host`, and URLs inside inline Python. When it can't see a target (`cat hosts | httpx`, `curl $T`), it asks instead of guessing.
- **Redirects and anything you didn't anticipate.** Run with the proxy and every request and CONNECT tunnel is checked at the wire, whichever tool sent it.
- **Program rules.** Required headers are injected for in-scope hosts only, so your handle never leaks to third parties. Per-program rate limits throttle instead of failing.

Verdicts are `allow`, `deny` or `ask`. Ambiguous cases go to a human, such as the apex of a wildcard or a host-wide scan against a path-limited asset.

## Use

```bash
# 1. load scope (public programs need no account; data from arkadiyt/bounty-targets-data)
huntleash search <company or domain>        # find the handle across all 4 platforms
huntleash import hackerone <handle>          # or bugcrowd / intigriti / yeswehack (handle, id or URL)
H1_USERNAME=you H1_TOKEN=... huntleash import h1-api <private-handle>

# 2. add the program's rules
huntleash scope header "X-HackerOne-Research: you" --program hackerone:<handle>
huntleash scope rate 5 --program hackerone:<handle>
huntleash scope add-out "*.staging.acme.com" --program hackerone:<handle>
huntleash scope show

# 3. enforce
huntleash proxy                              # export HTTPS_PROXY=http://127.0.0.1:8080
huntleash check <target>...                  # exit 0 allow, 1 ask, 2 deny
huntleash check-cmd "<shell command>"

# 4. prove what your agent did
huntleash verify-log .huntleash/evidence.jsonl

# anything not working?
huntleash doctor                             # policy, DNS checks, hook, MCP SDK, mitmproxy
```

Several programs can be loaded at once. A target is allowed if any loaded program allows it, and that program's headers and rate limit apply.

Hand-written policies work too. See [`examples/policy.toml`](examples/policy.toml).

### MCP tools

`huntleash mcp` (stdio) exposes `check_target`, `check_command`, `scope_summary` and `scope_notes`. Its instructions tell the agent that a deny is final. It works with Claude Desktop, Claude Code, Cursor, Codex and anything else that speaks MCP.

### Evidence log

The proxy appends every request, verdict and response to `.huntleash/evidence.jsonl`. Each line carries the SHA-256 of the line before it, so editing or deleting a line breaks the chain. Attach the log when a program asks how you used AI or what traffic you sent.

## Limits

- Free-text scope ("no DoS", "only accounts you own") is kept as notes and shown to the agent. It is not enforced.
- The registrable-domain check uses a short built-in suffix list rather than the full Public Suffix List (zero dependencies by design).
- The hook sees what the tool call says. The proxy sees what actually goes out. Use both.
- Platform scope pages are the source of truth. bounty-targets-data refreshes hourly, but read the program page before you start.

## Credits

Public scope data comes from [arkadiyt/bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data).

## Authorization and operational limits

huntleash is a technical enforcement layer, not a substitute for reading the current program policy or obtaining permission. Import fresh scope before each engagement, verify asset ownership and exclusions, and treat ambiguous decisions as a reason to stop and ask a human. Free-text restrictions are retained as notes and are not automatically enforced; review them before testing.

Use the hook and network proxy together where possible: command inspection cannot observe every runtime request, while a proxy cannot inspect traffic that bypasses it. Do not assume an agent is contained if it can use an unmonitored network path. Validate deployment and routing in a controlled environment before relying on it for an engagement.

## Contributing and reporting

Contributions should include regression tests for allow, deny, and ask outcomes, including URL normalization and redirect cases. For security reports, use private vulnerability reporting where available and include a minimal sanitized reproducer. Do not disclose bypass details publicly before a fix is available.

## Project discovery

**Suggested GitHub topics:** scope-enforcement, bug-bounty, ai-agents, mcp, claude-code, mitmproxy, python, application-security

For issues, include a minimal reproduction, expected versus actual behavior, relevant version information, and sanitized evidence. Please read the license before reuse or redistribution.

## Refreshing scope safely

- **Read the complete program policy directly.** Imported free-text instructions may be truncated or omitted, and notes shown by `scope show` may also be truncated. Do not rely on imported notes as a complete record of restrictions; review the current program page, exclusions, and testing rules before every engagement.
- **Force a fresh scope download when needed.** Public scope imports may reuse a local cache for up to six hours. To force a fresh download, remove the relevant `{platform}_data.json` file from the cache directory (default `~/.cache/huntleash`, or the directory configured by `HUNTLEASH_CACHE`) before importing. Always compare the result with the live program page.
- **Reapply manual controls after re-import.** Importing replaces the stored program entry. Re-add and verify any manual out-of-scope exclusions, required headers, and rate limits with `scope add-out`, `scope header`, `scope rate`, and `scope show` after each refresh.
- **Restart the proxy after policy changes.** The running proxy loads its policy at startup. Stop and restart it after importing or editing scope, then verify the active routing and policy before sending target traffic.

## More tools by @zwanski2019

- [forkgap](https://github.com/zwanski2019/forkgap): find the forks, release branches and vendored copies a security fix never reached
- [patchsiblings](https://github.com/zwanski2019/patchsiblings): learn bug patterns from a repo's own security fixes and find the unfixed siblings at HEAD
- [racepwn](https://github.com/zwanski2019/racepwn): HTTP/2 single-packet race condition harness (last-byte sync)
- [ssrfmap](https://github.com/zwanski2019/ssrfmap): blind SSRF detection with Interactsh out-of-band callback correlation
- [subtak](https://github.com/zwanski2019/subtak): subdomain takeover verification scanner
- [routez](https://github.com/zwanski2019/routez): API route fuzzer with a recon playbook engine and web GUI

## License

MIT © Mohamed Zwanski ([@zwanski2019](https://github.com/zwanski2019))
