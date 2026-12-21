# Changelog

## Unreleased

### Added

- CONTRIBUTING.md, issue forms, pull request template and a social preview image.

## 0.2.0 (2026-12-20)

### Added

- `huntleash search <term>`: find a program's handle by company name, handle or in-scope asset, across HackerOne, Bugcrowd, Intigriti and YesWeHack.
- `huntleash doctor`: checks the policy, DNS checks, the Claude Code hook, the MCP SDK and mitmproxy, and says what to fix.
- One-line install with `uvx` / `uv tool install` / `pipx`, straight from git.
- Copy-paste MCP setup for Claude Code, Claude Desktop, Cursor, Windsurf, VS Code, Codex and Gemini CLI.
- The Claude Code plugin now starts the MCP server too (plugin `.mcp.json`).
- `python -m huntleash` works.
- `server.json` for the official MCP Registry.
- Demo GIF recorded from real output, badges, SECURITY.md.

### Changed

- The MCP SDK is now a regular dependency, so `huntleash mcp` works right after install.

### Fixed

- `huntleash proxy` now finds mitmproxy when it was installed as an extra with `uv tool` or `pipx`, where it isn't on your PATH.

## 0.1.0 (2026-12-14)

First release. Scope firewall for AI hacking agents: scope import from 4 platforms, Claude Code hook, mitmproxy enforcer, MCP server, hash-chained evidence log.
