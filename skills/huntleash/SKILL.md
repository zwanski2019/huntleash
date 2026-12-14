---
name: huntleash
description: Use when hunting bugs or pentesting with an AI agent on a bug bounty program. Loads the program's live scope, keeps every request in scope, applies the program's required headers and rate limits, and keeps a tamper-evident log for the report.
---

# Hunting inside scope with huntleash

Out-of-scope testing gets reports closed and accounts banned. Agents are fast and literal,
so scope has to be enforced, not remembered.

## Before the first request

1. Load the program (public programs need no account):
   `huntleash import hackerone <handle>` (or `bugcrowd`, `intigriti`, `yeswehack`).
   Private HackerOne programs: `huntleash import h1-api <handle>` with `H1_USERNAME` / `H1_TOKEN`.
2. Add what the program page asks for, for example
   `huntleash scope header "X-HackerOne-Research: <your-username>" --program hackerone:<handle>` and
   `huntleash scope rate 5 --program hackerone:<handle>`.
3. Read `huntleash scope show` and the free-text notes (banned vuln classes, test-account rules).
   Notes are not machine-enforced. Follow them yourself.

## While testing

- Route traffic through `huntleash proxy` (`HTTPS_PROXY=http://127.0.0.1:8080`) so redirects,
  tools you did not anticipate, and browser traffic are all checked at the wire.
- Run `huntleash check-cmd "<command>"` when unsure. Exit 0 = allowed, 1 = ask the human, 2 = out of scope.
- A **deny is final**. Never retry the same asset through another tool, IP spelling, redirect,
  CNAME, proxy or encoding. That is still out-of-scope testing.
- An **ask** means a human decides: bare apex of a wildcard, CNAME to a third party (Zendesk,
  Heroku, S3...), internal IPs, or a command whose targets come from stdin or a variable.
  Pass targets explicitly (`-l file`, `-u url`) so they can be checked.

## For the report

`huntleash verify-log .huntleash/evidence.jsonl` proves the activity log was not edited.
Attach it when a program asks how AI was used or what traffic you sent.
