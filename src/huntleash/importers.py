"""Import program scope from bug bounty platforms.

Two sources are supported:

* ``bounty-targets-data`` (https://github.com/arkadiyt/bounty-targets-data):
  public, hourly-refreshed scope dumps for HackerOne, Bugcrowd, Intigriti and
  YesWeHack. No account needed.
* The HackerOne Hacker API, for private programs you are invited to
  (needs ``H1_USERNAME`` and ``H1_TOKEN``).
"""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.request
from pathlib import Path
from typing import Any

from .policy import Program, rules_from_asset

BTD_URL = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/{platform}_data.json"
PLATFORMS = ("hackerone", "bugcrowd", "intigriti", "yeswehack")
ALIASES = {"h1": "hackerone", "bc": "bugcrowd", "ywh": "yeswehack", "int": "intigriti"}
CACHE_DIR = Path(os.environ.get("HUNTLEASH_CACHE", Path.home() / ".cache" / "huntleash"))
UA = "huntleash (+https://github.com/zwanski2019/huntleash)"


def platform_name(name: str) -> str:
    name = ALIASES.get(name.lower(), name.lower())
    if name not in PLATFORMS:
        raise ValueError(f"unknown platform {name!r}; use one of {', '.join(PLATFORMS)}")
    return name


def load_btd(platform: str, data_file: str | None = None, max_age: int = 6 * 3600) -> list[dict]:
    """Load a bounty-targets-data dump, from a file or a cached download."""
    if data_file:
        return json.loads(Path(data_file).read_text())
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cached = CACHE_DIR / f"{platform}_data.json"
    if not cached.exists() or time.time() - cached.stat().st_mtime > max_age:
        req = urllib.request.Request(BTD_URL.format(platform=platform), headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=120) as r:
            cached.write_bytes(r.read())
    return json.loads(cached.read_text())


def _program_key(platform: str, entry: dict) -> set[str]:
    keys = {str(entry.get(k, "")).lower() for k in ("handle", "id", "name", "company_handle")}
    url = str(entry.get("url", "")).rstrip("/").lower()
    if url:
        keys.add(url)
        keys.add(url.rsplit("/", 1)[-1])
        if platform == "intigriti" and "/programs/" in url:
            keys.add(url.split("/programs/", 1)[1].split("/")[0])
    return {k for k in keys if k}


def find_program(platform: str, data: list[dict], handle: str) -> dict:
    h = handle.lower().rstrip("/")
    for entry in data:
        if h in _program_key(platform, entry):
            return entry
    close = [e.get("handle") or e.get("id") or e.get("name") for e in data if h in " ".join(_program_key(platform, e))][
        :5
    ]
    hint = f" Close matches: {', '.join(map(str, close))}" if close else ""
    raise LookupError(f"program {handle!r} not found on {platform}.{hint}")


def search_programs(
    term: str, platforms: tuple[str, ...] = PLATFORMS, data_dir: str | None = None, limit: int = 20
) -> list[dict]:
    """Find public programs by name, handle or in-scope asset, across platforms."""
    t = term.lower()
    hits: list[dict] = []
    for platform in platforms:
        path = f"{data_dir}/{platform}_data.json" if data_dir else None
        for e in load_btd(platform, path):
            keys = " ".join(_program_key(platform, e))
            assets = " ".join(
                str(a.get("asset_identifier") or a.get("uri") or a.get("target") or a.get("endpoint") or "")
                for a in e.get("targets", {}).get("in_scope", [])
            ).lower()
            where = "name" if t in keys else ("asset" if t in assets else None)
            if where:
                handle = e.get("handle") or e.get("id") or str(e.get("url", "")).rstrip("/").rsplit("/", 1)[-1]
                bounty = e.get("offers_bounties", e.get("max_bounty", e.get("max_payout")))
                hits.append(
                    {
                        "platform": platform,
                        "handle": handle,
                        "name": str(e.get("name", "")).strip(),
                        "match": where,
                        "bounty": bool(bounty) if bounty is not None else None,
                        "in_scope": len(e.get("targets", {}).get("in_scope", [])),
                    }
                )
    hits.sort(key=lambda h: (h["match"] != "name", h["platform"], h["handle"]))
    return hits[:limit]


def _asset_fields(platform: str, a: dict) -> tuple[str, bool | None]:
    if platform == "hackerone":
        return a.get("asset_identifier", ""), a.get("eligible_for_bounty")
    if platform == "bugcrowd":
        return a.get("uri") or a.get("target") or a.get("ipAddress") or "", None
    if platform == "intigriti":
        return a.get("endpoint", ""), None
    return a.get("target", ""), None


def program_from_btd(platform: str, entry: dict) -> Program:
    platform = platform_name(platform)
    slug = str(entry.get("url", "")).rstrip("/").rsplit("/", 1)[-1] if platform == "bugcrowd" else ""
    name = entry.get("handle") or entry.get("id") or slug or str(entry.get("name", "program")).strip()
    prog = Program(name=f"{platform}:{name}", platform=platform, url=entry.get("url", ""))
    targets = entry.get("targets", {})
    for side, bucket, notes in (
        ("in_scope", prog.in_scope, prog.notes_in),
        ("out_of_scope", prog.out_of_scope, prog.notes_out),
    ):
        for a in targets.get(side, []):
            text, bounty = _asset_fields(platform, a)
            if not text:
                continue
            if platform == "hackerone" and a.get("asset_type") not in (
                None,
                "URL",
                "WILDCARD",
                "CIDR",
                "IP_ADDRESS",
                "API",
                "OTHER",
            ):
                notes.append(f"{a.get('asset_type')}: {text}")
                continue
            rules = rules_from_asset(text, bounty=bounty)
            if rules:
                bucket.extend(rules)
            else:
                notes.append(text)
            if platform == "hackerone" and a.get("instruction") and side == "in_scope":
                notes.append(f"{text}: {a['instruction'][:300]}")
    return prog


def import_btd(platform: str, handle: str, data_file: str | None = None) -> Program:
    platform = platform_name(platform)
    return program_from_btd(platform, find_program(platform, load_btd(platform, data_file), handle))


# ---------------------------------------------------------------------------
# HackerOne Hacker API (private programs)
# ---------------------------------------------------------------------------
def program_from_h1_api(handle: str, payload: dict[str, Any]) -> Program:
    attrs = payload.get("attributes", {})
    prog = Program(
        name=f"hackerone:{attrs.get('handle', handle)}",
        platform="hackerone",
        url=f"https://hackerone.com/{attrs.get('handle', handle)}",
    )
    scopes = payload.get("relationships", {}).get("structured_scopes", {}).get("data", [])
    for s in scopes:
        a = s.get("attributes", {})
        text = a.get("asset_identifier", "")
        in_scope = a.get("eligible_for_submission", True)
        bucket, notes = (prog.in_scope, prog.notes_in) if in_scope else (prog.out_of_scope, prog.notes_out)
        rules = rules_from_asset(text, bounty=a.get("eligible_for_bounty"))
        (bucket.extend(rules) if rules else notes.append(f"{a.get('asset_type', '')}: {text}"))
    return prog


def import_h1_api(handle: str) -> Program:
    user, token = os.environ.get("H1_USERNAME"), os.environ.get("H1_TOKEN")
    if not user or not token:
        raise RuntimeError("set H1_USERNAME and H1_TOKEN (HackerOne > Settings > API token)")
    auth = base64.b64encode(f"{user}:{token}".encode()).decode()
    req = urllib.request.Request(
        f"https://api.hackerone.com/v1/hackers/programs/{handle}",
        headers={"Authorization": f"Basic {auth}", "Accept": "application/json", "User-Agent": UA},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        payload = json.loads(r.read())
    return program_from_h1_api(handle, payload)
