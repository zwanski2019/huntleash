import pytest

from huntleash.importers import find_program, import_btd, load_btd, program_from_h1_api
from huntleash.policy import ALLOW, DENY, Policy


def test_bugcrowd(fix_dir):
    prog = import_btd("bugcrowd", "coindata-mbb", str(fix_dir / "bugcrowd_data.json"))
    pol = Policy(programs=[prog])
    assert pol.decide("http://data-api.coin.example/v1").verdict == ALLOW
    assert pol.decide("https://www.coin.example/").verdict == DENY


def test_intigriti_placeholder_becomes_wildcard(fix_dir):
    prog = import_btd("intigriti", "vaultprogram", str(fix_dir / "intigriti_data.json"))
    pol = Policy(programs=[prog])
    assert pol.decide("https://mytenant.vault.example/").verdict == ALLOW
    assert pol.decide("https://events.vault.example/api/v1/x").verdict == ALLOW
    assert pol.decide("status.vault.example").verdict == DENY


def test_yeswehack_free_text_kept_as_notes(fix_dir):
    prog = import_btd("ywh", "cloudy", str(fix_dir / "yeswehack_data.json"))
    assert len(prog.in_scope) == 1
    assert "Denial of service attacks" in prog.notes_out
    pol = Policy(programs=[prog])
    assert pol.decide("https://wiki.cloudy.example/").verdict == DENY  # default deny


def test_lookup_by_url_and_errors(fix_dir):
    data = load_btd("hackerone", str(fix_dir / "hackerone_data.json"))
    assert find_program("hackerone", data, "https://hackerone.com/acme")["handle"] == "acme"
    with pytest.raises(LookupError):
        find_program("hackerone", data, "nope")
    with pytest.raises(ValueError):
        import_btd("myspace", "x", str(fix_dir / "hackerone_data.json"))


def test_h1_api_payload():
    payload = {
        "attributes": {"handle": "priv"},
        "relationships": {
            "structured_scopes": {
                "data": [
                    {
                        "attributes": {
                            "asset_identifier": "*.priv.example",
                            "asset_type": "WILDCARD",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                        }
                    },
                    {
                        "attributes": {
                            "asset_identifier": "legacy.priv.example",
                            "asset_type": "URL",
                            "eligible_for_submission": False,
                        }
                    },
                ]
            }
        },
    }
    pol = Policy(programs=[program_from_h1_api("priv", payload)])
    assert pol.decide("app.priv.example").verdict == ALLOW
    assert pol.decide("legacy.priv.example").verdict == DENY


def test_search_programs(fix_dir):
    from huntleash.importers import search_programs

    hits = search_programs("acme", data_dir=str(fix_dir))
    assert hits[0]["platform"] == "hackerone" and hits[0]["handle"] == "acme" and hits[0]["match"] == "name"
    by_asset = search_programs("coin.example", data_dir=str(fix_dir))
    assert [(h["platform"], h["match"]) for h in by_asset] == [("bugcrowd", "asset")]
    assert search_programs("nothing-like-this", data_dir=str(fix_dir)) == []
