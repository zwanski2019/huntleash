from pathlib import Path

import pytest

from huntleash.importers import import_btd
from huntleash.policy import Policy

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def acme() -> Policy:
    prog = import_btd("hackerone", "acme", str(FIX / "hackerone_data.json"))
    prog.rules.headers = {"X-HackerOne-Research": "zwanski"}
    prog.rules.rate_limit_rps = 2
    return Policy(programs=[prog])


@pytest.fixture
def fix_dir() -> Path:
    return FIX
