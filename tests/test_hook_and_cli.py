import io
import json

from huntleash.cli import main as cli
from huntleash.evidence import EvidenceLog, verify
from huntleash.hook import evaluate
from huntleash.hook import main as hook_main
from huntleash.proxy import Enforcer, block_body


def test_hook_deny(acme):
    out = evaluate({"tool_name": "Bash", "tool_input": {"command": "nuclei -u https://blog.acme.com"}}, acme)
    hs = out["hookSpecificOutput"]
    assert hs["permissionDecision"] == "deny"
    assert "blog.acme.com" in hs["permissionDecisionReason"]


def test_hook_allow_is_silent(acme):
    assert evaluate({"tool_name": "Bash", "tool_input": {"command": "curl https://www.acme.com/"}}, acme) is None


def test_hook_ask_on_blind(acme):
    out = evaluate({"tool_name": "Bash", "tool_input": {"command": "cat h.txt | httpx"}}, acme)
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_hook_main_reads_policy(tmp_path, acme, monkeypatch, capsys):
    pol = tmp_path / ".huntleash" / "policy.json"
    acme.save(pol)
    payload = {"tool_name": "WebFetch", "tool_input": {"url": "http://evil.example"}, "cwd": str(tmp_path)}
    monkeypatch.delenv("HUNTLEASH_POLICY", raising=False)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    assert hook_main() == 0
    assert json.loads(capsys.readouterr().out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_cli_flow(tmp_path, fix_dir, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("HUNTLEASH_POLICY", raising=False)
    assert (
        cli(
            [
                "import",
                "hackerone",
                "acme",
                "--data",
                str(fix_dir / "hackerone_data.json"),
                "--header",
                "X-HackerOne-Research: zwanski",
                "--rate",
                "3",
            ]
        )
        == 0
    )
    assert cli(["check", "www.acme.com"]) == 0
    assert cli(["check", "blog.acme.com"]) == 2
    assert cli(["scope", "add-in", "blog.acme.com", "--program", "hackerone:acme"]) == 0
    assert cli(["check-cmd", "nmap evil.example"]) == 2
    assert cli(["scope", "show"]) == 0
    assert "X-HackerOne-Research" in capsys.readouterr().out


def test_enforcer_rate_limit_and_log(tmp_path, acme):
    now = [0.0]
    log = EvidenceLog(tmp_path / "ev.jsonl")
    enf = Enforcer(acme, log, resolver=lambda h: (h, [], ["93.184.216.34"]), clock=lambda: now[0])
    waits = [enf.check("https://www.acme.com/")[1] for _ in range(4)]
    assert waits[:2] == [0.0, 0.0] and waits[2] > 0 and waits[3] > waits[2]
    d, _ = enf.check("https://blog.acme.com/")
    assert d.verdict == "deny" and b"huntleash" in block_body(d)
    ok, n, _ = verify(log.path)
    assert ok and n == 5


def test_evidence_tamper_detected(tmp_path):
    log = EvidenceLog(tmp_path / "ev.jsonl")
    for i in range(3):
        log.append(event="request", url=f"https://a.example/{i}")
    lines = log.path.read_text().splitlines()
    lines[1] = lines[1].replace("/1", "/9")
    log.path.write_text("\n".join(lines) + "\n")
    ok, _, msg = verify(log.path)
    assert not ok and "line 2" in msg


def test_cli_search_and_doctor(tmp_path, fix_dir, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("HUNTLEASH_POLICY", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert cli(["search", "vault", "--data-dir", str(fix_dir)]) == 0
    assert "vaultprogram" in capsys.readouterr().out
    assert cli(["doctor"]) == 1  # no policy yet
    cli(["import", "hackerone", "acme", "--data", str(fix_dir / "hackerone_data.json")])
    assert cli(["doctor"]) == 0
    assert "hackerone:acme" in capsys.readouterr().out
