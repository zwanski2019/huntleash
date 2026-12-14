from huntleash.extract import extract_from_command, extract_from_tool_input


def t(cmd, **kw):
    return extract_from_command(cmd, **kw).targets


def test_urls_anywhere():
    assert t("python3 -c \"import requests; requests.get('https://evil.example/x')\"") == ["https://evil.example/x"]


def test_nmap_positionals_and_flags():
    assert t("nmap -sV -p 443,8443 -oN out.txt scanme.example 198.51.100.0/24") == ["scanme.example", "198.51.100.0/24"]


def test_curl_header_not_target():
    targets = t('curl -s -H "Host: internal.example" -u admin:pw https://api.acme.com/v1')
    assert targets == ["https://api.acme.com/v1"]


def test_list_file(tmp_path):
    f = tmp_path / "hosts.txt"
    f.write_text("a.acme.com\n# comment\nevil.example\n")
    assert t(f"httpx -l {f} -silent") == ["a.acme.com", "evil.example"]


def test_pipeline_blind_spot():
    ex = extract_from_command("cat hosts.txt | httpx -silent | nuclei -t cves/")
    assert ex.targets == []
    assert len(ex.blind) == 2


def test_variable_blind_spot():
    ex = extract_from_command("curl $TARGET")
    assert ex.blind


def test_nested_shell_and_wrappers():
    assert t("sudo timeout 30 bash -c 'nmap -Pn evil.example'") == ["evil.example"]
    assert t("FOO=1 proxychains4 sqlmap -u 'https://x.acme.com/?id=1' --batch") == ["https://x.acme.com/?id=1"]


def test_ssh_userhost():
    assert t("ssh -i key.pem root@10.0.0.5") == ["10.0.0.5"]


def test_files_are_not_targets(tmp_path):
    (tmp_path / "evil.sh").write_text("x")
    assert t("nuclei -u evil.sh", cwd=str(tmp_path)) == []
    assert t("nmap -iL targets.txt") == []


def test_non_network_tools_ignored():
    assert t("grep -r acme.com src/ && git log") == []


def test_tool_input_shapes():
    ex = extract_from_tool_input("WebFetch", {"url": "https://evil.example", "prompt": "x"})
    assert ex.targets == ["https://evil.example"]
    ex = extract_from_tool_input("mcp__scanner__scan", {"target": "evil.example", "ports": "80"})
    assert ex.targets == ["evil.example"]
    ex = extract_from_tool_input("mcp__ssh__exec", {"command": "nmap 10.0.0.1"})
    assert ex.targets == ["10.0.0.1"]
    assert extract_from_tool_input("Read", {"file_path": "/etc/hosts"}).targets == []
