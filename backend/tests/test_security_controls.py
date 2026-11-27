from app.services.security_controls import build_nmap_argv, validate_and_authorize_target


ALLOWLIST = ["127.0.0.1", "localhost", "192.168.56.0/24"]


def test_allows_loopback_and_lab_subnet():
    r1 = validate_and_authorize_target("127.0.0.1", "standard_service", ALLOWLIST)
    assert r1.valid is True
    assert r1.authorized is True

    r2 = validate_and_authorize_target("192.168.56.10", "standard_service", ALLOWLIST)
    assert r2.valid is True
    assert r2.authorized is True

    r3 = validate_and_authorize_target("192.168.56.0/24", "quick_discovery", ALLOWLIST)
    assert r3.valid is True
    assert r3.authorized is True
    assert r3.estimated_hosts == 254


def test_rejects_public_internet_targets():
    r1 = validate_and_authorize_target("8.8.8.8", "standard_service", ["8.8.8.8", *ALLOWLIST])
    assert r1.valid is False
    assert r1.authorized is False

    r2 = validate_and_authorize_target("1.1.1.0/24", "standard_service", ["1.1.1.0/24"])
    assert r2.valid is False
    assert r2.authorized is False


def test_rejects_outside_allowlist_private_subnet():
    r = validate_and_authorize_target("172.16.5.10", "standard_service", ALLOWLIST)
    assert r.valid is True
    assert r.authorized is False


def test_prevents_command_and_flag_injection():
    payloads = [
        "127.0.0.1; whoami",
        "127.0.0.1 && dir",
        "127.0.0.1 | cat /etc/passwd",
        "$(calc.exe)",
        "`id`",
        "-iL /etc/passwd",
        "127.0.0.1 --script=vuln",
    ]
    for payload in payloads:
        res = validate_and_authorize_target(payload, "standard_service", ALLOWLIST)
        assert res.valid is False
        assert res.authorized is False


def test_builds_shell_safe_argv():
    argv = build_nmap_argv("nmap", "deep_version_os", "192.168.56.0/24")
    assert argv == ["nmap", "-sV", "-O", "--top-ports", "1000", "-T3", "-oX", "-", "192.168.56.0/24"]
