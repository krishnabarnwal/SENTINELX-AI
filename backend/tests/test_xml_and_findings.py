import pytest
from app.services.findings_engine import compute_posture_score, evaluate_assets
from app.services.xml_parser import parse_nmap_xml


SAMPLE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.95">
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="192.168.56.15" addrtype="ipv4"/>
    <hostnames><hostname name="db-test.lab.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.2p1"/></port>
      <port protocol="tcp" portid="6379"><state state="open"/><service name="redis" product="Redis" version="7.0.15"/></port>
      <port protocol="tcp" portid="23"><state state="open"/><service name="telnet" product="BusyBox telnetd"/></port>
    </ports>
    <os><osmatch name="CentOS Linux 7" accuracy="92"/></os>
  </host>
</nmaprun>
"""


def test_parse_nmap_xml_and_classify_findings():
    assets = parse_nmap_xml(SAMPLE_XML, "scan-test-1")
    assert len(assets) == 1
    assert assets[0].ip == "192.168.56.15"
    assert assets[0].hostname == "db-test.lab.local"
    assert len(assets[0].services) == 3

    evaluated, findings = evaluate_assets(assets, "scan-test-1")
    assert evaluated[0].riskLevel == "critical"
    rule_ids = {f.ruleId for f in findings}
    assert "RULE-REDIS-EXPOSED" in rule_ids
    assert "RULE-TELNET-OPEN" in rule_ids
    assert "RULE-EOL-OS" in rule_ids
    # Never fabricates CVEs
    assert all(f.cveId is None for f in findings)
    score = compute_posture_score(findings, len(evaluated))
    assert 12 <= score < 100


def test_rejects_entity_expansion_and_malformed_xml():
    with pytest.raises(ValueError):
        parse_nmap_xml("<!DOCTYPE foo [<!ENTITY xxe 'abc'>]><nmaprun/>", "scan-1")
    with pytest.raises(ValueError):
        parse_nmap_xml("<notnmap></notnmap>", "scan-1")
