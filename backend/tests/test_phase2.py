"""Expanded test suite for SentinelX AI backend — Phase 2."""
import pytest
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient
from app.main import app
from app.services.security_controls import validate_and_authorize_target, build_nmap_argv
from app.services.xml_parser import parse_nmap_xml
from app.services.findings_engine import compute_posture_score, evaluate_assets, NullAdvisoryProvider
from app.models.schemas import Finding, Asset, ScanRecord

client = TestClient(app)

ALLOWLIST = ["127.0.0.1", "localhost", "192.168.56.0/24", "10.10.0.0/24"]


# ───── Security Controls ─────

class TestSecurityControls:
    def test_allows_loopback(self):
        r = validate_and_authorize_target("127.0.0.1", "standard_service", ALLOWLIST)
        assert r.valid and r.authorized

    def test_allows_hostname_in_allowlist(self):
        r = validate_and_authorize_target("localhost", "quick_discovery", ALLOWLIST)
        assert r.valid and r.authorized

    def test_allows_cidr_subnet(self):
        r = validate_and_authorize_target("192.168.56.0/24", "quick_discovery", ALLOWLIST)
        assert r.valid and r.authorized and r.estimated_hosts == 254

    def test_allows_ip_within_allowlisted_cidr(self):
        r = validate_and_authorize_target("10.10.0.42", "port_audit_top1000", ALLOWLIST)
        assert r.valid and r.authorized

    def test_rejects_public_ipv4(self):
        r = validate_and_authorize_target("8.8.8.8", "standard_service", ["8.8.8.8"])
        assert not r.valid

    def test_rejects_public_cidr(self):
        r = validate_and_authorize_target("1.1.1.0/24", "standard_service", ["1.1.1.0/24"])
        assert not r.valid

    def test_rejects_outside_allowlist(self):
        r = validate_and_authorize_target("172.16.5.10", "standard_service", ALLOWLIST)
        assert r.valid and not r.authorized

    def test_rejects_cidr_too_broad(self):
        r = validate_and_authorize_target("192.168.0.0/16", "quick_discovery", ["192.168.0.0/16"])
        assert not r.valid

    def test_rejects_empty_target(self):
        r = validate_and_authorize_target("", "standard_service", ALLOWLIST)
        assert not r.valid

    @pytest.mark.parametrize("payload", [
        "127.0.0.1; whoami",
        "127.0.0.1 && dir",
        "127.0.0.1 | cat /etc/passwd",
        "$(calc.exe)",
        "`id`",
        "-iL /etc/passwd",
        "127.0.0.1 --script=vuln",
        "127.0.0.1\nwhoami",
        "127.0.0.1\twhoami",
        "test'test",
        'test"test',
    ])
    def test_injection_payloads(self, payload):
        r = validate_and_authorize_target(payload, "standard_service", ALLOWLIST)
        assert not r.valid and not r.authorized

    def test_shell_safe_argv(self):
        argv = build_nmap_argv("nmap", "deep_version_os", "192.168.56.0/24")
        assert argv == ["nmap", "-sV", "-O", "--top-ports", "1000", "-T3", "-oX", "-", "192.168.56.0/24"]


# ───── XML Parser ─────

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
</nmaprun>"""


class TestXmlParser:
    def test_parses_valid_xml(self):
        assets = parse_nmap_xml(SAMPLE_XML, "scan-test-1")
        assert len(assets) == 1
        assert assets[0].ip == "192.168.56.15"
        assert assets[0].hostname == "db-test.lab.local"
        assert len(assets[0].services) == 3

    def test_rejects_xxe(self):
        with pytest.raises(ValueError, match="entity"):
            parse_nmap_xml("<!DOCTYPE foo [<!ENTITY xxe 'abc'>]><nmaprun/>", "scan-1")

    def test_rejects_non_nmaprun_root(self):
        with pytest.raises(ValueError, match="root element"):
            parse_nmap_xml("<notnmap></notnmap>", "scan-1")

    def test_rejects_oversized_xml(self):
        with pytest.raises(ValueError, match="size"):
            parse_nmap_xml("x" * (5 * 1024 * 1024 + 1), "scan-1")

    def test_skips_down_hosts(self):
        xml = '<?xml version="1.0"?><nmaprun><host><status state="down"/><address addr="192.168.56.1" addrtype="ipv4"/></host></nmaprun>'
        assets = parse_nmap_xml(xml, "scan-1")
        assert len(assets) == 0

    def test_skips_filtered_ports(self):
        xml = '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.168.56.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="filtered"/><service name="http"/></port></ports></host></nmaprun>'
        assets = parse_nmap_xml(xml, "scan-1")
        assert len(assets) == 1
        assert len(assets[0].services) == 0

    def test_extracts_cpe(self):
        xml = '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.168.56.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.2p1"><cpe>cpe:/a:openbsd:openssh:9.2p1</cpe></service></port></ports></host></nmaprun>'
        assets = parse_nmap_xml(xml, "scan-1")
        assert assets[0].services[0].cpe == "cpe:/a:openbsd:openssh:9.2p1"


# ───── Findings Engine ─────

class TestFindingsEngine:
    def test_classify_critical_risk(self):
        assets = parse_nmap_xml(SAMPLE_XML, "scan-test-1")
        evaluated, findings = evaluate_assets(assets, "scan-test-1")
        rule_ids = {f.ruleId for f in findings}
        assert "RULE-REDIS-EXPOSED" in rule_ids
        assert "RULE-TELNET-OPEN" in rule_ids
        assert "RULE-EOL-OS" in rule_ids
        assert evaluated[0].riskLevel == "critical"

    def test_no_fabricated_cves(self):
        assets = parse_nmap_xml(SAMPLE_XML, "scan-test-1")
        _, findings = evaluate_assets(assets, "scan-test-1")
        # Without advisory provider, no CVEs should be assigned
        deterministic = [f for f in findings if not f.ruleId.startswith("RULE-NVD")]
        assert all(f.cveId is None for f in deterministic)

    def test_posture_score_range(self):
        assets = parse_nmap_xml(SAMPLE_XML, "scan-test-1")
        _, findings = evaluate_assets(assets, "scan-test-1")
        score = compute_posture_score(findings, len(assets))
        assert 12 <= score <= 99

    def test_posture_score_no_findings(self):
        # Score capped at 99 when assets exist (never claims perfect 100)
        assert compute_posture_score([], 5) == 99
        assert compute_posture_score([], 0) == 100

    def test_null_advisory_provider(self):
        p = NullAdvisoryProvider()
        assert p.lookup("OpenSSH", "9.2p1", None) == []

    def test_advisory_findings_wired(self):
        """When advisory provider returns results, findings should include them."""
        mock_provider = MagicMock()
        mock_provider.lookup.return_value = [
            {
                "cveId": "CVE-2023-12345",
                "description": "Test vulnerability",
                "cvssScore": 7.5,
                "cvssSource": "CVSS V31",
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-12345"],
                "matchConfidence": "keyword",
            }
        ]
        xml = '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.168.56.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.2p1"/></port></ports></host></nmaprun>'
        assets = parse_nmap_xml(xml, "scan-adv")
        _, findings = evaluate_assets(assets, "scan-adv", advisory_provider=mock_provider)
        advisory_findings = [f for f in findings if f.classification == "potential_vulnerability"]
        assert len(advisory_findings) >= 1
        assert advisory_findings[0].cveId == "CVE-2023-12345"
        assert advisory_findings[0].cvssScore == 7.5

    def test_findings_sorted_by_severity(self):
        assets = parse_nmap_xml(SAMPLE_XML, "scan-test-1")
        _, findings = evaluate_assets(assets, "scan-test-1")
        sev_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        sevs = [sev_order[f.severity] for f in findings]
        assert sevs == sorted(sevs, reverse=True)


# ───── API Endpoints ─────

class TestApiEndpoints:
    def test_health_returns_all_fields(self):
        r = client.get("/api/v1/health")
        assert r.status_code == 200
        data = r.json()
        for key in ("status", "nmapAvailable", "nmapVersion", "aiAvailable", "aiModel", "databaseConnected", "databaseType", "authorizedTargets"):
            assert key in data

    def test_validate_blocks_injection(self):
        r = client.post("/api/v1/scans/validate", json={"target": "127.0.0.1; rm -rf /", "profile": "standard_service"})
        assert r.status_code == 200
        assert r.json()["valid"] is False

    def test_start_scan_requires_confirmation(self):
        r = client.post("/api/v1/scans", json={"target": "127.0.0.1", "profile": "quick_discovery", "authorizedConfirmed": False})
        assert r.status_code == 403

    def test_xml_import_success(self):
        xml = '<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/><address addr="192.168.56.99" addrtype="ipv4"/><ports><port protocol="tcp" portid="2375"><state state="open"/><service name="docker" product="Docker Engine"/></port></ports></host></nmaprun>'
        r = client.post("/api/v1/scans/import-xml", json={"xmlContent": xml, "scanName": "Test Import"})
        assert r.status_code == 200
        data = r.json()
        assert data["scan"]["hostsUp"] == 1
        assert any(f["severity"] == "critical" for f in data["findings"])

    def test_xml_import_rejects_xxe(self):
        r = client.post("/api/v1/scans/import-xml", json={"xmlContent": "<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><nmaprun/>", "scanName": "XXE Test"})
        assert r.status_code == 400

    def test_analyst_query_fallback(self):
        xml = '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.168.56.50" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host></nmaprun>'
        imp = client.post("/api/v1/scans/import-xml", json={"xmlContent": xml})
        bundle = imp.json()
        r = client.post("/api/v1/analyst/query", json={
            "question": "What are the risks?",
            "assets": bundle["assets"],
            "findings": bundle["findings"],
            "scans": [bundle["scan"]],
        })
        assert r.status_code == 200
        data = r.json()
        assert data["mode"] in ("gemini", "deterministic_fallback")

    def test_analyst_rejects_empty_question(self):
        r = client.post("/api/v1/analyst/query", json={"question": "   ", "assets": [], "findings": [], "scans": []})
        assert r.status_code == 400

    def test_allowlist_update_rejects_public_ip(self):
        r = client.put("/api/v1/settings/authorized-targets", json={"targets": ["8.8.8.8"]})
        assert r.status_code == 400

    def test_allowlist_update_rejects_broad_cidr(self):
        r = client.put("/api/v1/settings/authorized-targets", json={"targets": ["10.0.0.0/8"]})
        assert r.status_code == 400

    def test_allowlist_update_accepts_valid(self):
        r = client.put("/api/v1/settings/authorized-targets", json={"targets": ["127.0.0.1", "localhost", "192.168.56.0/24", "10.10.0.0/24"]})
        assert r.status_code == 200
        assert "127.0.0.1" in r.json()["authorizedTargets"]

    def test_allowlist_update_rejects_empty(self):
        r = client.put("/api/v1/settings/authorized-targets", json={"targets": []})
        assert r.status_code == 400

    def test_scan_not_found(self):
        r = client.get("/api/v1/scans/nonexistent-id-123")
        assert r.status_code == 404

    def test_finding_status_update_not_found(self):
        r = client.patch("/api/v1/findings/nonexistent-id/status", json={"status": "acknowledged"})
        assert r.status_code == 404

    def test_dashboard_live_returns_structure(self):
        r = client.get("/api/v1/dashboard/live")
        assert r.status_code == 200
        data = r.json()
        assert "assets" in data and "findings" in data and "scans" in data


# ───── Scanner Service ─────

class TestScannerService:
    def test_detect_nmap(self):
        from app.services.scanner_service import scanner_service
        ok, ver = scanner_service.detect_nmap()
        # This may be True or False depending on environment
        assert isinstance(ok, bool)

    def test_active_scan_count_initial(self):
        from app.services.scanner_service import scanner_service
        assert scanner_service.active_scan_count() >= 0


# ───── NVD Provider ─────

class TestNvdProvider:
    def test_null_provider_returns_empty(self):
        from app.services.nvd_provider import NullAdvisoryProvider
        p = NullAdvisoryProvider()
        assert p.lookup("OpenSSH", "9.2p1", None) == []
        assert p.lookup(None, None, None) == []

    def test_nvd_provider_skips_unknown(self):
        from app.services.nvd_provider import NvdAdvisoryProvider
        p = NvdAdvisoryProvider()
        assert p.lookup(None, None, None) == []
        assert p.lookup("unknown", None, None) == []


# ───── Storage Delta Tracking ─────

class TestStorageDeltaTracking:
    def test_preserves_first_discovered_and_first_seen_on_rescan(self, tmp_path):
        from app.services.storage import StorageRepository
        from app.models.schemas import Asset, Finding, ScanRecord

        repo = StorageRepository()
        repo.database_connected = False
        repo._db = None
        repo._store_file = tmp_path / "live_store.json"
        repo._ensure_local_file()

        t1 = "2026-11-01T10:00:00Z"
        t2 = "2026-11-02T12:00:00Z"

        asset1 = Asset(
            id="asset-1", ip="127.0.0.1", subnet="127.0.0.0/8",
            firstDiscovered=t1, lastSeen=t1,
        )
        # Use SAME finding id on second scan (as deterministic IDs would produce)
        # to verify firstSeen preservation via upsert.
        finding1 = Finding(
            id="find-stable", assetId="asset-1", assetIp="127.0.0.1", scanId="scan-1",
            title="Test", severity="medium", classification="confirmed_observation",
            evidence="ev", impact="imp", remediation="rem",
            detectedAt=t1, ruleId="RULE-TEST",
        )
        scan1 = ScanRecord(
            id="scan-1", name="Scan 1", target="127.0.0.1",
            profile="quick_discovery", profileLabel="Quick",
            status="completed", startedAt=t1, completedAt=t1, commandPreview="nmap",
        )
        repo.save_scan_results(scan1, [asset1], [finding1])

        asset2 = Asset(
            id="asset-1", ip="127.0.0.1", subnet="127.0.0.0/8",
            firstDiscovered=t2, lastSeen=t2,
        )
        # Same deterministic finding id — different scanId to simulate re-scan
        finding2 = Finding(
            id="find-stable", assetId="asset-1", assetIp="127.0.0.1", scanId="scan-2",
            title="Test", severity="medium", classification="confirmed_observation",
            evidence="ev", impact="imp", remediation="rem",
            detectedAt=t2, ruleId="RULE-TEST",
        )
        scan2 = ScanRecord(
            id="scan-2", name="Scan 2", target="127.0.0.1",
            profile="quick_discovery", profileLabel="Quick",
            status="completed", startedAt=t2, completedAt=t2, commandPreview="nmap",
        )
        repo.save_scan_results(scan2, [asset2], [finding2])

        assets, findings, _ = repo.get_snapshot()
        assert len(assets) == 1
        assert assets[0].firstDiscovered == t1
        assert assets[0].lastSeen == t2

        # With deterministic IDs, same finding id is upserted — only one record
        assert len(findings) == 1
        f = findings[0]
        assert f.id == "find-stable"
        assert f.firstSeen == t1  # preserved from first scan
        assert f.lastSeen == t2   # updated on re-scan
        assert f.occurrenceCount == 2  # incremented on re-scan

