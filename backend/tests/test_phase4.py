"""
SentinelX AI — Phase 4 targeted tests:
- Persistent NVD advisory cache (hit, TTL expiry, bounded size)
- NVD retry & rate-limit resilience
- Remediation management workflow (review states, notes, evidence, timestamp)
- Posture score consistency across new review states
- Integration diagnostics endpoint
"""

from datetime import datetime, timezone
from unittest.mock import patch
from fastapi.testclient import TestClient

from app.main import app
from app.models.schemas import Finding
from app.services.findings_engine import compute_posture_score
from app.services.nvd_provider import NvdAdvisoryProvider
from app.services.storage import StorageRepository

client = TestClient(app)


class TestPersistentNvdCache:
    def test_cache_store_and_retrieve_and_expiry(self, tmp_path):
        repo = StorageRepository()
        repo.database_connected = False
        repo._db = None
        repo._store_file = tmp_path / "live_store.json"
        repo._ensure_local_file()

        sample = [{"cveId": "CVE-2023-38408", "cvssScore": 9.8, "matchConfidence": "keyword"}]
        repo.set_nvd_cache(
            cache_key="k1",
            context={"product": "OpenSSH", "version": "9.3p1"},
            advisories=sample,
            status="ok",
            ttl_seconds=3600,
        )
        hit = repo.get_nvd_cache("k1")
        assert hit is not None
        assert hit["advisories"] == sample
        assert hit["status"] == "ok"

        # Expired entry should return None
        repo.set_nvd_cache(
            cache_key="k_expired",
            context={"product": "Old", "version": "1.0"},
            advisories=sample,
            status="ok",
            ttl_seconds=-10,
        )
        assert repo.get_nvd_cache("k_expired") is None

    def test_nvd_provider_uses_persistent_cache_on_repeat(self, tmp_path):
        repo = StorageRepository()
        repo.database_connected = False
        repo._db = None
        repo._store_file = tmp_path / "live_store.json"
        repo._ensure_local_file()

        provider = NvdAdvisoryProvider(ttl_seconds=3600)
        sample = [{"cveId": "CVE-2024-0001", "cvssScore": 7.5, "matchConfidence": "keyword"}]

        with patch("app.services.nvd_provider.storage", repo), patch.object(
            provider, "_query_nvd_with_retry", return_value=(sample, "ok")
        ) as mock_query:
            first = provider.lookup("OpenSSH", "9.3p1", None)
            second = provider.lookup("OpenSSH", "9.3p1", None)

        assert first == sample
        assert second == sample
        assert mock_query.call_count == 1

    def test_nvd_provider_handles_403_gracefully(self, tmp_path):
        repo = StorageRepository()
        repo.database_connected = False
        repo._db = None
        repo._store_file = tmp_path / "live_store.json"
        repo._ensure_local_file()

        provider = NvdAdvisoryProvider()
        with patch("app.services.nvd_provider.storage", repo), patch.object(
            provider, "_query_nvd_once", return_value=([], "rate_limited")
        ):
            res = provider.lookup("Redis", "7.0.15", None)
        assert res == []


class TestRemediationWorkflowAndPosture:
    def test_posture_score_respects_review_statuses(self):
        now = datetime.now(timezone.utc).isoformat()
        base = dict(
            assetId="a1",
            assetIp="127.0.0.1",
            scanId="s1",
            title="Test",
            severity="critical",
            classification="configuration_risk",
            evidence="ev",
            impact="imp",
            remediation="rem",
            detectedAt=now,
            ruleId="RULE-TEST",
        )
        open_f = Finding(id="f1", status="open", **base)
        review_f = Finding(id="f2", status="under_review", **base)
        planned_f = Finding(id="f3", status="remediation_planned", **base)
        accepted_f = Finding(id="f4", status="accepted_risk", **base)
        remediated_f = Finding(id="f5", status="remediated", **base)

        # Open, under_review, and remediation_planned all penalize posture
        assert compute_posture_score([open_f], 1) == compute_posture_score([review_f], 1)
        assert compute_posture_score([open_f], 1) == compute_posture_score([planned_f], 1)
        # Accepted risk and remediated do not penalize
        assert compute_posture_score([accepted_f, remediated_f], 1) == 99

    def test_patch_finding_status_persists_notes_and_evidence(self):
        xml = """<?xml version="1.0"?>
        <nmaprun scanner="nmap" args="nmap -sV 127.0.0.1" start="1732620000" version="7.95">
          <host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
            <ports><port protocol="tcp" portid="6379"><state state="open"/><service name="redis" product="Redis" version="7.0"/></port></ports>
          </host>
        </nmaprun>"""
        with patch("app.services.scanner_service.get_advisory_provider") as mock_adv:
            from app.services.findings_engine import NullAdvisoryProvider
            mock_adv.return_value = NullAdvisoryProvider()
            imp = client.post("/api/v1/scans/import-xml", json={"xmlContent": xml, "scanName": "Workflow Test"})
        assert imp.status_code == 200
        findings = imp.json()["findings"]
        assert len(findings) >= 1
        fid = findings[0]["id"]

        patch_res = client.patch(
            f"/api/v1/findings/{fid}/status",
            json={
                "status": "remediation_planned",
                "analystNotes": "Scheduled firewall restriction for maintenance window",
                "verificationEvidence": "CHG-1042",
            },
        )
        assert patch_res.status_code == 200
        body = patch_res.json()
        assert body["status"] == "remediation_planned"
        assert body["analystNotes"] == "Scheduled firewall restriction for maintenance window"
        assert body["verificationEvidence"] == "CHG-1042"
        assert body["statusUpdatedAt"] is not None


class TestRepeatedScanDeduplication:
    def test_repeated_scans_deduplicate_findings_and_preserve_notes(self, isolated_storage):
        from app.models.schemas import ScanRecord
        from app.services.findings_engine import NullAdvisoryProvider, evaluate_assets
        from app.services.xml_parser import parse_nmap_xml

        xml1 = """<?xml version="1.0"?>
        <nmaprun scanner="nmap">
          <host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
            <ports>
              <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port>
              <port protocol="tcp" portid="8000"><state state="open"/><service name="http"/></port>
            </ports>
          </host>
        </nmaprun>"""

        # Second scan discovers a MAC address on the same IP
        xml2 = """<?xml version="1.0"?>
        <nmaprun scanner="nmap">
          <host><status state="up"/>
            <address addr="127.0.0.1" addrtype="ipv4"/>
            <address addr="00:11:22:33:44:55" addrtype="mac"/>
            <ports>
              <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port>
              <port protocol="tcp" portid="8000"><state state="open"/><service name="http"/></port>
            </ports>
          </host>
        </nmaprun>"""

        t1 = "2026-11-28T07:10:58Z"
        t2 = "2026-11-28T07:13:25Z"

        a1 = parse_nmap_xml(xml1, "scan-1", timestamp=t1)
        a1, f1 = evaluate_assets(a1, "scan-1", NullAdvisoryProvider())
        s1 = ScanRecord(
            id="scan-1", name="Baseline", target="127.0.0.1",
            profile="standard_service", profileLabel="Standard",
            status="completed", startedAt=t1, completedAt=t1, commandPreview="nmap",
        )
        isolated_storage.save_scan_results(s1, a1, f1)

        # Verify loopback guard
        assert all(f.title.startswith("Loopback:") for f in f1)
        assert all(f.confidence == "low" for f in f1)

        # Add analyst note to first finding
        isolated_storage.update_finding_status(f1[0].id, "under_review", analyst_notes="Verified local dev")

        # Repeat scan
        a2 = parse_nmap_xml(xml2, "scan-2", timestamp=t2)
        a2, f2 = evaluate_assets(a2, "scan-2", NullAdvisoryProvider())
        s2 = ScanRecord(
            id="scan-2", name="Repeat", target="127.0.0.1",
            profile="standard_service", profileLabel="Standard",
            status="completed", startedAt=t2, completedAt=t2, commandPreview="nmap",
        )
        isolated_storage.save_scan_results(s2, a2, f2)

        assets, findings, _ = isolated_storage.get_snapshot()
        assert len(assets) == 1
        assert assets[0].id == a1[0].id
        assert len(findings) == 2
        assert all(f.occurrenceCount == 2 for f in findings)
        assert all(f.firstSeen != t2 and f.lastSeen == t2 for f in findings)
        noted = next(f for f in findings if f.id == f1[0].id)
        assert noted.analystNotes == "Verified local dev"
        assert noted.status == "under_review"

        # Idempotent re-processing of scan-2 must not increment occurrenceCount
        isolated_storage.save_scan_results(s2, a2, f2)
        _, findings_after, _ = isolated_storage.get_snapshot()
        assert all(f.occurrenceCount == 2 for f in findings_after)


class TestDiagnosticsEndpoint:
    def test_diagnostics_verify_returns_structured_status(self):
        with patch("app.services.nvd_provider.check_nvd_connectivity", return_value=False):
            r = client.post("/api/v1/diagnostics/verify")
        assert r.status_code == 200
        data = r.json()
        for key in ("fastapi", "nmap", "mongodb", "gemini", "nvd"):
            assert key in data
            assert "status" in data[key]
            assert "detail" in data[key]
