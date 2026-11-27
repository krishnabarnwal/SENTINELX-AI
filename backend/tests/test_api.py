from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health_endpoint():
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert isinstance(data["authorizedTargets"], list)
    assert "nmapAvailable" in data
    assert "aiAvailable" in data


def test_validate_endpoint_blocks_injection():
    resp = client.post(
        "/api/v1/scans/validate",
        json={"target": "127.0.0.1; rm -rf /", "profile": "standard_service"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["valid"] is False
    assert data["authorized"] is False


def test_start_scan_requires_confirmation():
    resp = client.post(
        "/api/v1/scans",
        json={"target": "127.0.0.1", "profile": "quick_discovery", "authorizedConfirmed": False},
    )
    assert resp.status_code == 403


def test_import_xml_and_query_analyst_fallback():
    xml = """<?xml version="1.0"?>
    <nmaprun scanner="nmap">
      <host>
        <status state="up"/>
        <address addr="192.168.56.99" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="2375"><state state="open"/><service name="docker" product="Docker Engine"/></port>
        </ports>
      </host>
    </nmaprun>"""
    imp = client.post("/api/v1/scans/import-xml", json={"xmlContent": xml, "scanName": "Pytest XML"})
    assert imp.status_code == 200
    bundle = imp.json()
    assert bundle["scan"]["hostsUp"] == 1
    assert bundle["findings"][0]["severity"] == "critical"

    ai_resp = client.post(
        "/api/v1/analyst/query",
        json={
            "question": "What are the most important security risks?",
            "assets": bundle["assets"],
            "findings": bundle["findings"],
            "scans": [bundle["scan"]],
        },
    )
    assert ai_resp.status_code == 200
    ai_data = ai_resp.json()
    assert ai_data["mode"] in ("deterministic_fallback", "gemini")
    assert "192.168.56.99" in ai_data["answer"]
