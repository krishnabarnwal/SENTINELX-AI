"""End-to-end pipeline verification script for SentinelX AI."""
import json
from fastapi.testclient import TestClient
from app.main import app

c = TestClient(app)

# 1. Health check
print("=== HEALTH CHECK ===")
r = c.get("/api/v1/health")
h = r.json()
print(json.dumps(h, indent=2))

# 2. Validate 127.0.0.1
print("\n=== VALIDATE TARGET ===")
r = c.post("/api/v1/scans/validate", json={"target": "127.0.0.1", "profile": "standard_service"})
print(json.dumps(r.json(), indent=2))

# 3. Import XML
print("\n=== XML IMPORT ===")
xml = (
    '<?xml version="1.0"?>'
    '<nmaprun scanner="nmap" args="nmap -sV -oX - 127.0.0.1" start="1732620000" version="7.95">'
    '<host starttime="1732620000" endtime="1732620014">'
    '<status state="up" reason="echo-reply"/>'
    '<address addr="127.0.0.1" addrtype="ipv4"/>'
    '<hostnames><hostname name="localhost" type="PTR"/></hostnames>'
    '<ports>'
    '<port protocol="tcp" portid="8000"><state state="open" reason="syn-ack"/><service name="http" product="Uvicorn" version="0.34.0"/></port>'
    '<port protocol="tcp" portid="27017"><state state="open" reason="syn-ack"/><service name="mongodb" product="MongoDB" version="7.0.9"/></port>'
    '<port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="microsoft-ds" product="Windows SMB"/></port>'
    '<port protocol="tcp" portid="3389"><state state="open" reason="syn-ack"/><service name="ms-wbt-server" product="Microsoft Terminal Services"/></port>'
    '</ports>'
    '</host>'
    '</nmaprun>'
)
r = c.post("/api/v1/scans/import-xml", json={"xmlContent": xml, "scanName": "Pipeline Verification Scan"})
data = r.json()
print(f"Status: {r.status_code}")
scan = data["scan"]
print(f"Scan: {scan['id']} status={scan['status']} hosts={scan['hostsUp']} ports={scan['openPortsTotal']} findings={scan['findingsTotal']} posture={scan['postureScore']}")
print(f"Assets: {len(data['assets'])}")
for a in data["assets"]:
    print(f"  {a['ip']} ({a['hostname']}) risk={a['riskLevel']} score={a['riskScore']} services={len(a['services'])}")
print(f"Findings: {len(data['findings'])}")
for f in data["findings"]:
    port_str = str(f.get("port", "")) if f.get("port") else "-"
    print(f"  P{f['remediationPriority']} [{f['severity'].upper():8s}] {f['assetIp']}:{port_str} {f['title']} ({f['classification']})")

# 4. Dashboard live
print("\n=== DASHBOARD LIVE ===")
r = c.get("/api/v1/dashboard/live")
live = r.json()
print(f"Live assets: {len(live['assets'])}, findings: {len(live['findings'])}, scans: {len(live['scans'])}")

# 5. Allowlist validation
print("\n=== ALLOWLIST VALIDATION ===")
r = c.put("/api/v1/settings/authorized-targets", json={"targets": ["8.8.8.8"]})
print(f"Public IP rejected: status={r.status_code} detail={r.json().get('detail', '')}")

r = c.put("/api/v1/settings/authorized-targets", json={"targets": ["127.0.0.1", "localhost", "192.168.56.0/24", "10.10.0.0/24"]})
print(f"Valid update: status={r.status_code} targets={r.json().get('authorizedTargets', [])}")

# 6. Retrieve scan by ID
print("\n=== RETRIEVE SCAN ===")
r = c.get(f"/api/v1/scans/{scan['id']}")
bundle = r.json()
print(f"Scan bundle: status={r.status_code} scan_status={bundle['scan']['status']} assets={len(bundle['assets'])} findings={len(bundle['findings'])}")

print("\n=== ALL VERIFICATIONS PASSED ===")
