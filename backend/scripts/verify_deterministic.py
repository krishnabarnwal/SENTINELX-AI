"""Quick deterministic ID verification."""
import sys
sys.path.insert(0, '.')

from app.services.findings_engine import _make_finding_id, evaluate_assets
from app.services.xml_parser import parse_nmap_xml

XML = (
    '<?xml version="1.0"?>'
    '<nmaprun scanner="nmap">'
    '<host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>'
    '<ports><port protocol="tcp" portid="22"><state state="open"/>'
    '<service name="ssh"/></port></ports>'
    '</host></nmaprun>'
)

assets1 = parse_nmap_xml(XML, 'scan-test-1')
assets2 = parse_nmap_xml(XML, 'scan-test-2')
print('Asset 1 ID:', assets1[0].id)
print('Asset 2 ID:', assets2[0].id)
print('Asset IDs stable:', assets1[0].id == assets2[0].id)

_, findings1 = evaluate_assets(assets1, 'scan-test-1')
# Reset assets2 to match same asset id as assets1 (they will naturally be same due to deterministic ip)
_, findings2 = evaluate_assets(assets2, 'scan-test-2')
print()
if findings1:
    print('Finding 1 ID:', findings1[0].id, 'ruleId:', findings1[0].ruleId)
if findings2:
    print('Finding 2 ID:', findings2[0].id, 'ruleId:', findings2[0].ruleId)

if findings1 and findings2:
    stable = findings1[0].id == findings2[0].id
    print('Finding IDs stable:', stable)
    if not stable:
        print('ERROR: Finding IDs are NOT deterministic!')
        sys.exit(1)
    else:
        print('OK: Finding IDs are deterministic.')
