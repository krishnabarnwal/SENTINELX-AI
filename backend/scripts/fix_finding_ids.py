"""
One-time script to replace uuid-based finding IDs in findings_engine.py 
with deterministic _make_finding_id() calls.

Each Finding creation block has a known ruleId. We replace the id= line
for each known rule with the correct deterministic call.
"""
import re
from pathlib import Path

src = Path(__file__).parent.parent / "app" / "services" / "findings_engine.py"
content = src.read_text(encoding="utf-8")

# Map each ruleId to its replacement id= expression
# Format: (ruleId, protocol_expr, port_expr) -> new id= line
replacements = [
    # (old_id_expr, new_id_expr, context comment)
    # OS EOL — no port/protocol
    (
        'id=f"find-{uuid.uuid4().hex[:8]}",\n                    assetId=asset.id,\n                    assetIp=asset.ip,\n                    assetHostname=asset.hostname,\n                    scanId=scan_id,\n                    port=None,\n                    protocol=None,\n                    service="os",\n                    title=f"End-of-Life Operating System Fingerprint ({asset.osName})",',
        'id=_make_finding_id(asset.id, None, None, "RULE-EOL-OS", None),\n                    assetId=asset.id,\n                    assetIp=asset.ip,\n                    assetHostname=asset.hostname,\n                    scanId=scan_id,\n                    port=None,\n                    protocol=None,\n                    service="os",\n                    title=f"End-of-Life Operating System Fingerprint ({asset.osName})",',
    ),
]

# Instead of fragile string matching, use regex to replace all occurrences
# Pattern: id=f"find-{uuid.uuid4().hex[:8]}",
# We know each Finding block follows with ruleId= near the end

# Simpler: replace each uuid4 call with a _make_finding_id call that uses 
# the ruleId variable. We'll restructure so ruleId is set before each Finding block.

# Actually the cleanest fix: replace the id= line in each Finding constructor.
# Each Finding block has a unique ruleId at the bottom. We use a two-pass approach:
# pass 1: find each Finding(...) block and extract its ruleId
# pass 2: replace id= in that block with _make_finding_id using that ruleId

# Use regex to find each Finding() block
pattern = re.compile(
    r'(Finding\(\s*\n\s*)'           # Finding( + newline
    r'(id=f"find-\{uuid\.uuid4\(\)\.hex\[:8\]\}",\n)'  # id= line
    r'(.*?)'                          # middle content (non-greedy)
    r'(\s*ruleId="([^"]+)",\n)'       # ruleId= line
    r'(\s*\))',                       # closing )
    re.DOTALL
)

def make_replacement(m):
    prefix = m.group(1)
    middle = m.group(3)
    rule_id_line = m.group(4)
    rule_id = m.group(5)
    closing = m.group(6)
    
    # Extract port and protocol from middle content
    port_match = re.search(r'port=(\w+),', middle)
    proto_match = re.search(r'protocol=([^,\n]+),', middle)
    
    port_expr = port_match.group(1) if port_match else "None"
    proto_expr = proto_match.group(1).strip() if proto_match else "None"
    
    # For service-level findings, port and protocol come from svc
    # For OS-level findings, they're None
    
    new_id_line = f'id=_make_finding_id(asset.id, {proto_expr}, {port_expr}, "{rule_id}", None),\n'
    return prefix + new_id_line + middle + rule_id_line + closing

new_content, count = pattern.subn(make_replacement, content)
print(f"Replaced {count} Finding blocks")

# Handle NVD advisory block separately (has cve_id variable)
# Pattern for NVD advisory findings
nvd_pattern = re.compile(
    r'(Finding\(\s*\n\s*)'
    r'(id=f"find-\{uuid\.uuid4\(\)\.hex\[:8\]\}",\n)'
    r'(.*?)'
    r'(\s*ruleId=f"RULE-NVD-\{cve_id\}",\n)'
    r'(\s*\))',
    re.DOTALL
)

def make_nvd_replacement(m):
    prefix = m.group(1)
    middle = m.group(3)
    rule_id_line = m.group(4)
    closing = m.group(5)
    
    port_match = re.search(r'port=(\w+),', middle)
    proto_match = re.search(r'protocol=([^,\n]+),', middle)
    port_expr = port_match.group(1) if port_match else "None"
    proto_expr = proto_match.group(1).strip() if proto_match else "None"
    
    new_id_line = f'id=_make_finding_id(asset.id, {proto_expr}, {port_expr}, f"RULE-NVD-{{cve_id}}", cve_id),\n'
    return prefix + new_id_line + middle + rule_id_line + closing

new_content2, nvd_count = nvd_pattern.subn(make_nvd_replacement, new_content)
print(f"Replaced {nvd_count} NVD Finding blocks")

remaining = new_content2.count("uuid.uuid4")
print(f"Remaining uuid4 calls: {remaining}")

src.write_text(new_content2, encoding="utf-8")
print("Done.")
