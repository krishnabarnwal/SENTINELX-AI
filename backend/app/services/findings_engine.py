import hashlib
from datetime import datetime, timezone
from typing import Protocol
from app.models.schemas import Asset, Finding, Severity


def _make_finding_id(asset_id: str, protocol: str | None, port: int | None, rule_id: str, cve_id: str | None) -> str:
    """Deterministic finding ID: stable across repeated scans of the same vulnerability."""
    key = f"{asset_id}:{protocol or ''}:{port or ''}:{rule_id}:{cve_id or ''}"
    return "find-" + hashlib.sha1(key.encode()).hexdigest()[:12]


class AdvisoryProvider(Protocol):
    """Extensible interface for future NVD/OSV advisory lookups with caching."""

    def lookup(self, product: str | None, version: str | None, cpe: str | None) -> list[dict]:
        ...


class NullAdvisoryProvider:
    """Default offline advisory provider that never fabricates CVEs or CVSS scores."""

    def lookup(self, product: str | None, version: str | None, cpe: str | None) -> list[dict]:
        return []


def compute_posture_score(findings: list[Finding], asset_count: int) -> int:
    if asset_count == 0:
        return 100
    active = [f for f in findings if f.status in ("open", "under_review", "remediation_planned", "acknowledged")]
    penalty = 0.0
    for f in active:
        if f.severity == "critical":
            penalty += 8.5
        elif f.severity == "high":
            penalty += 3.2
        elif f.severity == "medium":
            penalty += 0.9
        elif f.severity == "low":
            penalty += 0.25
    return int(round(max(12.0, min(99.0, 100.0 - penalty))))


def _severity_weight(sev: Severity) -> int:
    return {"critical": 35, "high": 22, "medium": 12, "low": 5, "info": 1}[sev]


def evaluate_assets(
    assets: list[Asset],
    scan_id: str,
    advisory_provider: AdvisoryProvider | None = None,
) -> tuple[list[Asset], list[Finding]]:
    """Apply deterministic, evidence-based risk classification rules to parsed assets."""
    adv = advisory_provider or NullAdvisoryProvider()
    now_iso = datetime.now(timezone.utc).isoformat()
    all_findings: list[Finding] = []
    priority_counter = 1

    for asset in assets:
        asset_findings: list[Finding] = []

        # OS EOL rule
        if asset.osName and any(eol in asset.osName.lower() for eol in ("centos 7", "centos linux 7", "windows server 2008", "ubuntu 18.04")):
            asset_findings.append(
                Finding(
                    id=_make_finding_id(asset.id, None, None, "RULE-EOL-OS", None),
                    assetId=asset.id,
                    assetIp=asset.ip,
                    assetHostname=asset.hostname,
                    scanId=scan_id,
                    port=None,
                    protocol=None,
                    service="os",
                    title=f"End-of-Life Operating System Fingerprint ({asset.osName})",
                    severity="high",
                    classification="confirmed_observation",
                    confidence="medium" if (asset.osAccuracy or 0) < 90 else "high",
                    status="open",
                    evidence=f"Nmap OS fingerprint matched '{asset.osName}' (accuracy {asset.osAccuracy or 'N/A'}%).",
                    impact="Operating systems past End-of-Life no longer receive upstream vendor security patches.",
                    remediation="Plan migration to a currently supported LTS OS release and isolate the host until decommissioned.",
                    remediationPriority=priority_counter,
                    detectedAt=now_iso,
                    ruleId="RULE-EOL-OS",
                )
            )
            priority_counter += 1

        for svc in asset.services:
            port = svc.port
            sname = svc.service.lower()
            banner = " ".join(filter(None, [svc.product, svc.version, svc.extrainfo])).strip()

            if port == 23 or sname == "telnet":
                asset_findings.append(
                    Finding(
                        id=_make_finding_id(asset.id, svc.protocol, port, "RULE-TELNET-OPEN", None),
                        assetId=asset.id,
                        assetIp=asset.ip,
                        assetHostname=asset.hostname,
                        scanId=scan_id,
                        port=port,
                        protocol=svc.protocol,
                        service=svc.service,
                        title="Cleartext Telnet Service Exposed",
                        severity="high",
                        classification="configuration_risk",
                        confidence="high",
                        status="open",
                        evidence=f"Port {port}/{svc.protocol} open; service identified as {svc.service} ({banner or 'no banner'}).",
                        impact="Telnet transmits credentials and interactive commands in plaintext.",
                        remediation="Disable the Telnet daemon and migrate administrative access to SSH with key authentication.",
                        remediationPriority=priority_counter,
                        detectedAt=now_iso,
                        ruleId="RULE-TELNET-OPEN",
                    )
                )
                priority_counter += 1

            elif port == 2375 or sname == "docker":
                asset_findings.append(
                    Finding(
                        id=_make_finding_id(asset.id, svc.protocol, port, "RULE-DOCKER-PLAINTEXT", None),
                        assetId=asset.id,
                        assetIp=asset.ip,
                        assetHostname=asset.hostname,
                        scanId=scan_id,
                        port=port,
                        protocol=svc.protocol,
                        service=svc.service,
                        title="Unencrypted Docker API Port 2375 Exposed",
                        severity="critical",
                        classification="configuration_risk",
                        confidence="high",
                        status="open",
                        evidence=f"Port {port}/{svc.protocol} open ({banner or svc.service}). TCP 2375 is the unauthenticated Docker daemon port.",
                        impact="Network clients reaching TCP 2375 may control containers and escalate privileges on the host.",
                        remediation="Disable TCP port 2375 in daemon.json; restrict to local Unix socket or enforce mutual TLS on port 2376.",
                        remediationPriority=priority_counter,
                        detectedAt=now_iso,
                        ruleId="RULE-DOCKER-PLAINTEXT",
                    )
                )
                priority_counter += 1

            elif port == 6379 or sname == "redis":
                asset_findings.append(
                    Finding(
                        id=_make_finding_id(asset.id, svc.protocol, port, "RULE-REDIS-EXPOSED", None),
                        assetId=asset.id,
                        assetIp=asset.ip,
                        assetHostname=asset.hostname,
                        scanId=scan_id,
                        port=port,
                        protocol=svc.protocol,
                        service=svc.service,
                        title="Redis Key-Value Service Exposed on Network Interface",
                        severity="critical",
                        classification="configuration_risk",
                        confidence="high",
                        status="open",
                        evidence=f"Port {port}/{svc.protocol} open running {banner or 'Redis'}. Authentication status requires verification if PING is allowed.",
                        impact="Exposed Redis instances without ACL/requirepass permit unauthorized data read/write and runtime reconfiguration.",
                        remediation="Bind Redis to 127.0.0.1, enable requirepass/ACLs, and block TCP 6379 via host firewall.",
                        remediationPriority=priority_counter,
                        detectedAt=now_iso,
                        ruleId="RULE-REDIS-EXPOSED",
                    )
                )
                priority_counter += 1

            elif port == 21 or sname == "ftp":
                asset_findings.append(
                    Finding(
                        id=_make_finding_id(asset.id, svc.protocol, port, "RULE-FTP-OPEN", None),
                        assetId=asset.id,
                        assetIp=asset.ip,
                        assetHostname=asset.hostname,
                        scanId=scan_id,
                        port=port,
                        protocol=svc.protocol,
                        service=svc.service,
                        title="Cleartext FTP Service Observed",
                        severity="medium",
                        classification="configuration_risk",
                        confidence="high",
                        status="open",
                        evidence=f"Port {port}/{svc.protocol} open ({banner or 'FTP'}).",
                        impact="FTP transmits credentials and file payloads without transport encryption.",
                        remediation="Disable plain FTP or replace with SFTP over SSH; ensure anonymous login is disabled.",
                        remediationPriority=priority_counter,
                        detectedAt=now_iso,
                        ruleId="RULE-FTP-OPEN",
                    )
                )
                priority_counter += 1

            elif port in (3306, 5432, 27017):
                asset_findings.append(
                    Finding(
                        id=_make_finding_id(asset.id, svc.protocol, port, "RULE-DB-EXPOSED", None),
                        assetId=asset.id,
                        assetIp=asset.ip,
                        assetHostname=asset.hostname,
                        scanId=scan_id,
                        port=port,
                        protocol=svc.protocol,
                        service=svc.service,
                        title=f"Database Port {port} ({svc.service}) Reachable on Subnet",
                        severity="medium",
                        classification="configuration_risk",
                        confidence="high",
                        status="open",
                        evidence=f"Port {port}/{svc.protocol} open ({banner or svc.service}).",
                        impact="Direct network reachability increases exposure to credential brute-forcing and lateral movement.",
                        remediation=f"Restrict port {port} via host firewall to authorized application tier IPs only.",
                        remediationPriority=priority_counter,
                        detectedAt=now_iso,
                        ruleId="RULE-DB-EXPOSED",
                    )
                )
                priority_counter += 1

            elif port == 5900 or sname == "vnc":
                asset_findings.append(
                    Finding(
                        id=_make_finding_id(asset.id, svc.protocol, port, "RULE-VNC-EXPOSED", None),
                        assetId=asset.id,
                        assetIp=asset.ip,
                        assetHostname=asset.hostname,
                        scanId=scan_id,
                        port=port,
                        protocol=svc.protocol,
                        service=svc.service,
                        title="VNC Remote Desktop Port 5900 Exposed",
                        severity="high",
                        classification="configuration_risk",
                        confidence="high",
                        status="open",
                        evidence=f"Port {port}/{svc.protocol} open ({banner or 'VNC'}).",
                        impact="Direct VNC exposure exposes remote graphical sessions with limited password entropy.",
                        remediation="Bind VNC to 127.0.0.1 and tunnel sessions over SSH.",
                        remediationPriority=priority_counter,
                        detectedAt=now_iso,
                        ruleId="RULE-VNC-EXPOSED",
                    )
                )
                priority_counter += 1

            elif port == 445 or sname == "microsoft-ds":
                asset_findings.append(
                    Finding(
                        id=_make_finding_id(asset.id, svc.protocol, port, "RULE-SMB-EXPOSED", None),
                        assetId=asset.id,
                        assetIp=asset.ip,
                        assetHostname=asset.hostname,
                        scanId=scan_id,
                        port=port,
                        protocol=svc.protocol,
                        service=svc.service,
                        title="SMB File Sharing Port 445 Exposed",
                        severity="medium",
                        classification="confirmed_observation",
                        confidence="medium",
                        status="open",
                        evidence=f"Port {port}/{svc.protocol} open ({banner or 'SMB'}). Signing policy not independently verified.",
                        impact="Exposed SMB increases lateral movement and relay risk if SMB signing is not enforced.",
                        remediation="Require SMB message signing, disable SMBv1, and restrict port 445 to trusted subnets.",
                        remediationPriority=priority_counter,
                        detectedAt=now_iso,
                        ruleId="RULE-SMB-EXPOSED",
                    )
                )
                priority_counter += 1

            elif port == 3389 or sname == "ms-wbt-server":
                asset_findings.append(
                    Finding(
                        id=_make_finding_id(asset.id, svc.protocol, port, "RULE-RDP-EXPOSED", None),
                        assetId=asset.id,
                        assetIp=asset.ip,
                        assetHostname=asset.hostname,
                        scanId=scan_id,
                        port=port,
                        protocol=svc.protocol,
                        service=svc.service,
                        title="RDP Remote Administration Port 3389 Exposed",
                        severity="medium",
                        classification="configuration_risk",
                        confidence="high",
                        status="open",
                        evidence=f"Port {port}/{svc.protocol} open ({banner or 'RDP'}).",
                        impact="Direct RDP exposure widens credential stuffing and remote desktop brute-force surface.",
                        remediation="Enforce Network Level Authentication (NLA) and restrict RDP to VPN/bastion IPs.",
                        remediationPriority=priority_counter,
                        detectedAt=now_iso,
                        ruleId="RULE-RDP-EXPOSED",
                    )
                )
                priority_counter += 1

            elif port in (80, 8080, 8000) and "http" in sname:
                asset_findings.append(
                    Finding(
                        id=_make_finding_id(asset.id, svc.protocol, port, "RULE-HTTP-CLEAR", None),
                        assetId=asset.id,
                        assetIp=asset.ip,
                        assetHostname=asset.hostname,
                        scanId=scan_id,
                        port=port,
                        protocol=svc.protocol,
                        service=svc.service,
                        title=f"Plaintext HTTP Service Detected on Port {port}",
                        severity="low",
                        classification="confirmed_observation",
                        confidence="high",
                        status="open",
                        evidence=f"Port {port}/{svc.protocol} open ({banner or 'HTTP'}). Redirect/HSTS behavior not verified by port scan alone.",
                        impact="Cleartext HTTP endpoints without TLS redirect expose session data on shared networks.",
                        remediation="Enforce HTTPS redirect with HSTS or place the service behind a TLS 1.2+ reverse proxy.",
                        remediationPriority=priority_counter,
                        detectedAt=now_iso,
                        ruleId="RULE-HTTP-CLEAR",
                    )
                )
                priority_counter += 1

            elif port == 22 or sname == "ssh":
                asset_findings.append(
                    Finding(
                        id=_make_finding_id(asset.id, svc.protocol, port, "RULE-SSH-INFO", None),
                        assetId=asset.id,
                        assetIp=asset.ip,
                        assetHostname=asset.hostname,
                        scanId=scan_id,
                        port=port,
                        protocol=svc.protocol,
                        service=svc.service,
                        title="SSH Remote Access Service Observed",
                        severity="info",
                        classification="confirmed_observation",
                        confidence="high",
                        status="acknowledged",
                        evidence=f"Port {port}/{svc.protocol} open ({banner or 'SSH'}).",
                        impact="Informational observation; SSH is standard for administration when hardened.",
                        remediation="Verify PasswordAuthentication=no, PermitRootLogin=no, and restrict source IPs.",
                        remediationPriority=priority_counter,
                        detectedAt=now_iso,
                        ruleId="RULE-SSH-INFO",
                    )
                )
                priority_counter += 1

        # NVD advisory lookup for versioned services
            if svc.product and svc.version:
                advisories = adv.lookup(svc.product, svc.version, svc.cpe)
                for advisory in advisories[:2]:  # At most 2 advisory findings per service
                    cve_id = advisory.get("cveId", "")
                    cvss = advisory.get("cvssScore")
                    cvss_src = advisory.get("cvssSource")
                    refs = advisory.get("references", [])
                    conf = advisory.get("matchConfidence", "keyword")
                    sev: Severity = "medium"
                    if cvss is not None:
                        if cvss >= 9.0:
                            sev = "critical"
                        elif cvss >= 7.0:
                            sev = "high"
                        elif cvss >= 4.0:
                            sev = "medium"
                        else:
                            sev = "low"
                    asset_findings.append(
                        Finding(
                            id=_make_finding_id(asset.id, svc.protocol, port, f"RULE-NVD-{cve_id}", cve_id),
                            assetId=asset.id,
                            assetIp=asset.ip,
                            assetHostname=asset.hostname,
                            scanId=scan_id,
                            port=port,
                            protocol=svc.protocol,
                            service=svc.service,
                            title=f"Advisory Match: {cve_id} ({svc.product} {svc.version})",
                            severity=sev,
                            classification="potential_vulnerability",
                            confidence="low" if conf == "keyword" else "medium",
                            status="open",
                            cveId=cve_id or None,
                            cvssScore=cvss,
                            cvssSource=cvss_src,
                            evidence=f"NVD advisory {cve_id} matched {svc.product} {svc.version} via {conf} lookup. "
                                     f"Refs: {', '.join(refs[:2]) if refs else 'N/A'}. "
                                     f"Match requires independent patch-level verification.",
                            impact=advisory.get("description", "See NVD for details.")[:300],
                            remediation=f"Verify patch level of {svc.product} {svc.version} against {cve_id}. "
                                        f"Apply vendor security update if affected.",
                            remediationPriority=priority_counter,
                            detectedAt=now_iso,
                            ruleId=f"RULE-NVD-{cve_id}",
                        )
                    )
                    priority_counter += 1

        # Compute deterministic asset risk score & level
        raw_score = 10 + min(25, len(asset.services) * 3)
        for af in asset_findings:
            raw_score += _severity_weight(af.severity)
        asset.riskScore = min(98, raw_score)
        if any(f.severity == "critical" for f in asset_findings):
            asset.riskLevel = "critical"
        elif any(f.severity == "high" for f in asset_findings) or asset.riskScore >= 65:
            asset.riskLevel = "high"
        elif any(f.severity == "medium" for f in asset_findings) or asset.riskScore >= 40:
            asset.riskLevel = "medium"
        else:
            asset.riskLevel = "low"

        if asset.scanHistory:
            asset.scanHistory[-1].riskLevel = asset.riskLevel

        all_findings.extend(asset_findings)

    # Loopback scope guard: loopback services are not externally reachable
    for f in all_findings:
        if f.assetIp in ("127.0.0.1", "::1"):
            if not f.title.startswith("Loopback:"):
                f.title = f"Loopback: {f.title}"
            if f.severity != "info":
                f.confidence = "low"
            if "loopback" not in f.impact.lower():
                f.impact = f"{f.impact} (Observed on loopback interface {f.assetIp}; External network reachability has not been verified.)"

    # Sort findings by severity & priority and re-number remediationPriority
    sev_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    all_findings.sort(key=lambda f: (-sev_order[f.severity], f.assetIp, f.port or 0, f.ruleId))
    for idx, f in enumerate(all_findings, start=1):
        f.remediationPriority = idx

    return assets, all_findings
