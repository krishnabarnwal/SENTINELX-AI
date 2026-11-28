from typing import Literal, Optional
from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
EvidenceClassification = Literal[
    "confirmed_observation",
    "configuration_risk",
    "potential_vulnerability",
    "verified_vulnerability",
    "insufficient_evidence",
]
FindingStatus = Literal[
    "open",
    "under_review",
    "remediation_planned",
    "acknowledged",
    "remediated",
    "accepted_risk",
    "false_positive",
]
AssetCategory = Literal[
    "gateway",
    "server",
    "database",
    "workstation",
    "container_host",
    "storage",
    "iot",
    "security_appliance",
]
ScanProfileId = Literal[
    "quick_discovery",
    "standard_service",
    "deep_version_os",
    "port_audit_top1000",
]
ScanStatus = Literal["queued", "running", "completed", "failed", "cancelled"]


class ServiceRecord(BaseModel):
    port: int
    protocol: Literal["tcp", "udp"] = "tcp"
    state: Literal["open", "filtered", "open|filtered"] = "open"
    service: str = "unknown"
    product: Optional[str] = None
    version: Optional[str] = None
    extrainfo: Optional[str] = None
    banner: Optional[str] = None
    cpe: Optional[str] = None


class AssetScanSnapshot(BaseModel):
    scanId: str
    timestamp: str
    openPorts: list[int] = Field(default_factory=list)
    riskLevel: Literal["critical", "high", "medium", "low"] = "low"


class Asset(BaseModel):
    id: str
    ip: str
    hostname: Optional[str] = None
    macAddress: Optional[str] = None
    vendor: Optional[str] = None
    osName: Optional[str] = None
    osAccuracy: Optional[int] = None
    category: AssetCategory = "server"
    subnet: str
    riskLevel: Literal["critical", "high", "medium", "low"] = "low"
    riskScore: int = 0
    status: Literal["online", "offline", "unknown"] = "online"
    services: list[ServiceRecord] = Field(default_factory=list)
    firstDiscovered: str
    lastSeen: str
    scanHistory: list[AssetScanSnapshot] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    assetId: str
    assetIp: str
    assetHostname: Optional[str] = None
    scanId: str
    port: Optional[int] = None
    protocol: Optional[Literal["tcp", "udp"]] = None
    service: Optional[str] = None
    title: str
    severity: Severity
    classification: EvidenceClassification
    confidence: Literal["high", "medium", "low"] = "medium"
    status: FindingStatus = "open"
    cveId: Optional[str] = None
    cvssScore: Optional[float] = None
    cvssSource: Optional[str] = None
    evidence: str
    impact: str
    remediation: str
    remediationPriority: int = 10
    detectedAt: str
    firstSeen: Optional[str] = None
    lastSeen: Optional[str] = None
    analystNotes: Optional[str] = None
    verificationEvidence: Optional[str] = None
    statusUpdatedAt: Optional[str] = None
    references: list[str] = Field(default_factory=list)
    ruleId: str
    occurrenceCount: int = 1


class ScanRecord(BaseModel):
    id: str
    name: str
    target: str
    profile: ScanProfileId
    profileLabel: str
    status: ScanStatus
    startedAt: str
    completedAt: Optional[str] = None
    durationSeconds: Optional[int] = None
    progress: int = 0
    commandPreview: str
    hostsUp: int = 0
    hostsTotal: int = 0
    openPortsTotal: int = 0
    findingsTotal: int = 0
    criticalCount: int = 0
    highCount: int = 0
    mediumCount: int = 0
    lowCount: int = 0
    postureScore: int = 100
    isDemo: bool = False
    source: Literal["nmap_live", "xml_import", "demo_seed"] = "nmap_live"
    discoveredAssetIds: list[str] = Field(default_factory=list)
    errorMessage: Optional[str] = None


class ValidateTargetRequest(BaseModel):
    target: str
    profile: ScanProfileId = "standard_service"


class StartScanRequest(BaseModel):
    name: Optional[str] = None
    target: str
    profile: ScanProfileId = "standard_service"
    authorizedConfirmed: bool = False


class ImportXmlRequest(BaseModel):
    xmlContent: str
    scanName: Optional[str] = "Imported Nmap XML Scan"


class UpdateFindingStatusRequest(BaseModel):
    status: FindingStatus
    analystNotes: Optional[str] = None
    verificationEvidence: Optional[str] = None


class UpdateAuthorizedTargetsRequest(BaseModel):
    targets: list[str]


class AnalystQueryRequest(BaseModel):
    question: str
    scanId: Optional[str] = None
    assets: list[Asset] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    scans: list[ScanRecord] = Field(default_factory=list)


class AnalystQueryResponse(BaseModel):
    answer: str
    mode: Literal["gemini", "deterministic_fallback"]
    modelUsed: str
    referencedFindingIds: list[str] = Field(default_factory=list)
    referencedAssetIds: list[str] = Field(default_factory=list)
    disclaimer: str
