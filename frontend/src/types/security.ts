export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type EvidenceClassification =
  | 'confirmed_observation'
  | 'configuration_risk'
  | 'potential_vulnerability'
  | 'verified_vulnerability'
  | 'insufficient_evidence';

export type FindingStatus =
  | 'open'
  | 'under_review'
  | 'remediation_planned'
  | 'acknowledged'
  | 'remediated'
  | 'accepted_risk'
  | 'false_positive';

export type AssetCategory =
  | 'gateway'
  | 'server'
  | 'database'
  | 'workstation'
  | 'container_host'
  | 'storage'
  | 'iot'
  | 'security_appliance';

export type ScanProfileId =
  | 'quick_discovery'
  | 'standard_service'
  | 'deep_version_os'
  | 'port_audit_top1000';

export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';

export interface ServiceRecord {
  port: number;
  protocol: 'tcp' | 'udp';
  state: 'open' | 'filtered' | 'open|filtered';
  service: string;
  product?: string | null;
  version?: string | null;
  extrainfo?: string | null;
  banner?: string | null;
  cpe?: string | null;
}

export interface AssetScanSnapshot {
  scanId: string;
  timestamp: string;
  openPorts: number[];
  riskLevel: Exclude<Severity, 'info'>;
}

export interface Asset {
  id: string;
  ip: string;
  hostname: string | null;
  macAddress: string | null;
  vendor: string | null;
  osName: string | null;
  osAccuracy: number | null;
  category: AssetCategory;
  subnet: string;
  riskLevel: Exclude<Severity, 'info'>;
  riskScore: number; // 0-100
  status: 'online' | 'offline' | 'unknown';
  services: ServiceRecord[];
  firstDiscovered: string;
  lastSeen: string;
  scanHistory: AssetScanSnapshot[];
  tags: string[];
  notes?: string;
}

export interface Finding {
  id: string;
  assetId: string;
  assetIp: string;
  assetHostname: string | null;
  scanId: string;
  port: number | null;
  protocol: 'tcp' | 'udp' | null;
  service: string | null;
  title: string;
  severity: Severity;
  classification: EvidenceClassification;
  confidence: 'high' | 'medium' | 'low';
  status: FindingStatus;
  cveId: string | null;
  cvssScore: number | null;
  cvssSource: string | null;
  evidence: string;
  impact: string;
  remediation: string;
  remediationPriority: number; // 1 = highest
  detectedAt: string;
  firstSeen?: string | null;
  lastSeen?: string | null;
  analystNotes?: string | null;
  verificationEvidence?: string | null;
  statusUpdatedAt?: string | null;
  references?: string[];
  ruleId: string;
}

export interface ScanRecord {
  id: string;
  name: string;
  target: string;
  profile: ScanProfileId;
  profileLabel: string;
  status: ScanStatus;
  startedAt: string;
  completedAt: string | null;
  durationSeconds: number | null;
  progress: number;
  commandPreview: string;
  hostsUp: number;
  hostsTotal: number;
  openPortsTotal: number;
  findingsTotal: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  postureScore: number;
  isDemo: boolean;
  source: 'nmap_live' | 'xml_import' | 'demo_seed';
  discoveredAssetIds: string[];
  errorMessage?: string | null;
}

export interface TopologyEdge {
  id: string;
  source: string;
  target: string;
  relationship: 'observed_gateway' | 'inferred_subnet' | 'service_dependency';
  label: string;
  inferred: boolean;
}

export interface SystemStatus {
  backendReachable: boolean;
  databaseConnected: boolean;
  databaseType: string;
  nmapAvailable: boolean;
  nmapVersion: string | null;
  aiAvailable: boolean;
  aiModel: string;
  authorizedTargets: string[];
  environment: 'demo' | 'live';
}

export interface AnalystMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  mode?: 'gemini' | 'deterministic_fallback';
  referencedFindingIds?: string[];
  referencedAssetIds?: string[];
  scanContextId?: string;
}

export interface AppNotification {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  timestamp: string;
  read: boolean;
  route?: string;
}
