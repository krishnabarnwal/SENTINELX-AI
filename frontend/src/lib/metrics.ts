import type { Asset, Finding, ScanRecord, Severity } from '@/types/security';

export interface DerivedDashboardMetrics {
  totalAssets: number;
  onlineAssets: number;
  totalOpenPorts: number;
  openFindingsCount: number;
  totalFindingsCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  infoCount: number;
  postureScore: number;
  lastScanTimestamp: string | null;
  deltas: {
    assetsDelta: number;
    portsDelta: number;
    findingsDelta: number;
    criticalHighDelta: number;
    postureDelta: number;
  };
  severityDistribution: Array<{
    severity: Severity;
    label: string;
    count: number;
    color: string;
  }>;
  exposedServices: Array<{
    service: string;
    port: number;
    hostCount: number;
    maxSeverity: Severity;
  }>;
  topRiskAssets: Asset[];
  postureTrend: Array<{
    scanId: string;
    dateLabel: string;
    score: number;
    findings: number;
    criticalHigh: number;
  }>;
}

export const SEVERITY_COLORS: Record<Severity, string> = {
  critical: '#EF4444',
  high: '#F97316',
  medium: '#EAB308',
  low: '#22C55E',
  info: '#60A5FA',
};

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export function computePostureScore(findings: Finding[], assetCount: number): number {
  if (assetCount === 0) return 100;
  const active = findings.filter(
    (f) =>
      f.status === 'open' ||
      f.status === 'under_review' ||
      f.status === 'remediation_planned' ||
      f.status === 'acknowledged',
  );
  let penalty = 0;
  for (const f of active) {
    if (f.severity === 'critical') penalty += 8.5;
    else if (f.severity === 'high') penalty += 3.2;
    else if (f.severity === 'medium') penalty += 0.9;
    else if (f.severity === 'low') penalty += 0.25;
  }
  const raw = Math.round(Math.max(12, Math.min(99, 100 - penalty)));
  return raw;
}

export function selectAssessmentContext(
  assets: Asset[],
  findings: Finding[],
  scans: ScanRecord[],
  selectedScanId: string | null | undefined,
): {
  activeScan: ScanRecord | null;
  assets: Asset[];
  findings: Finding[];
  scans: ScanRecord[];
} {
  if (!selectedScanId || selectedScanId === 'workspace') {
    const completed = [...scans]
      .filter((s) => s.status === 'completed')
      .sort((a, b) => new Date(a.startedAt).getTime() - new Date(b.startedAt).getTime());
    return {
      activeScan: completed[completed.length - 1] ?? scans[scans.length - 1] ?? null,
      assets,
      findings,
      scans,
    };
  }

  const activeScan = scans.find((s) => s.id === selectedScanId) ?? null;
  if (!activeScan) {
    return { activeScan: null, assets, findings, scans };
  }

  const assetIdSet = new Set(activeScan.discoveredAssetIds);
  const scopedAssets = assets.filter((a) => assetIdSet.has(a.id));
  const scopedFindings = findings.filter(
    (f) => f.scanId === activeScan.id || assetIdSet.has(f.assetId),
  );
  return {
    activeScan,
    assets: scopedAssets,
    findings: scopedFindings,
    scans: [activeScan],
  };
}

export function deriveDashboardMetrics(
  assets: Asset[],
  findings: Finding[],
  scans: ScanRecord[],
): DerivedDashboardMetrics {
  const completedScans = [...scans]
    .filter((s) => s.status === 'completed')
    .sort((a, b) => new Date(a.startedAt).getTime() - new Date(b.startedAt).getTime());

  const latestScan = completedScans[completedScans.length - 1] ?? null;
  const prevScan = completedScans[completedScans.length - 2] ?? null;

  const totalAssets = assets.length;
  const onlineAssets = assets.filter((a) => a.status === 'online').length;
  const totalOpenPorts = assets.reduce(
    (acc, a) => acc + a.services.filter((s) => s.state === 'open').length,
    0,
  );

  const activeFindings = findings.filter(
    (f) =>
      f.status !== 'remediated' &&
      f.status !== 'accepted_risk' &&
      f.status !== 'false_positive',
  );

  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  for (const f of activeFindings) {
    counts[f.severity] += 1;
  }

  const postureScore = computePostureScore(findings, totalAssets);

  // Compute deltas against previous completed scan when available
  const deltas = prevScan
    ? {
        assetsDelta: totalAssets - prevScan.hostsUp,
        portsDelta: totalOpenPorts - prevScan.openPortsTotal,
        findingsDelta: activeFindings.length - prevScan.findingsTotal,
        criticalHighDelta:
          counts.critical +
          counts.high -
          (prevScan.criticalCount + prevScan.highCount),
        postureDelta: postureScore - prevScan.postureScore,
      }
    : {
        assetsDelta: 0,
        portsDelta: 0,
        findingsDelta: 0,
        criticalHighDelta: 0,
        postureDelta: 0,
      };

  // Service exposure aggregation
  const serviceMap = new Map<
    string,
    { service: string; port: number; hostSet: Set<string>; maxSeverity: Severity }
  >();

  for (const asset of assets) {
    for (const svc of asset.services) {
      if (svc.state !== 'open') continue;
      const key = `${svc.service}:${svc.port}`;
      const existing = serviceMap.get(key);
      const relatedFindings = activeFindings.filter(
        (f) => f.assetId === asset.id && f.port === svc.port,
      );
      let topSev: Severity = 'info';
      for (const rf of relatedFindings) {
        if (SEVERITY_ORDER[rf.severity] > SEVERITY_ORDER[topSev]) {
          topSev = rf.severity;
        }
      }
      if (!existing) {
        serviceMap.set(key, {
          service: svc.service,
          port: svc.port,
          hostSet: new Set([asset.id]),
          maxSeverity: topSev,
        });
      } else {
        existing.hostSet.add(asset.id);
        if (SEVERITY_ORDER[topSev] > SEVERITY_ORDER[existing.maxSeverity]) {
          existing.maxSeverity = topSev;
        }
      }
    }
  }

  const exposedServices = Array.from(serviceMap.values())
    .map((item) => ({
      service: item.service,
      port: item.port,
      hostCount: item.hostSet.size,
      maxSeverity: item.maxSeverity,
    }))
    .sort((a, b) => {
      if (b.hostCount !== a.hostCount) return b.hostCount - a.hostCount;
      return SEVERITY_ORDER[b.maxSeverity] - SEVERITY_ORDER[a.maxSeverity];
    })
    .slice(0, 7);

  const topRiskAssets = [...assets]
    .sort((a, b) => b.riskScore - a.riskScore)
    .slice(0, 6);

  const postureTrend = completedScans.map((s) => ({
    scanId: s.id,
    dateLabel: new Date(s.startedAt).toLocaleDateString('en-US', {
      month: 'short',
      day: 'numeric',
    }),
    score:
      latestScan && s.id === latestScan.id ? postureScore : s.postureScore,
    findings:
      latestScan && s.id === latestScan.id
        ? activeFindings.length
        : s.findingsTotal,
    criticalHigh:
      latestScan && s.id === latestScan.id
        ? counts.critical + counts.high
        : s.criticalCount + s.highCount,
  }));

  return {
    totalAssets,
    onlineAssets,
    totalOpenPorts,
    openFindingsCount: activeFindings.length,
    totalFindingsCount: findings.length,
    criticalCount: counts.critical,
    highCount: counts.high,
    mediumCount: counts.medium,
    lowCount: counts.low,
    infoCount: counts.info,
    postureScore,
    lastScanTimestamp: latestScan?.completedAt ?? latestScan?.startedAt ?? null,
    deltas,
    severityDistribution: [
      { severity: 'critical', label: 'Critical', count: counts.critical, color: SEVERITY_COLORS.critical },
      { severity: 'high', label: 'High', count: counts.high, color: SEVERITY_COLORS.high },
      { severity: 'medium', label: 'Medium', count: counts.medium, color: SEVERITY_COLORS.medium },
      { severity: 'low', label: 'Low', count: counts.low, color: SEVERITY_COLORS.low },
      { severity: 'info', label: 'Info', count: counts.info, color: SEVERITY_COLORS.info },
    ],
    exposedServices,
    topRiskAssets,
    postureTrend,
  };
}

export function formatRelativeTime(iso: string | null): string {
  if (!iso) return 'Never';
  const diffMs = Date.now() - new Date(iso).getTime();
  const mins = Math.floor(diffMs / 60000);
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

export function formatDuration(seconds: number | null): string {
  if (seconds == null) return '—';
  if (seconds < 60) return `${seconds}s`;
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}m ${s}s`;
}
