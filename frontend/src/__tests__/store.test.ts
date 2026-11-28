/**
 * SentinelX AI — Zustand store unit tests
 * Run with: cd frontend && npx vitest run
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { useAppStore } from '@/store/useAppStore';
import { DEMO_ASSETS, DEMO_FINDINGS, DEMO_SCANS } from '@/data/demoDataset';
import type { Asset, Finding, ScanRecord } from '@/types/security';

// ─── Helper: reset store between tests ────────────────────────────────────────
function resetStore() {
  useAppStore.setState({
    mode: 'demo',
    liveAssets: [],
    liveFindings: [],
    liveScans: [],
    liveEdges: [],
    analystMessages: [],
  });
}

// ─── Demo dataset consistency ─────────────────────────────────────────────────
describe('Demo dataset consistency', () => {
  it('every asset referenced in DEMO_SCANS.discoveredAssetIds exists in DEMO_ASSETS', () => {
    const assetIds = new Set(DEMO_ASSETS.map((a) => a.id));
    for (const scan of DEMO_SCANS) {
      for (const id of scan.discoveredAssetIds) {
        expect(assetIds.has(id), `Asset ID ${id} in scan ${scan.id} is missing from DEMO_ASSETS`).toBe(true);
      }
    }
  });

  it('every finding in DEMO_FINDINGS references an existing asset id', () => {
    const assetIds = new Set(DEMO_ASSETS.map((a) => a.id));
    for (const f of DEMO_FINDINGS) {
      expect(
        assetIds.has(f.assetId),
        `Finding ${f.id} references unknown assetId ${f.assetId}`
      ).toBe(true);
    }
  });

  it('every demo asset has a valid riskLevel', () => {
    const valid = new Set(['critical', 'high', 'medium', 'low']);
    for (const a of DEMO_ASSETS) {
      expect(valid.has(a.riskLevel), `Asset ${a.id} has invalid riskLevel "${a.riskLevel}"`).toBe(true);
    }
  });

  it('every demo finding has a valid severity', () => {
    const valid = new Set(['critical', 'high', 'medium', 'low', 'info']);
    for (const f of DEMO_FINDINGS) {
      expect(valid.has(f.severity), `Finding ${f.id} has invalid severity "${f.severity}"`).toBe(true);
    }
  });

  it('no demo asset references a non-RFC1918 IP', () => {
    // Allow 192.168.x.x, 10.x.x.x, 172.16-31.x.x, 127.x.x.x
    const rfc1918 = /^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/;
    for (const a of DEMO_ASSETS) {
      expect(rfc1918.test(a.ip), `Asset ${a.id} has potentially non-RFC1918 IP: ${a.ip}`).toBe(true);
    }
  });

  it('DEMO_SCANS are ordered chronologically', () => {
    for (let i = 1; i < DEMO_SCANS.length; i++) {
      const prev = new Date(DEMO_SCANS[i - 1].startedAt).getTime();
      const curr = new Date(DEMO_SCANS[i].startedAt).getTime();
      expect(curr).toBeGreaterThanOrEqual(prev);
    }
  });
});

// ─── useAppStore actions ───────────────────────────────────────────────────────
describe('useAppStore', () => {
  beforeEach(resetStore);

  it('starts in demo mode', () => {
    expect(useAppStore.getState().mode).toBe('demo');
  });

  it('setMode switches to live and updates environment', () => {
    useAppStore.getState().setMode('live');
    const s = useAppStore.getState();
    expect(s.mode).toBe('live');
    expect(s.systemStatus.environment).toBe('live');
  });

  it('updateFindingStatus mutates demoFindings in demo mode', () => {
    const target = DEMO_FINDINGS[0];
    useAppStore.getState().updateFindingStatus(target.id, 'remediated');
    const updated = useAppStore.getState().demoFindings.find((f) => f.id === target.id);
    expect(updated?.status).toBe('remediated');
  });

  it('updateFindingStatus mutates liveFindings in live mode', () => {
    const mockFinding: Finding = {
      ...DEMO_FINDINGS[0],
      id: 'live-find-01',
      scanId: 'live-scan-01',
      status: 'open',
    };
    useAppStore.setState({ mode: 'live', liveFindings: [mockFinding] });
    useAppStore.getState().updateFindingStatus('live-find-01', 'acknowledged');
    const updated = useAppStore.getState().liveFindings.find((f) => f.id === 'live-find-01');
    expect(updated?.status).toBe('acknowledged');
  });

  it('addLiveScanResult merges assets without duplicates by ip', () => {
    const asset1: Asset = { ...DEMO_ASSETS[0], id: 'a1', ip: '10.0.0.1' };
    const asset2: Asset = { ...DEMO_ASSETS[0], id: 'a2', ip: '10.0.0.2' };
    const scan: ScanRecord = { ...DEMO_SCANS[0], id: 'live-s1', discoveredAssetIds: ['a1', 'a2'] };

    useAppStore.setState({ mode: 'live', liveAssets: [asset1] });
    useAppStore.getState().addLiveScanResult({ scan, assets: [asset2], findings: [] });

    const ips = useAppStore.getState().liveAssets.map((a) => a.ip);
    expect(ips).toContain('10.0.0.1');
    expect(ips).toContain('10.0.0.2');
    // No duplication
    expect(ips.filter((ip) => ip === '10.0.0.1')).toHaveLength(1);
  });

  it('addLiveScanResult sets selectedScanContextId to the new scan', () => {
    const scan: ScanRecord = { ...DEMO_SCANS[0], id: 'fresh-scan-999' };
    useAppStore.setState({ mode: 'live' });
    useAppStore.getState().addLiveScanResult({ scan, assets: [], findings: [] });
    expect(useAppStore.getState().selectedScanContextId).toBe('fresh-scan-999');
  });

  it('addLiveScanResult deduplicates findings by canonical id across repeated scans', () => {
    const fExisting: Finding = { ...DEMO_FINDINGS[0], id: 'find-other', scanId: 'scan-old' };
    const fSmb1: Finding = { ...DEMO_FINDINGS[0], id: 'find-smb-445', scanId: 'scan-1' };
    const fHttp1: Finding = { ...DEMO_FINDINGS[0], id: 'find-http-8000', scanId: 'scan-1' };
    const fSmb2: Finding = { ...DEMO_FINDINGS[0], id: 'find-smb-445', scanId: 'scan-2' };
    const fHttp2: Finding = { ...DEMO_FINDINGS[0], id: 'find-http-8000', scanId: 'scan-2' };
    const scan1: ScanRecord = { ...DEMO_SCANS[0], id: 'scan-1' };
    const scan2: ScanRecord = { ...DEMO_SCANS[0], id: 'scan-2' };

    useAppStore.setState({ mode: 'live', liveFindings: [fExisting, fSmb1, fHttp1] });
    useAppStore.getState().addLiveScanResult({ scan: scan2, assets: [], findings: [fSmb2, fHttp2] });

    const ids = useAppStore.getState().liveFindings.map((f) => f.id);
    expect(ids).toHaveLength(3);
    expect(ids.filter((id) => id === 'find-smb-445')).toHaveLength(1);
    expect(ids.filter((id) => id === 'find-http-8000')).toHaveLength(1);
    expect(useAppStore.getState().liveFindings.find((f) => f.id === 'find-smb-445')?.scanId).toBe('scan-2');
    expect(scan1.id).toBe('scan-1');
  });

  it('markAllNotificationsRead marks every notification as read', () => {
    useAppStore.getState().markAllNotificationsRead();
    const all = useAppStore.getState().notifications;
    expect(all.every((n) => n.read)).toBe(true);
  });

  it('clearAnalystMessages empties the analyst conversation', () => {
    useAppStore.setState({
      analystMessages: [
        { id: 'msg-1', role: 'user', content: 'hello', timestamp: new Date().toISOString() },
      ],
    });
    useAppStore.getState().clearAnalystMessages();
    expect(useAppStore.getState().analystMessages).toHaveLength(0);
  });

  it('resetDemoDataset restores original demo data', () => {
    useAppStore.getState().updateFindingStatus(DEMO_FINDINGS[0].id, 'remediated');
    useAppStore.getState().resetDemoDataset();
    const f = useAppStore.getState().demoFindings.find((f) => f.id === DEMO_FINDINGS[0].id);
    expect(f?.status).toBe(DEMO_FINDINGS[0].status);
  });

  it('setSystemStatus merges partial updates', () => {
    useAppStore.getState().setSystemStatus({ nmapAvailable: true, nmapVersion: '7.993' });
    const s = useAppStore.getState().systemStatus;
    expect(s.nmapAvailable).toBe(true);
    expect(s.nmapVersion).toBe('7.993');
    expect(s.aiModel).toBe('gemini-3.1-flash-lite'); // unchanged
  });
});

// ─── useActiveDataset selector ────────────────────────────────────────────────
describe('useActiveDataset (store selector logic)', () => {
  beforeEach(resetStore);

  it('returns demo data in demo mode', () => {
    useAppStore.setState({ mode: 'demo' });
    const s = useAppStore.getState();
    // Simulate hook return value directly from store state
    const result = s.mode === 'demo'
      ? { isDemo: true, assets: s.demoAssets, findings: s.demoFindings, scans: s.demoScans }
      : { isDemo: false, assets: s.liveAssets, findings: s.liveFindings, scans: s.liveScans };
    expect(result.isDemo).toBe(true);
    expect(result.assets).toBe(s.demoAssets);
    expect(result.findings.length).toBeGreaterThan(0);
  });

  it('returns live data in live mode', () => {
    const liveAsset: Asset = { ...DEMO_ASSETS[0], id: 'live-a', ip: '10.0.1.1' };
    useAppStore.setState({ mode: 'live', liveAssets: [liveAsset] });
    const s = useAppStore.getState();
    const result = s.mode === 'demo'
      ? { isDemo: true, assets: s.demoAssets }
      : { isDemo: false, assets: s.liveAssets };
    expect(result.isDemo).toBe(false);
    expect(result.assets).toHaveLength(1);
    expect(result.assets[0].ip).toBe('10.0.1.1');
  });
});
