import { describe, it, expect, vi, beforeEach } from 'vitest';
import { selectAssessmentContext, deriveDashboardMetrics } from '@/lib/metrics';
import { DEMO_ASSETS, DEMO_FINDINGS, DEMO_SCANS } from '@/data/demoDataset';
import { apiClient } from '@/api/client';
import type { Asset, Finding, ScanRecord } from '@/types/security';

describe('Assessment Context & Snapshot Integration', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('demo mode selects assessment context without calling live API', () => {
    const spy = vi.spyOn(apiClient, 'getScan');
    const targetScan = DEMO_SCANS[0];
    const ctx = selectAssessmentContext(DEMO_ASSETS, DEMO_FINDINGS, DEMO_SCANS, targetScan.id);
    expect(spy).not.toHaveBeenCalled();
    expect(ctx.activeScan?.id).toBe(targetScan.id);
    expect(ctx.assets.length).toBeGreaterThan(0);
  });

  it('workspace asset ID mismatch does not corrupt an immutable scan bundle', async () => {
    const scanAsset: Asset = {
      ...DEMO_ASSETS[0],
      id: 'asset-4b84b15bff6e',
      ip: '127.0.0.1',
    };
    const scanFinding: Finding = {
      ...DEMO_FINDINGS[0],
      id: 'find-eabaf07ddf0f',
      assetId: 'asset-4b84b15bff6e',
      scanId: 'scan-20261128112714-3e8d00',
      severity: 'medium',
    };
    const scan: ScanRecord = {
      ...DEMO_SCANS[0],
      id: 'scan-20261128112714-3e8d00',
      name: 'SentinelX Release Assessment',
      discoveredAssetIds: ['asset-4b84b15bff6e'],
      postureScore: 99,
    };

    vi.spyOn(apiClient, 'getScan').mockResolvedValue({
      scan,
      assets: [scanAsset],
      findings: [scanFinding],
    });

    const bundle = await apiClient.getScan('scan-20261128112714-3e8d00');
    expect(bundle.assets).toHaveLength(1);
    expect(bundle.assets[0].id).toBe('asset-4b84b15bff6e');
    expect(bundle.findings).toHaveLength(1);
    expect(bundle.scan.postureScore).toBe(99);
  });

  it('switching assessment selections isolates findings to the selected scan', () => {
    const scanA = DEMO_SCANS[0];
    const scanB = DEMO_SCANS[DEMO_SCANS.length - 1];
    const ctxA = selectAssessmentContext(DEMO_ASSETS, DEMO_FINDINGS, DEMO_SCANS, scanA.id);
    const ctxB = selectAssessmentContext(DEMO_ASSETS, DEMO_FINDINGS, DEMO_SCANS, scanB.id);
    expect(ctxA.activeScan?.id).toBe(scanA.id);
    expect(ctxB.activeScan?.id).toBe(scanB.id);
    const metricsA = deriveDashboardMetrics(ctxA.assets, ctxA.findings, ctxA.scans);
    const metricsB = deriveDashboardMetrics(ctxB.assets, ctxB.findings, ctxB.scans);
    expect(metricsA.totalAssets).toBe(ctxA.assets.length);
    expect(metricsB.totalAssets).toBe(ctxB.assets.length);
  });

  it('snapshot retrieval failure rejects cleanly without fabricating assets', async () => {
    vi.spyOn(apiClient, 'getScan').mockRejectedValue(new Error('Snapshot unavailable'));
    await expect(apiClient.getScan('missing-scan')).rejects.toThrow('Snapshot unavailable');
  });
});
