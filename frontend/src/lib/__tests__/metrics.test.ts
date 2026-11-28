import { describe, expect, it } from 'vitest';
import { DEMO_ASSETS, DEMO_FINDINGS, DEMO_SCANS } from '@/data/demoDataset';
import { deriveDashboardMetrics } from '@/lib/metrics';

describe('deriveDashboardMetrics', () => {
  it('computes consistent metrics directly from the demo dataset', () => {
    const metrics = deriveDashboardMetrics(DEMO_ASSETS, DEMO_FINDINGS, DEMO_SCANS);
    expect(metrics.totalAssets).toBe(12);
    expect(metrics.totalOpenPorts).toBe(
      DEMO_ASSETS.reduce((acc, a) => acc + a.services.length, 0),
    );
    expect(metrics.criticalCount).toBe(2);
    expect(metrics.highCount).toBe(4);
    expect(metrics.postureScore).toBeGreaterThanOrEqual(12);
    expect(metrics.postureScore).toBeLessThanOrEqual(99);
    expect(metrics.postureScore).toBe(DEMO_SCANS[DEMO_SCANS.length - 1].postureScore);
    expect(metrics.postureTrend).toHaveLength(DEMO_SCANS.length);
  });

  it('handles empty live dataset gracefully', () => {
    const metrics = deriveDashboardMetrics([], [], []);
    expect(metrics.totalAssets).toBe(0);
    expect(metrics.totalOpenPorts).toBe(0);
    expect(metrics.postureScore).toBe(100);
    expect(metrics.lastScanTimestamp).toBeNull();
  });
});
