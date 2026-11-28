import { useEffect, useMemo, useState } from 'react';
import { apiClient } from '@/api/client';
import { selectAssessmentContext } from '@/lib/metrics';
import { useActiveDataset, useAppStore } from '@/store/useAppStore';
import type { Asset, Finding, ScanRecord } from '@/types/security';

export interface AssessmentContextState {
  isDemo: boolean;
  isWorkspace: boolean;
  activeScan: ScanRecord | null;
  assets: Asset[];
  findings: Finding[];
  scans: ScanRecord[];
  isLoading: boolean;
  error: string | null;
  isSnapshotValid: boolean;
}

/**
 * Shared assessment-context hook.
 * - Demo mode: synchronously derives context from local demo dataset (no backend calls).
 * - Live mode ('workspace'): returns merged workspace inventory.
 * - Live mode (individual scan): fetches immutable scan bundle via GET /api/v1/scans/{id}.
 */
export function useAssessmentContext(): AssessmentContextState {
  const { isDemo, assets: allAssets, findings: allFindings, scans: allScans } = useActiveDataset();
  const selectedScanContextId = useAppStore((s) => s.selectedScanContextId);

  const isWorkspace = selectedScanContextId === 'workspace';

  // Resolve a valid target scan ID when not in workspace mode
  const resolvedScanId = useMemo(() => {
    if (isWorkspace) return 'workspace';
    if (selectedScanContextId && allScans.some((s) => s.id === selectedScanContextId)) {
      return selectedScanContextId;
    }
    const completed = [...allScans]
      .filter((s) => s.status === 'completed')
      .sort((a, b) => new Date(a.startedAt).getTime() - new Date(b.startedAt).getTime());
    return completed[completed.length - 1]?.id ?? allScans[allScans.length - 1]?.id ?? null;
  }, [isWorkspace, selectedScanContextId, allScans]);

  const [liveBundle, setLiveBundle] = useState<{
    scanId: string;
    scan: ScanRecord;
    assets: Asset[];
    findings: Finding[];
  } | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (isDemo || isWorkspace || !resolvedScanId) {
      setIsLoading(false);
      setError(null);
      return;
    }

    let cancelled = false;
    setIsLoading(true);
    setError(null);

    apiClient
      .getScan(resolvedScanId)
      .then((bundle) => {
        if (cancelled) return;
        setLiveBundle({
          scanId: resolvedScanId,
          scan: bundle.scan,
          assets: bundle.assets,
          findings: bundle.findings,
        });
        setIsLoading(false);
      })
      .catch((err) => {
        if (cancelled) return;
        setLiveBundle(null);
        setError(err instanceof Error ? err.message : 'Failed to load assessment snapshot');
        setIsLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [isDemo, isWorkspace, resolvedScanId]);

  return useMemo(() => {
    if (isDemo || isWorkspace) {
      const ctx = selectAssessmentContext(allAssets, allFindings, allScans, resolvedScanId);
      return {
        isDemo,
        isWorkspace,
        activeScan: ctx.activeScan,
        assets: ctx.assets,
        findings: ctx.findings,
        scans: ctx.scans,
        isLoading: false,
        error: null,
        isSnapshotValid: true,
      };
    }

    if (!resolvedScanId) {
      return {
        isDemo: false,
        isWorkspace: false,
        activeScan: null,
        assets: [],
        findings: [],
        scans: [],
        isLoading: false,
        error: null,
        isSnapshotValid: false,
      };
    }

    if (liveBundle && liveBundle.scanId === resolvedScanId && !error) {
      return {
        isDemo: false,
        isWorkspace: false,
        activeScan: liveBundle.scan,
        assets: liveBundle.assets,
        findings: liveBundle.findings,
        scans: [liveBundle.scan],
        isLoading: false,
        error: null,
        isSnapshotValid: true,
      };
    }

    return {
      isDemo: false,
      isWorkspace: false,
      activeScan: allScans.find((s) => s.id === resolvedScanId) ?? null,
      assets: [],
      findings: [],
      scans: [],
      isLoading,
      error,
      isSnapshotValid: false,
    };
  }, [isDemo, isWorkspace, allAssets, allFindings, allScans, resolvedScanId, liveBundle, isLoading, error]);
}
