import React, { useMemo, useState } from 'react';
import { GitCompare, History, Search } from 'lucide-react';
import { useActiveDataset } from '@/store/useAppStore';
import { formatDuration } from '@/lib/metrics';
import { EmptyState } from '@/components/ui/EmptyState';

export const HistoryPage: React.FC = () => {
  const { scans, assets } = useActiveDataset();
  const [query, setQuery] = useState('');

  const sortedScans = useMemo(
    () =>
      [...scans]
        .filter((s) => {
          const q = query.trim().toLowerCase();
          if (!q) return true;
          return (
            s.name.toLowerCase().includes(q) ||
            s.id.toLowerCase().includes(q) ||
            s.target.toLowerCase().includes(q) ||
            s.profileLabel.toLowerCase().includes(q)
          );
        })
        .sort(
          (a, b) =>
            new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime(),
        ),
    [scans, query],
  );

  const [baselineId, setBaselineId] = useState<string>(
    sortedScans[1]?.id ?? sortedScans[0]?.id ?? '',
  );
  const [targetScanId, setTargetScanId] = useState<string>(
    sortedScans[0]?.id ?? '',
  );

  const comparison = useMemo(() => {
    const base = scans.find((s) => s.id === baselineId);
    const curr = scans.find((s) => s.id === targetScanId);
    if (!base || !curr) return null;

    const baseSet = new Set(base.discoveredAssetIds);
    const currSet = new Set(curr.discoveredAssetIds);

    const addedIds = curr.discoveredAssetIds.filter((id) => !baseSet.has(id));
    const removedIds = base.discoveredAssetIds.filter((id) => !currSet.has(id));

    const assetLookup = new Map(assets.map((a) => [a.id, a]));
    const addedAssets = addedIds.map((id) => assetLookup.get(id)?.ip ?? id);
    const removedAssets = removedIds.map((id) => assetLookup.get(id)?.ip ?? id);

    // Check changed services across snapshots where available
    const changedServices: Array<{ ip: string; addedPorts: number[]; removedPorts: number[] }> = [];
    for (const asset of assets) {
      const sBase = asset.scanHistory.find((h) => h.scanId === base.id);
      const sCurr = asset.scanHistory.find((h) => h.scanId === curr.id);
      if (sBase && sCurr) {
        const bPorts = new Set(sBase.openPorts);
        const cPorts = new Set(sCurr.openPorts);
        const addedPorts = sCurr.openPorts.filter((p) => !bPorts.has(p));
        const removedPorts = sBase.openPorts.filter((p) => !cPorts.has(p));
        if (addedPorts.length > 0 || removedPorts.length > 0) {
          changedServices.push({ ip: asset.ip, addedPorts, removedPorts });
        }
      }
    }

    return {
      base,
      curr,
      addedAssets,
      removedAssets,
      changedServices,
      postureDelta: curr.postureScore - base.postureScore,
      findingsDelta: curr.findingsTotal - base.findingsTotal,
      portsDelta: curr.openPortsTotal - base.openPortsTotal,
    };
  }, [scans, assets, baselineId, targetScanId]);

  if (scans.length === 0) {
    return (
      <EmptyState
        title="No scan history recorded"
        description="Execute an authorized scan or import Nmap XML to build an auditable scan history."
        icon={<History className="h-5 w-5" />}
      />
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F1F5F9]">
            Scan History &amp; Baseline Comparison
          </h1>
          <p className="text-xs text-[#94A3B8]">
            Audit past scan runs, execution timings, and host/port deltas between assessments.
          </p>
        </div>

        <div className="flex items-center gap-2 rounded-md border border-[#202C3C] bg-[#101722] px-2.5 py-1.5">
          <Search className="h-3.5 w-3.5 text-[#94A3B8]" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter scans..."
            className="w-44 bg-transparent text-xs text-[#F1F5F9] placeholder-[#94A3B8] focus:outline-none"
          />
        </div>
      </div>

      {/* Scan Comparison Card */}
      {scans.length >= 2 && comparison && (
        <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-3 border-b border-[#202C3C] pb-3">
            <div className="flex items-center gap-2">
              <GitCompare className="h-4 w-4 text-[#14B8A6]" />
              <h2 className="text-sm font-semibold text-[#F1F5F9]">
                Scan Delta Comparison
              </h2>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={baselineId}
                onChange={(e) => setBaselineId(e.target.value)}
                className="rounded border border-[#202C3C] bg-[#0B101A] px-2.5 py-1 text-xs text-[#F1F5F9]"
                aria-label="Baseline scan"
              >
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    Baseline: {s.name}
                  </option>
                ))}
              </select>
              <span className="text-[#94A3B8]">vs</span>
              <select
                value={targetScanId}
                onChange={(e) => setTargetScanId(e.target.value)}
                className="rounded border border-[#202C3C] bg-[#0B101A] px-2.5 py-1 text-xs text-[#F1F5F9]"
                aria-label="Comparison scan"
              >
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    Target: {s.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-4 text-xs">
            <div className="rounded border border-[#202C3C] bg-[#0B101A] p-3">
              <div className="text-[10px] uppercase text-[#94A3B8]">Posture Delta</div>
              <div
                className={`font-mono-tech mt-1 text-lg font-bold ${
                  comparison.postureDelta >= 0 ? 'text-[#22C55E]' : 'text-[#EF4444]'
                }`}
              >
                {comparison.postureDelta >= 0
                  ? `+${comparison.postureDelta}`
                  : comparison.postureDelta}{' '}
                pts
              </div>
              <div className="text-[11px] text-[#94A3B8]">
                {comparison.base.postureScore} → {comparison.curr.postureScore}
              </div>
            </div>

            <div className="rounded border border-[#202C3C] bg-[#0B101A] p-3">
              <div className="text-[10px] uppercase text-[#94A3B8]">
                Newly Discovered Assets ({comparison.addedAssets.length})
              </div>
              <div className="font-mono-tech mt-1 text-[11px] text-[#22C55E]">
                {comparison.addedAssets.length > 0
                  ? comparison.addedAssets.join(', ')
                  : 'None'}
              </div>
            </div>

            <div className="rounded border border-[#202C3C] bg-[#0B101A] p-3">
              <div className="text-[10px] uppercase text-[#94A3B8]">
                Removed / Offline Assets ({comparison.removedAssets.length})
              </div>
              <div className="font-mono-tech mt-1 text-[11px] text-[#F97316]">
                {comparison.removedAssets.length > 0
                  ? comparison.removedAssets.join(', ')
                  : 'None'}
              </div>
            </div>

            <div className="rounded border border-[#202C3C] bg-[#0B101A] p-3">
              <div className="text-[10px] uppercase text-[#94A3B8]">
                Changed Ports / Services
              </div>
              <div className="mt-1 space-y-0.5 text-[11px]">
                {comparison.changedServices.length === 0 ? (
                  <span className="text-[#94A3B8]">No port changes recorded</span>
                ) : (
                  comparison.changedServices.map((cs) => (
                    <div key={cs.ip} className="font-mono-tech text-[#F1F5F9]">
                      {cs.ip}:{' '}
                      {cs.removedPorts.length > 0 && (
                        <span className="text-[#22C55E]">
                          -{cs.removedPorts.join(',')}
                        </span>
                      )}{' '}
                      {cs.addedPorts.length > 0 && (
                        <span className="text-[#EF4444]">
                          +{cs.addedPorts.join(',')}
                        </span>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* History Table */}
      <div className="overflow-hidden rounded-lg border border-[#202C3C] bg-[#101722]">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#202C3C] bg-[#0B101A] text-[11px] uppercase tracking-wider text-[#94A3B8]">
                <th className="px-4 py-2.5 font-medium">Scan ID / Name</th>
                <th className="px-4 py-2.5 font-medium">Target</th>
                <th className="px-4 py-2.5 font-medium">Profile</th>
                <th className="px-4 py-2.5 font-medium">Started</th>
                <th className="px-4 py-2.5 font-medium">Duration</th>
                <th className="px-4 py-2.5 text-center font-medium">Hosts</th>
                <th className="px-4 py-2.5 text-center font-medium">Findings</th>
                <th className="px-4 py-2.5 text-right font-medium">Posture</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#202C3C]/70">
              {sortedScans.map((sc) => (
                <tr key={sc.id} className="hover:bg-[#151E2B]">
                  <td className="px-4 py-3">
                    <div className="font-medium text-[#F1F5F9]">{sc.name}</div>
                    <div className="font-mono-tech text-[10px] text-[#94A3B8]">
                      {sc.id} · {sc.source}
                    </div>
                  </td>
                  <td className="font-mono-tech px-4 py-3 text-[#F1F5F9]">
                    {sc.target}
                  </td>
                  <td className="px-4 py-3 text-[#94A3B8]">{sc.profileLabel}</td>
                  <td className="px-4 py-3 text-[11px] text-[#94A3B8]">
                    {new Date(sc.startedAt).toLocaleString()}
                  </td>
                  <td className="font-mono-tech px-4 py-3 text-[#94A3B8]">
                    {formatDuration(sc.durationSeconds)}
                  </td>
                  <td className="font-mono-tech px-4 py-3 text-center text-[#F1F5F9]">
                    {sc.hostsUp}
                  </td>
                  <td className="font-mono-tech px-4 py-3 text-center text-[#F1F5F9]">
                    {sc.findingsTotal}
                  </td>
                  <td className="font-mono-tech px-4 py-3 text-right font-semibold text-[#14B8A6]">
                    {sc.postureScore}/100
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
