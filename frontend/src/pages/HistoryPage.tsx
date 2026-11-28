import React, { useMemo, useState } from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { GitCompare, History, Search, TrendingUp } from 'lucide-react';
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

  const chronologicalScans = useMemo(
    () =>
      [...scans]
        .filter((s) => s.status === 'completed')
        .sort(
          (a, b) =>
            new Date(a.startedAt).getTime() - new Date(b.startedAt).getTime(),
        )
        .map((s) => ({
          label: new Date(s.startedAt).toLocaleDateString('en-US', {
            month: 'short',
            day: 'numeric',
          }),
          name: s.name,
          posture: s.postureScore,
          findings: s.findingsTotal,
        })),
    [scans],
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
      scopeMismatch: base.target !== curr.target || base.profile !== curr.profile,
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
        icon={<History className="h-6 w-6 text-[#14B8A6]" />}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-[26px] font-semibold tracking-tight text-[#F1F5F9] sm:text-[28px]">
            Scan History &amp; Baseline Comparison
          </h1>
          <p className="mt-1 text-sm text-[#A8B5C7]">
            Audit completed scan runs, execution timings, and host/port deltas across assessments.
          </p>
        </div>

        <div className="flex items-center gap-2 rounded-lg border border-[#253244] bg-[#111A27] px-3 py-2">
          <Search className="h-4 w-4 text-[#75869B]" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter scans by name, ID, target..."
            className="w-52 bg-transparent text-[13px] text-[#F1F5F9] placeholder-[#75869B] focus:outline-none"
          />
        </div>
      </div>

      {/* Historical Trend */}
      {chronologicalScans.length >= 2 && (
        <div className="rounded-xl border border-[#253244] bg-[#111A27] p-5">
          <div className="mb-3 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <TrendingUp className="h-4 w-4 text-[#14B8A6]" />
              <h2 className="text-base font-semibold text-[#F1F5F9]">
                Historical Posture &amp; Findings Progression
              </h2>
            </div>
            <div className="flex items-center gap-4 text-xs text-[#A8B5C7]">
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-[#14B8A6]" />
                Posture Score
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-[#F97316]" />
                Findings
              </span>
            </div>
          </div>
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={chronologicalScans}
                margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
              >
                <defs>
                  <linearGradient id="histPostureGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#14B8A6" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#14B8A6" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#1B293A" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="label"
                  stroke="#75869B"
                  fontSize={12}
                  tickLine={false}
                  axisLine={{ stroke: '#253244' }}
                />
                <YAxis
                  stroke="#75869B"
                  fontSize={12}
                  tickLine={false}
                  axisLine={false}
                  domain={[0, 100]}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0C121D',
                    borderColor: '#253244',
                    borderRadius: '8px',
                    fontSize: '12px',
                    color: '#F1F5F9',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="posture"
                  name="Posture Score"
                  stroke="#14B8A6"
                  strokeWidth={2}
                  fill="url(#histPostureGrad)"
                  dot={{ r: 3.5, fill: '#14B8A6' }}
                />
                <Area
                  type="monotone"
                  dataKey="findings"
                  name="Total Findings"
                  stroke="#F97316"
                  strokeWidth={1.75}
                  fill="transparent"
                  dot={{ r: 3, fill: '#F97316' }}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {/* Scan Comparison Card */}
      {scans.length >= 2 && comparison && (
        <div className="rounded-xl border border-[#253244] bg-[#111A27] p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-[#1B293A] pb-3.5">
            <div className="flex items-center gap-2">
              <GitCompare className="h-4 w-4 text-[#14B8A6]" />
              <h2 className="text-base font-semibold text-[#F1F5F9]">
                Scan Delta Comparison
              </h2>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={baselineId}
                onChange={(e) => setBaselineId(e.target.value)}
                className="rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-1.5 text-xs text-[#F1F5F9]"
                aria-label="Baseline scan"
              >
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    Baseline: {s.name}
                  </option>
                ))}
              </select>
              <span className="text-[#75869B]">vs</span>
              <select
                value={targetScanId}
                onChange={(e) => setTargetScanId(e.target.value)}
                className="rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-1.5 text-xs text-[#F1F5F9]"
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

          {comparison.scopeMismatch && (
            <div className="mb-3.5 rounded-lg border border-[#EAB308]/30 bg-[#EAB308]/10 px-3.5 py-2 text-xs text-[#FDE047]">
              <strong>Scope/Profile Difference:</strong> Baseline ({comparison.base.target}, {comparison.base.profileLabel}) and target ({comparison.curr.target}, {comparison.curr.profileLabel}) used different scan parameters. Unobserved hosts or ports may reflect scope differences rather than confirmed remediation or decommissioning.
            </div>
          )}

          <div className="grid grid-cols-1 gap-3.5 md:grid-cols-4 text-xs">
            <div className="rounded-xl border border-[#1B293A] bg-[#0C121D] p-4">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[#75869B]">
                Posture &amp; Findings Delta
              </div>
              <div className="mt-2 flex items-baseline gap-3">
                <span
                  className={`font-mono-tech text-2xl font-bold ${
                    comparison.postureDelta > 0
                      ? 'text-[#22C55E]'
                      : comparison.postureDelta < 0
                        ? 'text-[#EF4444]'
                        : 'text-[#A8B5C7]'
                  }`}
                >
                  {comparison.postureDelta > 0
                    ? `+${comparison.postureDelta}`
                    : comparison.postureDelta}{' '}
                  pts
                </span>
                <span className="font-mono-tech text-xs text-[#A8B5C7]">
                  ({comparison.base.postureScore} → {comparison.curr.postureScore})
                </span>
              </div>
              <div className="mt-1.5 text-xs text-[#A8B5C7]">
                Findings: {comparison.base.findingsTotal} → {comparison.curr.findingsTotal} (
                <span
                  className={
                    comparison.findingsDelta <= 0 ? 'text-[#22C55E]' : 'text-[#F97316]'
                  }
                >
                  {comparison.findingsDelta > 0
                    ? `+${comparison.findingsDelta}`
                    : comparison.findingsDelta}
                </span>
                ) · Ports: {comparison.portsDelta > 0 ? `+${comparison.portsDelta}` : comparison.portsDelta}
              </div>
            </div>

            <div className="rounded-xl border border-[#1B293A] bg-[#0C121D] p-4">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[#75869B]">
                Added Assets ({comparison.addedAssets.length})
              </div>
              <div className="font-mono-tech mt-2 text-xs text-[#22C55E]">
                {comparison.addedAssets.length > 0
                  ? comparison.addedAssets.join(', ')
                  : 'No new hosts'}
              </div>
            </div>

            <div className="rounded-xl border border-[#1B293A] bg-[#0C121D] p-4">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[#75869B]">
                Not Observed in Target ({comparison.removedAssets.length})
              </div>
              <div className="font-mono-tech mt-2 text-xs text-[#F97316]">
                {comparison.removedAssets.length > 0
                  ? comparison.removedAssets.join(', ')
                  : 'None'}
              </div>
            </div>

            <div className="rounded-xl border border-[#1B293A] bg-[#0C121D] p-4">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[#75869B]">
                Changed Ports / Services
              </div>
              <div className="mt-2 space-y-1 text-xs">
                {comparison.changedServices.length === 0 ? (
                  <span className="text-[#75869B]">No port changes recorded</span>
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
      <div className="overflow-hidden rounded-xl border border-[#253244] bg-[#111A27]">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13px]">
            <thead>
              <tr className="border-b border-[#253244] bg-[#0C121D] text-[11px] font-semibold uppercase tracking-wider text-[#75869B]">
                <th className="px-4 py-3">Scan ID / Name</th>
                <th className="px-4 py-3">Target</th>
                <th className="px-4 py-3">Profile</th>
                <th className="px-4 py-3">Started</th>
                <th className="px-4 py-3">Duration</th>
                <th className="px-4 py-3 text-center">Hosts</th>
                <th className="px-4 py-3 text-center">Findings</th>
                <th className="px-4 py-3 text-center">Status</th>
                <th className="px-4 py-3 text-right">Posture</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B293A]">
              {sortedScans.map((sc) => (
                <tr key={sc.id} className="transition-colors hover:bg-[#162130]">
                  <td className="px-4 py-3.5">
                    <div className="font-medium text-[#F1F5F9]">{sc.name}</div>
                    <div className="font-mono-tech text-[11px] text-[#75869B]">
                      {sc.id} · {sc.source}
                    </div>
                  </td>
                  <td className="font-mono-tech px-4 py-3.5 text-[#F1F5F9]">
                    {sc.target}
                  </td>
                  <td className="px-4 py-3.5 text-[#A8B5C7]">{sc.profileLabel}</td>
                  <td className="px-4 py-3.5 text-xs text-[#A8B5C7]">
                    {new Date(sc.startedAt).toLocaleString()}
                  </td>
                  <td className="font-mono-tech px-4 py-3.5 text-[#A8B5C7]">
                    {formatDuration(sc.durationSeconds)}
                  </td>
                  <td className="font-mono-tech px-4 py-3.5 text-center text-[#F1F5F9] tabular-nums">
                    {sc.hostsUp}
                  </td>
                  <td className="font-mono-tech px-4 py-3.5 text-center text-[#F1F5F9] tabular-nums">
                    {sc.findingsTotal}
                  </td>
                  <td className="px-4 py-3.5 text-center">
                    <span className="rounded-md border border-[#22C55E]/30 bg-[#22C55E]/10 px-2 py-0.5 text-[11px] font-semibold uppercase text-[#22C55E]">
                      {sc.status}
                    </span>
                  </td>
                  <td className="font-mono-tech px-4 py-3.5 text-right font-bold text-[#14B8A6] tabular-nums">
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
