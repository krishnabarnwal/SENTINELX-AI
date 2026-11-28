import React, { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  ChevronLeft,
  ChevronRight,
  Database,
  Globe,
  HardDrive,
  Laptop,
  Radio,
  Rows3,
  Search,
  Server,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';
import { useActiveDataset, useAppStore } from '@/store/useAppStore';
import type { Asset, AssetCategory, Severity } from '@/types/security';
import { SeverityBadge, ClassificationBadge } from '@/components/ui/Badges';
import { EmptyState } from '@/components/ui/EmptyState';
import { formatRelativeTime } from '@/lib/metrics';

type SortField = 'riskScore' | 'ip' | 'ports' | 'lastSeen';

const PAGE_SIZE = 10;

const CATEGORY_LABELS: Record<AssetCategory, string> = {
  gateway: 'Gateway / FW',
  server: 'Server',
  database: 'Database',
  workstation: 'Workstation',
  container_host: 'Container Host',
  storage: 'Storage / NAS',
  iot: 'IoT / Sensor',
  security_appliance: 'Security / SIEM',
};

const CategoryIcon: React.FC<{ category: AssetCategory; className?: string }> = ({
  category,
  className = 'h-4 w-4 text-[#75869B]',
}) => {
  switch (category) {
    case 'gateway':
      return <Globe className={className} />;
    case 'database':
      return <Database className={className} />;
    case 'storage':
      return <HardDrive className={className} />;
    case 'workstation':
      return <Laptop className={className} />;
    case 'iot':
      return <Radio className={className} />;
    case 'security_appliance':
      return <Shield className={className} />;
    default:
      return <Server className={className} />;
  }
};

export const AssetsPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const { assets, findings } = useActiveDataset();
  const compactTables = useAppStore((s) => s.compactTables);
  const setCompactTables = useAppStore((s) => s.setCompactTables);

  const [query, setQuery] = useState(searchParams.get('q') ?? '');
  const [riskFilter, setRiskFilter] = useState<string>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [sortBy, setSortBy] = useState<SortField>('riskScore');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);
  const [selectedAsset, setSelectedAsset] = useState<Asset | null>(null);

  useEffect(() => {
    const q = searchParams.get('q');
    if (q !== null) {
      setQuery(q);
      setPage(1);
    }
  }, [searchParams]);

  const summary = useMemo(() => {
    const highCrit = assets.filter(
      (a) => a.riskLevel === 'critical' || a.riskLevel === 'high',
    ).length;
    const ports = assets.reduce((acc, a) => acc + a.services.length, 0);
    const osKnown = assets.filter((a) => Boolean(a.osName)).length;
    return { highCrit, ports, osKnown };
  }, [assets]);

  const filteredAssets = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = assets.filter((a) => {
      if (riskFilter !== 'all' && a.riskLevel !== riskFilter) return false;
      if (categoryFilter !== 'all' && a.category !== categoryFilter) return false;
      if (!q) return true;
      const inServices = a.services.some(
        (s) =>
          s.service.toLowerCase().includes(q) ||
          String(s.port).includes(q) ||
          (s.product ?? '').toLowerCase().includes(q),
      );
      return (
        a.ip.toLowerCase().includes(q) ||
        (a.hostname ?? '').toLowerCase().includes(q) ||
        (a.osName ?? '').toLowerCase().includes(q) ||
        inServices
      );
    });

    return [...list].sort((a, b) => {
      let cmp = 0;
      if (sortBy === 'riskScore') cmp = a.riskScore - b.riskScore;
      else if (sortBy === 'ports') cmp = a.services.length - b.services.length;
      else if (sortBy === 'ip') cmp = a.ip.localeCompare(b.ip, undefined, { numeric: true });
      else cmp = new Date(a.lastSeen).getTime() - new Date(b.lastSeen).getTime();
      return sortDir === 'asc' ? cmp : -cmp;
    });
  }, [assets, query, riskFilter, categoryFilter, sortBy, sortDir]);

  const totalPages = Math.max(1, Math.ceil(filteredAssets.length / PAGE_SIZE));
  const pagedAssets = filteredAssets.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  const selectedAssetFindings = useMemo(() => {
    if (!selectedAsset) return [];
    return findings.filter((f) => f.assetId === selectedAsset.id || f.assetIp === selectedAsset.ip);
  }, [selectedAsset, findings]);

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-[26px] font-semibold tracking-tight text-[#F1F5F9] sm:text-[28px]">
            Asset Inventory
          </h1>
          <p className="mt-1 text-sm text-[#A8B5C7]">
            {filteredAssets.length} of {assets.length} discovered hosts · Click any row to inspect observed ports, OS fingerprints, and evidence.
          </p>
        </div>
      </div>

      {/* Summary Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-xl border border-[#253244] bg-[#111A27] px-4 py-3">
          <div className="text-xs font-medium text-[#75869B]">Total Hosts</div>
          <div className="mt-1 font-mono-tech text-2xl font-bold text-[#F1F5F9] tabular-nums">
            {assets.length}
          </div>
        </div>
        <div className="rounded-xl border border-[#253244] bg-[#111A27] px-4 py-3">
          <div className="text-xs font-medium text-[#75869B]">Critical / High Risk</div>
          <div className="mt-1 font-mono-tech text-2xl font-bold text-[#EF4444] tabular-nums">
            {summary.highCrit}
          </div>
        </div>
        <div className="rounded-xl border border-[#253244] bg-[#111A27] px-4 py-3">
          <div className="text-xs font-medium text-[#75869B]">Observed Ports</div>
          <div className="mt-1 font-mono-tech text-2xl font-bold text-[#14B8A6] tabular-nums">
            {summary.ports}
          </div>
        </div>
        <div className="rounded-xl border border-[#253244] bg-[#111A27] px-4 py-3">
          <div className="text-xs font-medium text-[#75869B]">OS Fingerprinted</div>
          <div className="mt-1 font-mono-tech text-2xl font-bold text-[#60A5FA] tabular-nums">
            {summary.osKnown}
          </div>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-2.5 rounded-xl border border-[#253244] bg-[#111A27] p-3.5">
        <div className="flex min-w-[220px] flex-1 items-center gap-2 rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-2">
          <Search className="h-4 w-4 text-[#75869B]" />
          <input
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setPage(1);
            }}
            placeholder="Filter by IP, hostname, OS, port, or service..."
            className="w-full bg-transparent text-[13px] text-[#F1F5F9] placeholder-[#75869B] focus:outline-none"
          />
        </div>

        <select
          value={riskFilter}
          onChange={(e) => {
            setRiskFilter(e.target.value);
            setPage(1);
          }}
          className="rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-2 text-[13px] text-[#F1F5F9] focus:outline-none"
          aria-label="Filter by risk level"
        >
          <option value="all">All Risk Levels</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          value={categoryFilter}
          onChange={(e) => {
            setCategoryFilter(e.target.value);
            setPage(1);
          }}
          className="rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-2 text-[13px] text-[#F1F5F9] focus:outline-none"
          aria-label="Filter by asset category"
        >
          <option value="all">All Categories</option>
          {Object.entries(CATEGORY_LABELS).map(([k, label]) => (
            <option key={k} value={k}>
              {label}
            </option>
          ))}
        </select>

        <select
          value={`${sortBy}:${sortDir}`}
          onChange={(e) => {
            const [f, d] = e.target.value.split(':') as [SortField, 'asc' | 'desc'];
            setSortBy(f);
            setSortDir(d);
          }}
          className="rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-2 text-[13px] text-[#F1F5F9] focus:outline-none"
          aria-label="Sort assets"
        >
          <option value="riskScore:desc">Risk Score (High → Low)</option>
          <option value="riskScore:asc">Risk Score (Low → High)</option>
          <option value="ports:desc">Open Ports (Most → Least)</option>
          <option value="ip:asc">IP Address (Ascending)</option>
          <option value="lastSeen:desc">Recently Seen</option>
        </select>

        <button
          type="button"
          onClick={() => setCompactTables(!compactTables)}
          className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium transition-colors ${
            compactTables
              ? 'border-[#14B8A6]/40 bg-[#14B8A6]/12 text-[#14B8A6]'
              : 'border-[#253244] bg-[#0C121D] text-[#A8B5C7] hover:text-[#F1F5F9]'
          }`}
          title="Toggle compact table density"
        >
          <Rows3 className="h-3.5 w-3.5" />
          {compactTables ? 'Compact' : 'Comfortable'}
        </button>
      </div>

      {/* Table */}
      {filteredAssets.length === 0 ? (
        <EmptyState
          title="No matching assets found"
          description="Adjust your search query or risk/category filters, or execute a new network scan."
          icon={<Server className="h-6 w-6 text-[#14B8A6]" />}
        />
      ) : (
        <div className="overflow-hidden rounded-xl border border-[#253244] bg-[#111A27]">
          <div className="max-h-[640px] overflow-auto">
            <table className="w-full text-left text-[13px]">
              <thead className="sticky top-0 z-10">
                <tr className="border-b border-[#253244] bg-[#0C121D] text-[11px] font-semibold uppercase tracking-wider text-[#75869B]">
                  <th className="px-4 py-3">IP Address</th>
                  <th className="px-4 py-3">Hostname &amp; Category</th>
                  <th className="px-4 py-3">Operating System</th>
                  <th className="px-4 py-3 text-center">Ports</th>
                  <th className="px-4 py-3">Detected Services</th>
                  <th className="px-4 py-3">Risk</th>
                  <th className="px-4 py-3">Last Seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B293A]">
                {pagedAssets.map((asset) => (
                  <tr
                    key={asset.id}
                    onClick={() => setSelectedAsset(asset)}
                    className="cursor-pointer transition-colors hover:bg-[#162130]"
                  >
                    <td className={`px-4 font-mono-tech font-semibold text-[#F1F5F9] ${compactTables ? 'py-2.5' : 'py-3.5'}`}>
                      <div>{asset.ip}</div>
                      <div className="text-[11px] font-normal text-[#75869B]">
                        {asset.macAddress ?? 'MAC unknown'}
                      </div>
                    </td>
                    <td className={`px-4 ${compactTables ? 'py-2.5' : 'py-3.5'}`}>
                      <div className="flex items-center gap-2">
                        <CategoryIcon category={asset.category} className="h-4 w-4 shrink-0 text-[#75869B]" />
                        <div className="min-w-0">
                          <div className="truncate font-medium text-[#F1F5F9]">
                            {asset.hostname ?? <span className="italic text-[#75869B]">Unknown</span>}
                          </div>
                          <div className="text-xs text-[#75869B]">
                            {CATEGORY_LABELS[asset.category]}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className={`max-w-[190px] truncate px-4 text-xs text-[#A8B5C7] ${compactTables ? 'py-2.5' : 'py-3.5'}`}>
                      {asset.osName ? (
                        <span title={asset.osName}>{asset.osName}</span>
                      ) : (
                        <span className="italic text-[#75869B]">Not fingerprinted</span>
                      )}
                    </td>
                    <td className={`px-4 text-center font-mono-tech font-semibold text-[#F1F5F9] tabular-nums ${compactTables ? 'py-2.5' : 'py-3.5'}`}>
                      {asset.services.length}
                    </td>
                    <td className={`px-4 ${compactTables ? 'py-2.5' : 'py-3.5'}`}>
                      <div className="flex flex-wrap gap-1.5">
                        {asset.services.slice(0, 4).map((svc) => (
                          <span
                            key={`${svc.protocol}-${svc.port}`}
                            className="font-mono-tech rounded-md border border-[#253244] bg-[#0C121D] px-2 py-0.5 text-[11px] text-[#A8B5C7]"
                          >
                            {svc.port}/{svc.service}
                          </span>
                        ))}
                        {asset.services.length > 4 && (
                          <span className="px-1 text-xs text-[#75869B]">
                            +{asset.services.length - 4}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className={`px-4 ${compactTables ? 'py-2.5' : 'py-3.5'}`}>
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={asset.riskLevel as Severity} compact />
                        <span className="font-mono-tech text-xs font-semibold text-[#A8B5C7] tabular-nums">
                          {asset.riskScore}
                        </span>
                      </div>
                    </td>
                    <td className={`px-4 text-xs text-[#A8B5C7] ${compactTables ? 'py-2.5' : 'py-3.5'}`}>
                      <div>{formatRelativeTime(asset.lastSeen)}</div>
                      <div className="text-[11px] text-[#75869B]">
                        First: {new Date(asset.firstDiscovered).toLocaleDateString()}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          <div className="flex items-center justify-between border-t border-[#1B293A] bg-[#0C121D] px-4 py-3 text-xs text-[#A8B5C7]">
            <span>
              Page {page} of {totalPages} ({filteredAssets.length} hosts)
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="rounded-lg border border-[#253244] bg-[#111A27] p-1.5 hover:text-[#F1F5F9] disabled:opacity-40"
                aria-label="Previous page"
              >
                <ChevronLeft className="h-4 w-4" />
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="rounded-lg border border-[#253244] bg-[#111A27] p-1.5 hover:text-[#F1F5F9] disabled:opacity-40"
                aria-label="Next page"
              >
                <ChevronRight className="h-4 w-4" />
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Asset Details Slide-Over Drawer */}
      {selectedAsset && (
        <div
          className="fixed inset-0 z-40 flex justify-end bg-black/70 backdrop-blur-[2px]"
          onClick={() => setSelectedAsset(null)}
        >
          <div
            className="flex h-full w-full max-w-xl flex-col border-l border-[#253244] bg-[#0C121D] shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between border-b border-[#1B293A] px-6 py-4">
              <div>
                <div className="flex items-center gap-2.5">
                  <h2 className="font-mono-tech text-lg font-bold text-[#F1F5F9]">
                    {selectedAsset.ip}
                  </h2>
                  <SeverityBadge severity={selectedAsset.riskLevel} />
                </div>
                <div className="mt-1 text-[13px] text-[#A8B5C7]">
                  {selectedAsset.hostname ?? 'No PTR hostname'} ·{' '}
                  {CATEGORY_LABELS[selectedAsset.category]}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedAsset(null)}
                className="rounded-lg p-1.5 text-[#A8B5C7] hover:bg-[#162130] hover:text-[#F1F5F9]"
                aria-label="Close asset drawer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 space-y-5 overflow-y-auto p-6 text-[13px]">
              {/* Metadata Grid */}
              <div className="grid grid-cols-2 gap-3.5 rounded-xl border border-[#253244] bg-[#111A27] p-4">
                <div>
                  <div className="text-[11px] font-medium uppercase text-[#75869B]">OS Fingerprint</div>
                  <div className="mt-1 font-medium text-[#F1F5F9]">
                    {selectedAsset.osName ?? 'Unknown / Not scanned with -O'}
                    {selectedAsset.osAccuracy ? ` (${selectedAsset.osAccuracy}%)` : ''}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] font-medium uppercase text-[#75869B]">MAC / Vendor</div>
                  <div className="font-mono-tech mt-1 text-[#F1F5F9]">
                    {selectedAsset.macAddress ?? 'Unavailable'}
                  </div>
                  <div className="text-xs text-[#75869B]">
                    {selectedAsset.vendor ?? 'Vendor unknown'}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] font-medium uppercase text-[#75869B]">First Discovered</div>
                  <div className="mt-1 text-xs text-[#F1F5F9]">
                    {new Date(selectedAsset.firstDiscovered).toLocaleString()}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] font-medium uppercase text-[#75869B]">Last Seen</div>
                  <div className="mt-1 text-xs text-[#F1F5F9]">
                    {new Date(selectedAsset.lastSeen).toLocaleString()}
                  </div>
                </div>
              </div>

              {/* Observed Services */}
              <div>
                <h3 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                  Observed Ports &amp; Services ({selectedAsset.services.length})
                </h3>
                {selectedAsset.services.length === 0 ? (
                  <div className="rounded-xl border border-[#253244] bg-[#111A27] p-4 text-xs text-[#75869B]">
                    No open ports observed on this host.
                  </div>
                ) : (
                  <div className="overflow-hidden rounded-xl border border-[#253244] bg-[#111A27]">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-[#1B293A] text-[11px] uppercase text-[#75869B]">
                          <th className="px-3.5 py-2.5">Port</th>
                          <th className="px-3.5 py-2.5">Service</th>
                          <th className="px-3.5 py-2.5">Product / Version</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1B293A]">
                        {selectedAsset.services.map((svc) => (
                          <tr key={`${svc.protocol}-${svc.port}`}>
                            <td className="font-mono-tech px-3.5 py-2.5 font-semibold text-[#14B8A6]">
                              {svc.port}/{svc.protocol}
                            </td>
                            <td className="px-3.5 py-2.5 font-medium text-[#F1F5F9]">{svc.service}</td>
                            <td className="px-3.5 py-2.5 text-[#A8B5C7]">
                              {svc.product || svc.version
                                ? `${svc.product ?? ''} ${svc.version ?? ''}`.trim()
                                : 'Banner unavailable'}
                              {svc.extrainfo && (
                                <div className="mt-0.5 text-[11px] text-[#EAB308]">
                                  {svc.extrainfo}
                                </div>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Security Findings */}
              <div>
                <h3 className="mb-2.5 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                  <ShieldAlert className="h-4 w-4 text-[#F97316]" />
                  Security Findings ({selectedAssetFindings.length})
                </h3>
                {selectedAssetFindings.length === 0 ? (
                  <div className="rounded-xl border border-[#253244] bg-[#111A27] p-4 text-xs text-[#75869B]">
                    No security findings recorded for this host.
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {selectedAssetFindings.map((f) => (
                      <div
                        key={f.id}
                        className="rounded-xl border border-[#253244] bg-[#111A27] p-4"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-[13px] font-semibold text-[#F1F5F9]">{f.title}</span>
                          <SeverityBadge severity={f.severity} compact />
                        </div>
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          <ClassificationBadge classification={f.classification} />
                          <span className="font-mono-tech rounded border border-[#253244] bg-[#0C121D] px-2 py-0.5 text-[11px] text-[#A8B5C7]">
                            {f.ruleId}
                          </span>
                        </div>
                        <p className="mt-2.5 text-xs text-[#A8B5C7]">
                          <strong className="text-[#F1F5F9]">Evidence:</strong> {f.evidence}
                        </p>
                        <p className="mt-1.5 text-xs text-[#2DD4BF]">
                          <strong>Recommended Action:</strong> {f.remediation}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Scan History Snapshots */}
              {selectedAsset.scanHistory.length > 0 && (
                <div>
                  <h3 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                    Scan History Snapshots
                  </h3>
                  <div className="space-y-2">
                    {selectedAsset.scanHistory.map((snap) => (
                      <div
                        key={snap.scanId}
                        className="flex items-center justify-between rounded-xl border border-[#253244] bg-[#111A27] px-4 py-2.5 text-xs"
                      >
                        <div>
                          <div className="font-mono-tech font-medium text-[#F1F5F9]">{snap.scanId}</div>
                          <div className="text-[#A8B5C7]">
                            Ports: {snap.openPorts.join(', ') || 'None'}
                          </div>
                        </div>
                        <SeverityBadge severity={snap.riskLevel} compact />
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
