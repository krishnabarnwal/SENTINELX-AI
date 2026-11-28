import React, { useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  ArrowRight,
  Database,
  Globe,
  HardDrive,
  Laptop,
  Maximize2,
  Minimize2,
  Network,
  Radio,
  Search,
  Server,
  Shield,
  Tag,
} from 'lucide-react';
import { useActiveDataset } from '@/store/useAppStore';
import type { Asset, AssetCategory, Severity } from '@/types/security';
import { SEVERITY_COLORS } from '@/lib/metrics';
import { SeverityBadge } from '@/components/ui/Badges';
import { EmptyState } from '@/components/ui/EmptyState';

interface AssetNodeData extends Record<string, unknown> {
  asset: Asset;
  selected: boolean;
}

const CategoryIcon: React.FC<{ category: AssetCategory; className?: string }> = ({
  category,
  className = 'h-4 w-4',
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

const AssetNode: React.FC<NodeProps<Node<AssetNodeData>>> = ({ data }) => {
  const { asset, selected } = data;
  const color = SEVERITY_COLORS[asset.riskLevel];
  return (
    <div
      className={`w-[232px] rounded-xl border bg-[#111A27] px-4 py-3 shadow-xl transition-all duration-150 ${
        selected
          ? 'ring-2 ring-[#14B8A6] bg-[#162130]'
          : 'hover:border-[#33465E]'
      }`}
      style={{ borderColor: selected ? '#14B8A6' : color }}
    >
      <Handle
        type="target"
        position={Position.Top}
        className="!h-2.5 !w-2.5 !border-2 !border-[#080D16] !bg-[#60A5FA]"
      />
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <div
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-[#0C121D]"
            style={{ color }}
          >
            <CategoryIcon category={asset.category} className="h-4 w-4" />
          </div>
          <span className="font-mono-tech truncate text-[13px] font-semibold text-[#F1F5F9]">
            {asset.ip}
          </span>
        </div>
        <span
          className="h-2.5 w-2.5 shrink-0 rounded-full"
          style={{ backgroundColor: color }}
          title={`Risk: ${asset.riskLevel}`}
        />
      </div>
      <div className="mt-2 truncate text-xs font-medium text-[#A8B5C7]">
        {asset.hostname ?? 'Unresolved host'}
      </div>
      <div className="mt-2.5 flex items-center justify-between border-t border-[#1B293A] pt-2 text-[11px]">
        <span className="text-[#75869B]">{asset.services.length} open ports</span>
        <span className="font-mono-tech font-semibold uppercase" style={{ color }}>
          {asset.riskLevel} · {asset.riskScore}
        </span>
      </div>
      <Handle
        type="source"
        position={Position.Bottom}
        className="!h-2.5 !w-2.5 !border-2 !border-[#080D16] !bg-[#14B8A6]"
      />
    </div>
  );
};

const NODE_TYPES = { assetNode: AssetNode };

export const TopologyPage: React.FC = () => {
  const navigate = useNavigate();
  const { assets, findings, edges: storedEdges } = useActiveDataset();
  const containerRef = useRef<HTMLDivElement | null>(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<string>('all');
  const [showEdgeLabels, setShowEdgeLabels] = useState(false);
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(
    assets[0]?.id ?? null,
  );
  const [isFullscreen, setIsFullscreen] = useState(false);

  const visibleAssets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return assets.filter((a) => {
      if (riskFilter !== 'all' && a.riskLevel !== riskFilter) return false;
      if (!q) return true;
      return (
        a.ip.toLowerCase().includes(q) ||
        (a.hostname ?? '').toLowerCase().includes(q)
      );
    });
  }, [assets, searchQuery, riskFilter]);

  const { nodes, flowEdges } = useMemo(() => {
    const visibleIds = new Set(visibleAssets.map((a) => a.id));

    // Layout: Gateway/Security at top, core servers middle, endpoints bottom
    const tiers: Record<AssetCategory, number> = {
      gateway: 0,
      security_appliance: 0,
      server: 1,
      database: 1,
      container_host: 1,
      storage: 2,
      workstation: 2,
      iot: 2,
    };

    const grouped: Record<number, Asset[]> = { 0: [], 1: [], 2: [] };
    for (const a of visibleAssets) {
      grouped[tiers[a.category] ?? 1].push(a);
    }

    const computedNodes: Node<AssetNodeData>[] = [];
    Object.entries(grouped).forEach(([tierStr, list]) => {
      const tier = Number(tierStr);
      const spacingX = 280;
      const totalWidth = Math.max(list.length - 1, 0) * spacingX;
      list.forEach((asset, idx) => {
        computedNodes.push({
          id: asset.id,
          type: 'assetNode',
          position: {
            x: 520 - totalWidth / 2 + idx * spacingX,
            y: 50 + tier * 215,
          },
          data: {
            asset,
            selected: asset.id === selectedAssetId,
          },
        });
      });
    });

    // Build edges from stored edges or fallback subnet star from first gateway/node
    let baseEdges = storedEdges;
    if (baseEdges.length === 0 && visibleAssets.length > 1) {
      const hub = visibleAssets[0];
      baseEdges = visibleAssets.slice(1).map((target) => ({
        id: `inferred-${hub.id}-${target.id}`,
        source: hub.id,
        target: target.id,
        relationship: 'inferred_subnet' as const,
        label: `${target.subnet} (inferred)`,
        inferred: true,
      }));
    }

    const computedEdges: Edge[] = baseEdges
      .filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target))
      .map((e) => {
        const isSelectedEdge =
          selectedAssetId &&
          (e.source === selectedAssetId || e.target === selectedAssetId);
        return {
          id: e.id,
          source: e.source,
          target: e.target,
          type: 'smoothstep',
          label: showEdgeLabels ? e.label : undefined,
          animated: e.relationship === 'service_dependency',
          style: {
            stroke: isSelectedEdge
              ? '#14B8A6'
              : e.relationship === 'service_dependency'
                ? '#2DD4BF'
                : '#2E3E54',
            strokeWidth: isSelectedEdge ? 2.25 : 1.5,
            strokeDasharray: e.inferred ? '6 4' : undefined,
            opacity: selectedAssetId && !isSelectedEdge ? 0.45 : 0.9,
          },
          labelStyle: { fill: '#A8B5C7', fontSize: 11 },
          labelBgStyle: { fill: '#0C121D', fillOpacity: 0.9 },
        };
      });

    return { nodes: computedNodes, flowEdges: computedEdges };
  }, [visibleAssets, storedEdges, selectedAssetId, showEdgeLabels]);

  const selectedAsset = useMemo(
    () => assets.find((a) => a.id === selectedAssetId) ?? null,
    [assets, selectedAssetId],
  );

  const selectedFindings = useMemo(() => {
    if (!selectedAsset) return [];
    return findings.filter((f) => f.assetId === selectedAsset.id);
  }, [findings, selectedAsset]);

  const toggleFullscreen = async () => {
    if (!containerRef.current) return;
    if (!document.fullscreenElement) {
      await containerRef.current.requestFullscreen().catch(() => {});
      setIsFullscreen(true);
    } else {
      await document.exitFullscreen().catch(() => {});
      setIsFullscreen(false);
    }
  };

  if (assets.length === 0) {
    return (
      <EmptyState
        title="No assets to visualize"
        description="Run a network scan or switch to the Demo environment to explore the interactive lab topology."
        icon={<Network className="h-6 w-6 text-[#14B8A6]" />}
      />
    );
  }

  return (
    <div
      ref={containerRef}
      className="flex h-[calc(100vh-140px)] min-h-[580px] flex-col gap-4 bg-[#080D16]"
    >
      {/* Header & Controls Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#253244] bg-[#111A27] px-5 py-3.5">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-[#F1F5F9]">
            Logical Network Topology
          </h1>
          <p className="mt-0.5 text-xs text-[#A8B5C7]">
            Dashed lines denote inferred subnet/gateway groupings from IPv4 CIDR data — Nmap does not map physical L2 switch links.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-2 rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-1.5">
            <Search className="h-3.5 w-3.5 text-[#75869B]" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter IP or host..."
              className="w-36 bg-transparent text-[13px] text-[#F1F5F9] placeholder-[#75869B] focus:outline-none"
            />
          </div>

          <select
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
            className="rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-1.5 text-[13px] text-[#F1F5F9] focus:outline-none"
            aria-label="Filter topology by risk"
          >
            <option value="all">All Risk Levels</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <button
            type="button"
            onClick={() => setShowEdgeLabels((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
              showEdgeLabels
                ? 'border-[#14B8A6]/40 bg-[#14B8A6]/12 text-[#14B8A6]'
                : 'border-[#253244] bg-[#162130] text-[#A8B5C7] hover:text-[#F1F5F9]'
            }`}
            title="Toggle connection labels"
          >
            <Tag className="h-3.5 w-3.5" />
            Edge Labels
          </button>

          <button
            type="button"
            onClick={toggleFullscreen}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#253244] bg-[#162130] px-3 py-1.5 text-xs font-medium text-[#F1F5F9] hover:border-[#33465E]"
            title="Toggle fullscreen"
          >
            {isFullscreen ? (
              <Minimize2 className="h-3.5 w-3.5" />
            ) : (
              <Maximize2 className="h-3.5 w-3.5" />
            )}
          </button>
        </div>
      </div>

      {/* Canvas + Side Panel */}
      <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="topology-grid-bg relative min-h-[400px] overflow-hidden rounded-xl border border-[#253244] lg:col-span-8">
          <ReactFlow
            nodes={nodes}
            edges={flowEdges}
            nodeTypes={NODE_TYPES}
            fitView
            fitViewOptions={{ padding: 0.18 }}
            onNodeClick={(_, node) => setSelectedAssetId(node.id)}
            proOptions={{ hideAttribution: true }}
          >
            <Background color="#1B293A" gap={24} />
            <Controls />
            <MiniMap
              nodeColor={(n) => {
                const asset = (n.data as AssetNodeData | undefined)?.asset;
                return asset ? SEVERITY_COLORS[asset.riskLevel] : '#60A5FA';
              }}
              maskColor="rgba(8, 13, 22, 0.78)"
            />
          </ReactFlow>

          {/* Legend */}
          <div className="pointer-events-none absolute bottom-3 left-14 z-10 hidden flex-wrap items-center gap-3.5 rounded-lg border border-[#253244] bg-[#0C121D]/92 px-3.5 py-2 text-[11px] text-[#A8B5C7] sm:flex">
            {(['critical', 'high', 'medium', 'low'] as Severity[]).map((sev) => (
              <span key={sev} className="flex items-center gap-1.5 capitalize">
                <span
                  className="h-2.5 w-2.5 rounded-full"
                  style={{ backgroundColor: SEVERITY_COLORS[sev] }}
                />
                {sev}
              </span>
            ))}
            <span className="border-l border-[#253244] pl-3 text-[#75869B]">
              - - - Inferred relationship
            </span>
          </div>
        </div>

        {/* Selected Asset Side Panel */}
        <div className="flex flex-col overflow-y-auto rounded-xl border border-[#253244] bg-[#111A27] p-5 lg:col-span-4">
          {!selectedAsset ? (
            <div className="my-auto text-center text-sm text-[#A8B5C7]">
              Select a node in the graph to inspect host telemetry and findings.
            </div>
          ) : (
            <div className="space-y-5">
              <div className="flex items-start justify-between gap-3 border-b border-[#1B293A] pb-4">
                <div className="min-w-0">
                  <div className="font-mono-tech text-lg font-bold text-[#F1F5F9]">
                    {selectedAsset.ip}
                  </div>
                  <div className="mt-0.5 truncate text-[13px] text-[#A8B5C7]">
                    {selectedAsset.hostname ?? 'Hostname unknown'}
                  </div>
                </div>
                <SeverityBadge severity={selectedAsset.riskLevel} />
              </div>

              <div className="grid grid-cols-3 gap-2.5 rounded-lg border border-[#1B293A] bg-[#0C121D] p-3">
                <div>
                  <div className="text-[11px] font-medium text-[#75869B]">Risk Score</div>
                  <div className="mt-0.5 font-mono-tech text-base font-bold text-[#F1F5F9]">
                    {selectedAsset.riskScore}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] font-medium text-[#75869B]">OS</div>
                  <div className="mt-0.5 truncate text-xs font-medium text-[#F1F5F9]">
                    {selectedAsset.osName ?? 'Unknown'}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] font-medium text-[#75869B]">Subnet</div>
                  <div className="mt-0.5 truncate font-mono-tech text-xs text-[#F1F5F9]">
                    {selectedAsset.subnet}
                  </div>
                </div>
              </div>

              <div>
                <div className="mb-2 flex items-center justify-between">
                  <span className="text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                    Observed Services ({selectedAsset.services.length})
                  </span>
                  <button
                    type="button"
                    onClick={() => navigate(`/assets?q=${encodeURIComponent(selectedAsset.ip)}`)}
                    className="inline-flex items-center gap-1 text-xs font-medium text-[#14B8A6] hover:text-[#2DD4BF]"
                  >
                    Asset view <ArrowRight className="h-3 w-3" />
                  </button>
                </div>
                <div className="space-y-1.5">
                  {selectedAsset.services.map((svc) => (
                    <div
                      key={`${svc.protocol}-${svc.port}`}
                      className="flex items-center justify-between rounded-lg border border-[#1B293A] bg-[#0C121D] px-3 py-2 text-xs"
                    >
                      <span className="font-mono-tech font-medium text-[#14B8A6]">
                        {svc.port}/{svc.protocol}
                      </span>
                      <span className="truncate text-[#F1F5F9]">
                        {svc.service}
                        {svc.version ? ` ${svc.version}` : ''}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <div className="mb-2 flex items-center justify-between">
                  <span className="text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                    Linked Findings ({selectedFindings.length})
                  </span>
                  {selectedFindings.length > 0 && (
                    <button
                      type="button"
                      onClick={() => navigate(`/vulnerabilities?q=${encodeURIComponent(selectedAsset.ip)}`)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-[#14B8A6] hover:text-[#2DD4BF]"
                    >
                      Findings <ArrowRight className="h-3 w-3" />
                    </button>
                  )}
                </div>
                {selectedFindings.length === 0 ? (
                  <p className="rounded-lg border border-[#1B293A] bg-[#0C121D] p-3 text-xs text-[#75869B]">
                    No active findings recorded for this node.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {selectedFindings.map((f) => (
                      <div
                        key={f.id}
                        className="rounded-lg border border-[#1B293A] bg-[#0C121D] p-3"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <span className="text-[13px] font-medium text-[#F1F5F9]">
                            {f.title}
                          </span>
                          <SeverityBadge severity={f.severity} compact />
                        </div>
                        <p className="mt-1.5 text-xs leading-relaxed text-[#A8B5C7]">
                          {f.remediation}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
