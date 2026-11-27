import React, { useMemo, useRef, useState } from 'react';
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
      className={`min-w-[185px] rounded-md border bg-[#101722] px-3 py-2.5 shadow-lg transition-colors ${
        selected ? 'ring-2 ring-[#14B8A6]' : ''
      }`}
      style={{ borderColor: selected ? '#14B8A6' : color }}
    >
      <Handle
        type="target"
        position={Position.Top}
        className="!h-2 !w-2 !border-[#080C14] !bg-[#3B82F6]"
      />
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          <span style={{ color }}>
            <CategoryIcon category={asset.category} className="h-3.5 w-3.5" />
          </span>
          <span className="font-mono-tech text-xs font-semibold text-[#F1F5F9]">
            {asset.ip}
          </span>
        </div>
        <span
          className="h-2 w-2 rounded-full"
          style={{ backgroundColor: color }}
          title={`Risk: ${asset.riskLevel}`}
        />
      </div>
      <div className="mt-1 truncate text-[11px] text-[#94A3B8]">
        {asset.hostname ?? 'Unresolved host'}
      </div>
      <div className="mt-1.5 flex items-center justify-between border-t border-[#202C3C] pt-1.5 text-[10px] text-[#94A3B8]">
        <span>{asset.services.length} open ports</span>
        <span className="font-mono-tech uppercase" style={{ color }}>
          {asset.riskLevel} ({asset.riskScore})
        </span>
      </div>
      <Handle
        type="source"
        position={Position.Bottom}
        className="!h-2 !w-2 !border-[#080C14] !bg-[#14B8A6]"
      />
    </div>
  );
};

const NODE_TYPES = { assetNode: AssetNode };

export const TopologyPage: React.FC = () => {
  const { assets, findings, edges: storedEdges } = useActiveDataset();
  const containerRef = useRef<HTMLDivElement | null>(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<string>('all');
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
      const spacingX = 235;
      const totalWidth = Math.max(list.length - 1, 0) * spacingX;
      list.forEach((asset, idx) => {
        computedNodes.push({
          id: asset.id,
          type: 'assetNode',
          position: {
            x: 420 - totalWidth / 2 + idx * spacingX,
            y: 60 + tier * 175,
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
      .map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.label,
        animated: e.relationship === 'service_dependency',
        style: {
          stroke: e.relationship === 'service_dependency' ? '#14B8A6' : '#2E3E54',
          strokeWidth: 1.5,
          strokeDasharray: e.inferred ? '5 4' : undefined,
        },
        labelStyle: { fill: '#94A3B8', fontSize: 10 },
        labelBgStyle: { fill: '#080C14', fillOpacity: 0.85 },
      }));

    return { nodes: computedNodes, flowEdges: computedEdges };
  }, [visibleAssets, storedEdges, selectedAssetId]);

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
        icon={<Network className="h-5 w-5" />}
      />
    );
  }

  return (
    <div ref={containerRef} className="flex h-[calc(100vh-145px)] min-h-[540px] flex-col gap-3 bg-[#080C14]">
      {/* Controls Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#202C3C] bg-[#101722] px-4 py-2.5">
        <div>
          <h1 className="text-sm font-semibold text-[#F1F5F9]">
            Logical Network Topology
          </h1>
          <p className="text-[11px] text-[#94A3B8]">
            Dashed edges represent inferred subnet/gateway grouping from IPv4 CIDR data — Nmap does not map physical L2 switch links.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5 rounded-md border border-[#202C3C] bg-[#0B101A] px-2.5 py-1">
            <Search className="h-3.5 w-3.5 text-[#94A3B8]" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter IP / host..."
              className="w-32 bg-transparent text-xs text-[#F1F5F9] placeholder-[#94A3B8] focus:outline-none"
            />
          </div>

          <select
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
            className="rounded-md border border-[#202C3C] bg-[#0B101A] px-2 py-1 text-xs text-[#F1F5F9] focus:outline-none"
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
            onClick={toggleFullscreen}
            className="inline-flex items-center gap-1 rounded-md border border-[#202C3C] bg-[#151E2B] px-2.5 py-1 text-xs text-[#F1F5F9] hover:border-[#2E3E54]"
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
      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 lg:grid-cols-12">
        <div className="topology-grid-bg relative min-h-[380px] overflow-hidden rounded-lg border border-[#202C3C] lg:col-span-8">
          <ReactFlow
            nodes={nodes}
            edges={flowEdges}
            nodeTypes={NODE_TYPES}
            fitView
            onNodeClick={(_, node) => setSelectedAssetId(node.id)}
            proOptions={{ hideAttribution: true }}
          >
            <Background color="#202C3C" gap={24} />
            <Controls className="!border-[#202C3C] !bg-[#101722] !text-[#F1F5F9]" />
            <MiniMap
              nodeColor={(n) => {
                const asset = (n.data as AssetNodeData | undefined)?.asset;
                return asset ? SEVERITY_COLORS[asset.riskLevel] : '#3B82F6';
              }}
              maskColor="rgba(8, 12, 20, 0.75)"
              className="!border !border-[#202C3C] !bg-[#0B101A]"
            />
          </ReactFlow>

          {/* Legend */}
          <div className="pointer-events-none absolute bottom-3 left-14 z-10 hidden flex-wrap items-center gap-3 rounded-md border border-[#202C3C] bg-[#0B101A]/90 px-3 py-1.5 text-[10px] text-[#94A3B8] sm:flex">
            {(['critical', 'high', 'medium', 'low'] as Severity[]).map((sev) => (
              <span key={sev} className="flex items-center gap-1 capitalize">
                <span
                  className="h-2 w-2 rounded-full"
                  style={{ backgroundColor: SEVERITY_COLORS[sev] }}
                />
                {sev}
              </span>
            ))}
            <span className="border-l border-[#202C3C] pl-2">
              - - - Inferred subnet/app relationship
            </span>
          </div>
        </div>

        {/* Selected Asset Side Panel */}
        <div className="flex flex-col overflow-y-auto rounded-lg border border-[#202C3C] bg-[#101722] p-4 lg:col-span-4">
          {!selectedAsset ? (
            <div className="my-auto text-center text-xs text-[#94A3B8]">
              Select a node in the graph to inspect host telemetry and findings.
            </div>
          ) : (
            <div className="space-y-4 text-xs">
              <div className="flex items-start justify-between gap-2 border-b border-[#202C3C] pb-3">
                <div>
                  <div className="font-mono-tech text-sm font-semibold text-[#F1F5F9]">
                    {selectedAsset.ip}
                  </div>
                  <div className="text-[11px] text-[#94A3B8]">
                    {selectedAsset.hostname ?? 'Hostname unknown'}
                  </div>
                </div>
                <SeverityBadge severity={selectedAsset.riskLevel} />
              </div>

              <div className="grid grid-cols-2 gap-2 rounded-md border border-[#202C3C] bg-[#0B101A] p-2.5">
                <div>
                  <div className="text-[10px] uppercase text-[#94A3B8]">OS</div>
                  <div className="truncate text-[#F1F5F9]">
                    {selectedAsset.osName ?? 'Unknown'}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] uppercase text-[#94A3B8]">Subnet</div>
                  <div className="font-mono-tech text-[#F1F5F9]">
                    {selectedAsset.subnet}
                  </div>
                </div>
              </div>

              <div>
                <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                  Open Services ({selectedAsset.services.length})
                </div>
                <div className="space-y-1">
                  {selectedAsset.services.map((svc) => (
                    <div
                      key={`${svc.protocol}-${svc.port}`}
                      className="flex items-center justify-between rounded border border-[#202C3C] bg-[#0B101A] px-2.5 py-1.5"
                    >
                      <span className="font-mono-tech text-[#14B8A6]">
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
                <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                  Linked Findings ({selectedFindings.length})
                </div>
                {selectedFindings.length === 0 ? (
                  <p className="text-[11px] text-[#94A3B8]">
                    No active findings for this node.
                  </p>
                ) : (
                  <div className="space-y-1.5">
                    {selectedFindings.map((f) => (
                      <div
                        key={f.id}
                        className="rounded border border-[#202C3C] bg-[#0B101A] p-2.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-[#F1F5F9]">
                            {f.title}
                          </span>
                          <SeverityBadge severity={f.severity} compact />
                        </div>
                        <p className="mt-1 text-[11px] text-[#94A3B8]">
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
