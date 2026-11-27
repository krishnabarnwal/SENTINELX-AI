import React, { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  Bot,
  FileText,
  History,
  LayoutDashboard,
  Network,
  Radar,
  Search,
  Server,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';
import { useActiveDataset, useAppStore } from '@/store/useAppStore';
import { SeverityBadge } from '@/components/ui/Badges';

interface PaletteItem {
  id: string;
  group: 'Navigation' | 'Assets' | 'Findings';
  title: string;
  subtitle: string;
  route: string;
  icon: React.ReactNode;
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'info';
}

export const CommandPalette: React.FC = () => {
  const open = useAppStore((s) => s.commandPaletteOpen);
  const setOpen = useAppStore((s) => s.setCommandPaletteOpen);
  const setGlobalSearch = useAppStore((s) => s.setGlobalSearch);
  const { assets, findings } = useActiveDataset();
  const navigate = useNavigate();

  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setOpen(!open);
      } else if (e.key === 'Escape' && open) {
        setOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, setOpen]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActiveIndex(0);
    }
  }, [open]);

  const items = useMemo<PaletteItem[]>(() => {
    const navItems: PaletteItem[] = [
      { id: 'nav-overview', group: 'Navigation', title: 'Overview Command Center', subtitle: 'Posture score, metrics & recent posture trends', route: '/', icon: <LayoutDashboard className="h-4 w-4 text-[#14B8A6]" /> },
      { id: 'nav-scanner', group: 'Navigation', title: 'Network Scanner', subtitle: 'Run authorized Nmap scans or import XML results', route: '/scanner', icon: <Radar className="h-4 w-4 text-[#14B8A6]" /> },
      { id: 'nav-assets', group: 'Navigation', title: 'Asset Inventory', subtitle: 'Inspect discovered hosts, OS, and open ports', route: '/assets', icon: <Server className="h-4 w-4 text-[#3B82F6]" /> },
      { id: 'nav-topology', group: 'Navigation', title: 'Network Topology', subtitle: 'Interactive host & subnet relationship graph', route: '/topology', icon: <Network className="h-4 w-4 text-[#3B82F6]" /> },
      { id: 'nav-vulns', group: 'Navigation', title: 'Vulnerability Intelligence', subtitle: 'Evidence-based findings & prioritized remediation', route: '/vulnerabilities', icon: <ShieldAlert className="h-4 w-4 text-[#F97316]" /> },
      { id: 'nav-ai', group: 'Navigation', title: 'AI Security Analyst', subtitle: 'Ask Gemini about scan risks and priorities', route: '/analyst', icon: <Bot className="h-4 w-4 text-[#14B8A6]" /> },
      { id: 'nav-history', group: 'Navigation', title: 'Scan History & Diff', subtitle: 'Compare historical runs and asset deltas', route: '/history', icon: <History className="h-4 w-4 text-[#94A3B8]" /> },
      { id: 'nav-reports', group: 'Navigation', title: 'Security Reports', subtitle: 'Executive summary, JSON/CSV & printable PDF', route: '/reports', icon: <FileText className="h-4 w-4 text-[#94A3B8]" /> },
      { id: 'nav-settings', group: 'Navigation', title: 'Settings & Allowlist', subtitle: 'Authorized CIDR scope, Nmap & Gemini status', route: '/settings', icon: <Settings className="h-4 w-4 text-[#94A3B8]" /> },
    ];

    const assetItems: PaletteItem[] = assets.map((a) => ({
      id: `asset-${a.id}`,
      group: 'Assets',
      title: `${a.ip}${a.hostname ? ` (${a.hostname})` : ''}`,
      subtitle: `${a.services.length} open ports · ${a.osName ?? 'Unknown OS'}`,
      route: `/assets?q=${encodeURIComponent(a.ip)}`,
      icon: <Activity className="h-4 w-4 text-[#3B82F6]" />,
      severity: a.riskLevel,
    }));

    const findingItems: PaletteItem[] = findings.map((f) => ({
      id: `finding-${f.id}`,
      group: 'Findings',
      title: f.title,
      subtitle: `${f.assetIp}${f.port ? `:${f.port}` : ''} · ${f.ruleId}`,
      route: `/vulnerabilities?q=${encodeURIComponent(f.ruleId)}`,
      icon: <ShieldAlert className="h-4 w-4 text-[#F97316]" />,
      severity: f.severity,
    }));

    const q = query.trim().toLowerCase();
    const combined = [...navItems, ...assetItems, ...findingItems];
    if (!q) return combined.slice(0, 14);
    return combined
      .filter(
        (item) =>
          item.title.toLowerCase().includes(q) ||
          item.subtitle.toLowerCase().includes(q),
      )
      .slice(0, 14);
  }, [assets, findings, query]);

  if (!open) return null;

  const handleSelect = (item: PaletteItem) => {
    setOpen(false);
    setGlobalSearch('');
    navigate(item.route);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 px-4 pt-[12vh] backdrop-blur-xs"
      onClick={() => setOpen(false)}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div
        className="w-full max-w-xl overflow-hidden rounded-lg border border-[#202C3C] bg-[#101722] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 border-b border-[#202C3C] px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-[#94A3B8]" />
          <input
            autoFocus
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') {
                e.preventDefault();
                setActiveIndex((i) => Math.min(i + 1, Math.max(items.length - 1, 0)));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setActiveIndex((i) => Math.max(i - 1, 0));
              } else if (e.key === 'Enter' && items[activeIndex]) {
                e.preventDefault();
                handleSelect(items[activeIndex]);
              }
            }}
            placeholder="Jump to page, IP address, service, or rule ID..."
            className="w-full bg-transparent text-sm text-[#F1F5F9] placeholder-[#94A3B8] focus:outline-none"
          />
          <button
            type="button"
            onClick={() => setOpen(false)}
            className="rounded p-1 text-[#94A3B8] hover:bg-[#151E2B] hover:text-[#F1F5F9]"
            aria-label="Close command palette"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-[380px] overflow-y-auto p-2">
          {items.length === 0 ? (
            <div className="px-4 py-8 text-center text-sm text-[#94A3B8]">
              No matching routes, assets, or findings for &ldquo;{query}&rdquo;.
            </div>
          ) : (
            <ul className="space-y-0.5">
              {items.map((item, idx) => (
                <li key={item.id}>
                  <button
                    type="button"
                    onClick={() => handleSelect(item)}
                    onMouseEnter={() => setActiveIndex(idx)}
                    className={`flex w-full items-center justify-between gap-3 rounded-md px-3 py-2 text-left transition-colors ${
                      idx === activeIndex
                        ? 'bg-[#151E2B] text-[#F1F5F9]'
                        : 'text-[#94A3B8] hover:bg-[#151E2B]/60'
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <span className="shrink-0">{item.icon}</span>
                      <div className="min-w-0">
                        <div className="truncate text-sm font-medium text-[#F1F5F9]">
                          {item.title}
                        </div>
                        <div className="truncate text-xs text-[#94A3B8]">
                          {item.subtitle}
                        </div>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      {item.severity && (
                        <SeverityBadge severity={item.severity} compact />
                      )}
                      <span className="rounded bg-[#0B101A] px-1.5 py-0.5 text-[10px] text-[#94A3B8] border border-[#202C3C]">
                        {item.group}
                      </span>
                    </div>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-[#202C3C] bg-[#0B101A] px-4 py-2 text-[11px] text-[#94A3B8]">
          <span>Navigate with ↑↓ · Enter to open</span>
          <span className="font-mono-tech">ESC to close</span>
        </div>
      </div>
    </div>
  );
};
