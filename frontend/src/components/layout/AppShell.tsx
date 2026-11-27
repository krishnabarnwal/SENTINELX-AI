import React, { useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Bell,
  Bot,
  ChevronLeft,
  ChevronRight,
  Database,
  FileText,
  History,
  LayoutDashboard,
  Menu,
  Network,
  Radar,
  Search,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  User,
  X,
} from 'lucide-react';
import { SentinelLogo } from '@/components/ui/SentinelLogo';
import { CommandPalette } from '@/components/layout/CommandPalette';
import { useAppStore } from '@/store/useAppStore';
import { SeverityBadge } from '@/components/ui/Badges';
import { formatRelativeTime } from '@/lib/metrics';

interface NavGroup {
  label: string;
  items: Array<{
    to: string;
    label: string;
    icon: React.FC<{ className?: string }>;
  }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Command',
    items: [
      { to: '/', label: 'Overview', icon: LayoutDashboard },
      { to: '/scanner', label: 'Network Scanner', icon: Radar },
    ],
  },
  {
    label: 'Attack Surface',
    items: [
      { to: '/assets', label: 'Asset Inventory', icon: Server },
      { to: '/topology', label: 'Network Topology', icon: Network },
      { to: '/vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
    ],
  },
  {
    label: 'Intelligence & Ops',
    items: [
      { to: '/analyst', label: 'AI Analyst', icon: Bot },
      { to: '/history', label: 'Scan History', icon: History },
      { to: '/reports', label: 'Reports', icon: FileText },
      { to: '/settings', label: 'Settings', icon: Settings },
    ],
  },
];

const ROUTE_TITLES: Record<string, string> = {
  '/': 'Overview',
  '/scanner': 'Network Scanner',
  '/assets': 'Asset Inventory',
  '/topology': 'Network Topology',
  '/vulnerabilities': 'Vulnerabilities',
  '/analyst': 'AI Analyst',
  '/history': 'Scan History',
  '/reports': 'Reports',
  '/settings': 'Settings',
};

export const AppShell: React.FC = () => {
  const location = useLocation();
  const navigate = useNavigate();

  const mode = useAppStore((s) => s.mode);
  const setMode = useAppStore((s) => s.setMode);
  const sidebarCollapsed = useAppStore((s) => s.sidebarCollapsed);
  const toggleSidebar = useAppStore((s) => s.toggleSidebar);
  const setCommandPaletteOpen = useAppStore((s) => s.setCommandPaletteOpen);
  const globalSearch = useAppStore((s) => s.globalSearch);
  const setGlobalSearch = useAppStore((s) => s.setGlobalSearch);
  const systemStatus = useAppStore((s) => s.systemStatus);
  const notifications = useAppStore((s) => s.notifications);
  const markNotificationRead = useAppStore((s) => s.markNotificationRead);
  const markAllNotificationsRead = useAppStore((s) => s.markAllNotificationsRead);

  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);

  const unreadCount = notifications.filter((n) => !n.read).length;
  const pageTitle = ROUTE_TITLES[location.pathname] ?? 'Workspace';

  const handleGlobalSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!globalSearch.trim()) return;
    navigate(`/assets?q=${encodeURIComponent(globalSearch.trim())}`);
  };

  const SidebarContent = (isMobile = false) => (
    <div className="flex h-full flex-col bg-[#0B101A]">
      {/* Brand header */}
      <div className="flex h-14 items-center justify-between border-b border-[#202C3C] px-3.5">
        <button
          type="button"
          onClick={() => {
            navigate('/');
            if (isMobile) setMobileMenuOpen(false);
          }}
          className="flex items-center gap-2.5 text-left focus:outline-none"
        >
          <SentinelLogo size={26} />
          {(!sidebarCollapsed || isMobile) && (
            <div className="leading-tight">
              <div className="text-sm font-semibold tracking-tight text-[#F1F5F9]">
                SentinelX <span className="text-[#14B8A6]">AI</span>
              </div>
              <div className="text-[10px] font-medium uppercase tracking-widest text-[#94A3B8]">
                SecOps Platform
              </div>
            </div>
          )}
        </button>

        {isMobile ? (
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            className="rounded p-1.5 text-[#94A3B8] hover:bg-[#151E2B] hover:text-[#F1F5F9]"
            aria-label="Close navigation menu"
          >
            <X className="h-4 w-4" />
          </button>
        ) : (
          <button
            type="button"
            onClick={toggleSidebar}
            title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="hidden rounded p-1 text-[#94A3B8] hover:bg-[#151E2B] hover:text-[#F1F5F9] lg:inline-flex"
            aria-label="Toggle sidebar"
          >
            {sidebarCollapsed ? (
              <ChevronRight className="h-4 w-4" />
            ) : (
              <ChevronLeft className="h-4 w-4" />
            )}
          </button>
        )}
      </div>

      {/* Workspace indicator */}
      {(!sidebarCollapsed || isMobile) && (
        <div className="border-b border-[#202C3C] px-3.5 py-2.5">
          <div className="flex items-center justify-between rounded-md border border-[#202C3C] bg-[#101722] px-2.5 py-1.5">
            <div className="min-w-0">
              <div className="text-[10px] uppercase tracking-wider text-[#94A3B8]">
                Workspace
              </div>
              <div className="truncate text-xs font-medium text-[#F1F5F9]">
                Academic Lab · 192.168.56.0/24
              </div>
            </div>
            <span
              className={`ml-2 h-2 w-2 shrink-0 rounded-full ${
                mode === 'demo' ? 'bg-[#EAB308]' : 'bg-[#22C55E]'
              }`}
              title={mode === 'demo' ? 'Demonstration Dataset Active' : 'Live Backend Active'}
            />
          </div>
        </div>
      )}

      {/* Navigation groups */}
      <nav className="flex-1 space-y-5 overflow-y-auto px-2.5 py-4" aria-label="Primary">
        {NAV_GROUPS.map((group) => (
          <div key={group.label}>
            {(!sidebarCollapsed || isMobile) && (
              <div className="mb-1.5 px-2.5 text-[10px] font-semibold uppercase tracking-wider text-[#94A3B8]/80">
                {group.label}
              </div>
            )}
            <ul className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <li key={item.to}>
                    <NavLink
                      to={item.to}
                      end={item.to === '/'}
                      title={sidebarCollapsed && !isMobile ? item.label : undefined}
                      onClick={() => isMobile && setMobileMenuOpen(false)}
                      className={({ isActive }) =>
                        `group flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] font-medium transition-colors ${
                          isActive
                            ? 'bg-[#14B8A6]/12 text-[#14B8A6] border border-[#14B8A6]/25'
                            : 'text-[#94A3B8] border border-transparent hover:bg-[#151E2B] hover:text-[#F1F5F9]'
                        } ${sidebarCollapsed && !isMobile ? 'justify-center px-0' : ''}`
                      }
                    >
                      <Icon className="h-4 w-4 shrink-0" />
                      {(!sidebarCollapsed || isMobile) && (
                        <span className="truncate">{item.label}</span>
                      )}
                    </NavLink>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>

      {/* Bottom status & analyst user block */}
      <div className="border-t border-[#202C3C] p-3">
        {(!sidebarCollapsed || isMobile) ? (
          <div className="space-y-2.5">
            <div className="rounded-md border border-[#202C3C] bg-[#101722] p-2.5 text-[11px]">
              <div className="flex items-center justify-between text-[#94A3B8]">
                <span className="flex items-center gap-1.5">
                  <Database className="h-3.5 w-3.5" />
                  Backend API
                </span>
                <span
                  className={`font-medium ${
                    systemStatus.backendReachable ? 'text-[#22C55E]' : 'text-[#94A3B8]'
                  }`}
                >
                  {systemStatus.backendReachable ? 'Online' : 'Offline'}
                </span>
              </div>
              <div className="mt-1 flex items-center justify-between text-[#94A3B8]">
                <span className="flex items-center gap-1.5">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Nmap Engine
                </span>
                <span
                  className={`font-medium ${
                    systemStatus.nmapAvailable ? 'text-[#22C55E]' : 'text-[#EAB308]'
                  }`}
                >
                  {systemStatus.nmapAvailable ? 'Ready' : 'Not Detected'}
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2.5 px-1">
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-[#202C3C] bg-[#151E2B] text-xs font-semibold text-[#14B8A6]">
                SA
              </div>
              <div className="min-w-0 flex-1">
                <div className="truncate text-xs font-medium text-[#F1F5F9]">
                  SecOps Analyst
                </div>
                <div className="truncate text-[11px] text-[#94A3B8]">
                  Authorized Lab Admin
                </div>
              </div>
            </div>
          </div>
        ) : (
          <div className="flex flex-col items-center gap-2">
            <div
              className={`h-2.5 w-2.5 rounded-full ${
                systemStatus.backendReachable ? 'bg-[#22C55E]' : 'bg-[#94A3B8]'
              }`}
              title={systemStatus.backendReachable ? 'Backend Online' : 'Backend Offline'}
            />
            <div className="flex h-7 w-7 items-center justify-center rounded-md border border-[#202C3C] bg-[#151E2B] text-xs font-semibold text-[#14B8A6]">
              SA
            </div>
          </div>
        )}
      </div>
    </div>
  );

  return (
    <div className="flex h-screen overflow-hidden bg-[#080C14] text-[#F1F5F9]">
      {/* Desktop Sidebar */}
      <aside
        className={`no-print hidden shrink-0 border-r border-[#202C3C] transition-all duration-200 lg:block ${
          sidebarCollapsed ? 'w-16' : 'w-60'
        }`}
      >
        {SidebarContent(false)}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 flex bg-black/70 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        >
          <aside
            className="w-64 border-r border-[#202C3C] bg-[#0B101A]"
            onClick={(e) => e.stopPropagation()}
          >
            {SidebarContent(true)}
          </aside>
        </div>
      )}

      {/* Main Content Column */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {/* Top Bar */}
        <header className="no-print flex h-14 shrink-0 items-center justify-between gap-3 border-b border-[#202C3C] bg-[#0B101A]/90 px-4 lg:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-md border border-[#202C3C] bg-[#101722] p-1.5 text-[#94A3B8] hover:text-[#F1F5F9] lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>

            {/* Dynamic Breadcrumbs */}
            <div className="flex items-center gap-2 text-xs">
              <span className="hidden text-[#94A3B8] sm:inline">SentinelX AI</span>
              <span className="hidden text-[#202C3C] sm:inline">/</span>
              <span className="truncate font-medium text-[#F1F5F9]">{pageTitle}</span>
            </div>
          </div>

          {/* Search & Command Palette */}
          <div className="flex items-center gap-2.5">
            <form
              onSubmit={handleGlobalSearchSubmit}
              className="hidden items-center gap-2 rounded-md border border-[#202C3C] bg-[#101722] px-2.5 py-1.5 md:flex"
            >
              <Search className="h-3.5 w-3.5 text-[#94A3B8]" />
              <input
                type="text"
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder="Search IP, service, CVE..."
                className="w-40 bg-transparent text-xs text-[#F1F5F9] placeholder-[#94A3B8] focus:outline-none xl:w-56"
              />
              <button
                type="button"
                onClick={() => setCommandPaletteOpen(true)}
                className="rounded border border-[#202C3C] bg-[#0B101A] px-1.5 py-0.5 font-mono-tech text-[10px] text-[#94A3B8] hover:text-[#F1F5F9]"
                title="Open Command Palette"
              >
                Ctrl+K
              </button>
            </form>

            <button
              type="button"
              onClick={() => setCommandPaletteOpen(true)}
              className="rounded-md border border-[#202C3C] bg-[#101722] p-1.5 text-[#94A3B8] hover:text-[#F1F5F9] md:hidden"
              aria-label="Open command palette"
            >
              <Search className="h-4 w-4" />
            </button>

            {/* Demo / Live Mode Switcher */}
            <div
              className="flex items-center rounded-md border border-[#202C3C] bg-[#101722] p-0.5 text-[11px]"
              role="group"
              aria-label="Environment data mode"
            >
              <button
                type="button"
                onClick={() => setMode('demo')}
                className={`rounded px-2 py-1 font-medium transition-colors ${
                  mode === 'demo'
                    ? 'bg-[#EAB308]/15 text-[#EAB308]'
                    : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                }`}
              >
                Demo
              </button>
              <button
                type="button"
                onClick={() => setMode('live')}
                className={`rounded px-2 py-1 font-medium transition-colors ${
                  mode === 'live'
                    ? 'bg-[#22C55E]/15 text-[#22C55E]'
                    : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                }`}
              >
                Live
              </button>
            </div>

            {/* System status pill */}
            <button
              type="button"
              onClick={() => navigate('/settings')}
              className="hidden items-center gap-1.5 rounded-md border border-[#202C3C] bg-[#101722] px-2.5 py-1.5 text-[11px] text-[#94A3B8] hover:border-[#2E3E54] hover:text-[#F1F5F9] xl:inline-flex"
              title="View backend, Nmap, and AI status"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  systemStatus.backendReachable ? 'bg-[#22C55E]' : 'bg-[#EAB308]'
                }`}
              />
              <span>
                {systemStatus.backendReachable ? 'API Connected' : 'Local Demo Mode'}
              </span>
            </button>

            {/* Notifications */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setNotifOpen((v) => !v);
                  setUserMenuOpen(false);
                }}
                className="relative rounded-md border border-[#202C3C] bg-[#101722] p-1.5 text-[#94A3B8] hover:text-[#F1F5F9]"
                aria-label="Notifications"
              >
                <Bell className="h-4 w-4" />
                {unreadCount > 0 && (
                  <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-[#EF4444] px-1 text-[10px] font-semibold text-white">
                    {unreadCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 z-30 mt-2 w-80 rounded-lg border border-[#202C3C] bg-[#101722] shadow-xl">
                  <div className="flex items-center justify-between border-b border-[#202C3C] px-3.5 py-2.5">
                    <span className="text-xs font-semibold text-[#F1F5F9]">
                      Security Alerts
                    </span>
                    <button
                      type="button"
                      onClick={markAllNotificationsRead}
                      className="text-[11px] text-[#14B8A6] hover:underline"
                    >
                      Mark all read
                    </button>
                  </div>
                  <div className="max-h-72 divide-y divide-[#202C3C] overflow-y-auto">
                    {notifications.map((n) => (
                      <button
                        key={n.id}
                        type="button"
                        onClick={() => {
                          markNotificationRead(n.id);
                          setNotifOpen(false);
                          if (n.route) navigate(n.route);
                        }}
                        className={`block w-full px-3.5 py-2.5 text-left transition-colors hover:bg-[#151E2B] ${
                          n.read ? 'opacity-70' : ''
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <SeverityBadge severity={n.severity} compact />
                          <span className="text-[10px] text-[#94A3B8]">
                            {formatRelativeTime(n.timestamp)}
                          </span>
                        </div>
                        <div className="mt-1 text-xs font-medium text-[#F1F5F9]">
                          {n.title}
                        </div>
                        <div className="mt-0.5 text-[11px] text-[#94A3B8]">
                          {n.description}
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* User menu */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setUserMenuOpen((v) => !v);
                  setNotifOpen(false);
                }}
                className="flex items-center gap-1.5 rounded-md border border-[#202C3C] bg-[#101722] px-2 py-1.5 text-xs text-[#F1F5F9] hover:border-[#2E3E54]"
                aria-label="User menu"
              >
                <User className="h-3.5 w-3.5 text-[#14B8A6]" />
                <span className="hidden sm:inline">Lab Admin</span>
              </button>

              {userMenuOpen && (
                <div className="absolute right-0 z-30 mt-2 w-52 rounded-lg border border-[#202C3C] bg-[#101722] p-1.5 shadow-xl">
                  <div className="border-b border-[#202C3C] px-2.5 py-2">
                    <div className="text-xs font-medium text-[#F1F5F9]">
                      SecOps Lab Operator
                    </div>
                    <div className="text-[11px] text-[#94A3B8]">
                      Scope: Authorized Lab Only
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setUserMenuOpen(false);
                      navigate('/settings');
                    }}
                    className="mt-1 flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left text-xs text-[#94A3B8] hover:bg-[#151E2B] hover:text-[#F1F5F9]"
                  >
                    <Settings className="h-3.5 w-3.5" />
                    Platform Settings
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setUserMenuOpen(false);
                      navigate('/reports');
                    }}
                    className="flex w-full items-center gap-2 rounded px-2.5 py-1.5 text-left text-xs text-[#94A3B8] hover:bg-[#151E2B] hover:text-[#F1F5F9]"
                  >
                    <FileText className="h-3.5 w-3.5" />
                    Export Assessment Report
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Demonstration Data Banner when in demo mode */}
        {mode === 'demo' && (
          <div className="no-print flex flex-wrap items-center justify-between gap-2 border-b border-[#EAB308]/20 bg-[#EAB308]/6 px-4 py-1.5 text-[11px] text-[#EAB308] lg:px-6">
            <span>
              <strong>DEMONSTRATION ENVIRONMENT:</strong> Displaying coherent simulated lab scan data (12 assets, 4 historical scans). Switch to <strong>Live</strong> or run an authorized Nmap scan to view genuine results.
            </span>
            <button
              type="button"
              onClick={() => navigate('/scanner')}
              className="font-medium underline hover:text-[#FDE047]"
            >
              Launch Authorized Scan →
            </button>
          </div>
        )}

        {/* Active Page Outlet */}
        <main className="flex-1 overflow-y-auto px-4 py-5 lg:px-6">
          <Outlet />
        </main>
      </div>

      <CommandPalette />
    </div>
  );
};
