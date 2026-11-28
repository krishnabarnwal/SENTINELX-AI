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
  Sparkles,
  User,
  X,
} from 'lucide-react';
import { SentinelLogo } from '@/components/ui/SentinelLogo';
import { CommandPalette } from '@/components/layout/CommandPalette';
import { useAppStore } from '@/store/useAppStore';
import { SeverityBadge } from '@/components/ui/Badges';
import { formatRelativeTime } from '@/lib/metrics';
import { IS_PUBLIC_DEMO } from '@/config/publicDemo';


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
    <div className="flex h-full flex-col bg-[#0C121D]">
      {/* Brand header */}
      <div className="flex h-15 items-center justify-between border-b border-[#1B293A] px-4">
        <button
          type="button"
          onClick={() => {
            navigate('/');
            if (isMobile) setMobileMenuOpen(false);
          }}
          className="flex items-center gap-2.5 text-left rounded-md focus-visible:outline-none"
        >
          <SentinelLogo size={28} />
          {(!sidebarCollapsed || isMobile) && (
            <div className="leading-tight">
              <div className="text-[15px] font-semibold tracking-tight text-[#F1F5F9]">
                SentinelX <span className="text-[#14B8A6]">AI</span>
              </div>
              <div className="text-[11px] font-medium tracking-wide text-[#75869B]">
                Security Intelligence
              </div>
            </div>
          )}
        </button>

        {isMobile ? (
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            className="rounded-md p-1.5 text-[#A8B5C7] hover:bg-[#162130] hover:text-[#F1F5F9]"
            aria-label="Close navigation menu"
          >
            <X className="h-4 w-4" />
          </button>
        ) : (
          <button
            type="button"
            onClick={toggleSidebar}
            title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="hidden rounded-md p-1.5 text-[#75869B] transition-colors hover:bg-[#162130] hover:text-[#F1F5F9] lg:inline-flex"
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

      {/* Workspace selector */}
      {(!sidebarCollapsed || isMobile) && (
        <div className="border-b border-[#1B293A] px-3.5 py-3">
          <div className="flex items-center justify-between rounded-lg border border-[#253244] bg-[#111A27] px-3 py-2">
            <div className="min-w-0">
              <div className="text-[11px] font-medium text-[#75869B]">
                Authorized Scope
              </div>
              <div className="truncate font-mono-tech text-xs font-medium text-[#F1F5F9]">
                192.168.56.0/24
              </div>
            </div>
            <span
              className={`ml-2 inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-medium ${
                mode === 'demo'
                  ? 'bg-[#EAB308]/12 text-[#EAB308]'
                  : 'bg-[#22C55E]/12 text-[#22C55E]'
              }`}
              title={mode === 'demo' ? 'Simulated Demo Dataset Active' : 'Live Backend Active'}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  mode === 'demo' ? 'bg-[#EAB308]' : 'bg-[#22C55E]'
                }`}
              />
              {mode === 'demo' ? 'Demo' : 'Live'}
            </span>
          </div>
        </div>
      )}

      {/* Navigation groups */}
      <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-4" aria-label="Primary">
        {NAV_GROUPS.map((group) => (
          <div key={group.label}>
            {(!sidebarCollapsed || isMobile) && (
              <div className="mb-2 px-2.5 text-[11px] font-semibold uppercase tracking-wider text-[#75869B]">
                {group.label}
              </div>
            )}
            <ul className="space-y-1">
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
                        `group relative flex items-center gap-3 rounded-lg px-3 py-2 text-[13.5px] font-medium transition-colors duration-150 ${
                          isActive
                            ? 'bg-[#14B8A6]/12 text-[#F1F5F9] border border-[#14B8A6]/25'
                            : 'text-[#A8B5C7] border border-transparent hover:bg-[#162130] hover:text-[#F1F5F9]'
                        } ${sidebarCollapsed && !isMobile ? 'justify-center px-0' : ''}`
                      }
                    >
                      {({ isActive }) => (
                        <>
                          {isActive && (!sidebarCollapsed || isMobile) && (
                            <span
                              className="absolute left-0 top-1.5 bottom-1.5 w-0.5 rounded-r bg-[#14B8A6]"
                              aria-hidden="true"
                            />
                          )}
                          <Icon
                            className={`h-4 w-4 shrink-0 transition-colors ${
                              isActive
                                ? 'text-[#14B8A6]'
                                : 'text-[#75869B] group-hover:text-[#A8B5C7]'
                            }`}
                          />
                          {(!sidebarCollapsed || isMobile) && (
                            <span className="truncate">{item.label}</span>
                          )}
                        </>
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
      <div className="border-t border-[#1B293A] p-3.5">
        {(!sidebarCollapsed || isMobile) ? (
          <div className="space-y-3">
            <button
              type="button"
              onClick={() => {
                navigate('/settings');
                if (isMobile) setMobileMenuOpen(false);
              }}
              className="w-full rounded-lg border border-[#253244] bg-[#111A27] p-3 text-left text-xs transition-colors hover:border-[#33465E]"
            >
              <div className="flex items-center justify-between text-[#A8B5C7]">
                <span className="flex items-center gap-2">
                  <Database className="h-3.5 w-3.5 text-[#75869B]" />
                  Backend API
                </span>
                <span
                  className={`font-medium ${
                    systemStatus.backendReachable ? 'text-[#22C55E]' : 'text-[#75869B]'
                  }`}
                >
                  {systemStatus.backendReachable ? 'Online' : 'Offline'}
                </span>
              </div>
              <div className="mt-1.5 flex items-center justify-between text-[#A8B5C7]">
                <span className="flex items-center gap-2">
                  <ShieldCheck className="h-3.5 w-3.5 text-[#75869B]" />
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
            </button>

            <div className="flex items-center gap-2.5 px-1">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#253244] bg-[#162130] text-xs font-semibold text-[#14B8A6]">
                SA
              </div>
              <div className="min-w-0 flex-1">
                <div className="truncate text-[13px] font-medium text-[#F1F5F9]">
                  SecOps Analyst
                </div>
                <div className="truncate text-[11px] text-[#75869B]">
                  Authorized Lab Admin
                </div>
              </div>
            </div>
          </div>
        ) : (
          <div className="flex flex-col items-center gap-2.5">
            <div
              className={`h-2.5 w-2.5 rounded-full ${
                systemStatus.backendReachable ? 'bg-[#22C55E]' : 'bg-[#75869B]'
              }`}
              title={systemStatus.backendReachable ? 'Backend Online' : 'Backend Offline'}
            />
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#253244] bg-[#162130] text-xs font-semibold text-[#14B8A6]">
              SA
            </div>
          </div>
        )}
      </div>
    </div>
  );

  return (
    <div className="print-reset-container flex h-screen overflow-hidden bg-[#080D16] text-[#F1F5F9]">
      {/* Desktop Sidebar */}
      <aside
        className={`no-print hidden shrink-0 border-r border-[#1B293A] transition-all duration-200 lg:block ${
          sidebarCollapsed ? 'w-16' : 'w-60'
        }`}
      >
        {SidebarContent(false)}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 flex bg-black/75 backdrop-blur-[2px] lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        >
          <aside
            className="w-64 border-r border-[#253244] bg-[#0C121D]"
            onClick={(e) => e.stopPropagation()}
          >
            {SidebarContent(true)}
          </aside>
        </div>
      )}

      {/* Main Content Column */}
      <div className="print-reset-container flex min-w-0 flex-1 flex-col overflow-hidden">
        {/* Top Bar (60px) */}
        <header className="no-print flex h-15 shrink-0 items-center justify-between gap-3 border-b border-[#1B293A] bg-[#0C121D]/95 px-4 lg:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-lg border border-[#253244] bg-[#111A27] p-2 text-[#A8B5C7] hover:text-[#F1F5F9] lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>

            {/* Dynamic Breadcrumbs */}
            <div className="flex items-center gap-2 text-[13px]">
              <span className="hidden text-[#75869B] sm:inline">SentinelX AI</span>
              <span className="hidden text-[#253244] sm:inline">/</span>
              <span className="truncate font-semibold text-[#F1F5F9]">{pageTitle}</span>
            </div>

            {/* Compact contextual Demo indicator */}
            {mode === 'demo' && (
              <div className="hidden items-center gap-1.5 rounded-full border border-[#EAB308]/30 bg-[#EAB308]/10 px-2.5 py-0.5 text-[11px] font-medium text-[#EAB308] md:inline-flex">
                <Sparkles className="h-3 w-3" />
                <span>{IS_PUBLIC_DEMO ? 'Public Demo — Simulated Data' : 'Simulated Demo Data'}</span>
                {!IS_PUBLIC_DEMO && (
                  <button
                    type="button"
                    onClick={() => navigate('/scanner')}
                    className="ml-1 underline decoration-[#EAB308]/50 underline-offset-2 hover:text-[#FDE047]"
                  >
                    Scan Live
                  </button>
                )}
              </div>
            )}
          </div>

          {/* Search, Mode Switcher, Connectivity, Notifications, User */}
          <div className="flex items-center gap-2.5">
            <form
              onSubmit={handleGlobalSearchSubmit}
              className="hidden items-center gap-2 rounded-lg border border-[#253244] bg-[#111A27] px-3 py-1.5 transition-colors focus-within:border-[#14B8A6]/60 md:flex"
            >
              <Search className="h-3.5 w-3.5 text-[#75869B]" />
              <input
                type="text"
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder="Search IP, service, CVE..."
                className="w-44 bg-transparent text-[13px] text-[#F1F5F9] placeholder-[#75869B] focus:outline-none xl:w-60"
              />
              <button
                type="button"
                onClick={() => setCommandPaletteOpen(true)}
                className="rounded border border-[#253244] bg-[#0C121D] px-1.5 py-0.5 font-mono-tech text-[11px] text-[#A8B5C7] hover:text-[#F1F5F9]"
                title="Open Command Palette (Ctrl+K)"
              >
                Ctrl+K
              </button>
            </form>

            <button
              type="button"
              onClick={() => setCommandPaletteOpen(true)}
              className="rounded-lg border border-[#253244] bg-[#111A27] p-2 text-[#A8B5C7] hover:text-[#F1F5F9] md:hidden"
              aria-label="Open command palette"
            >
              <Search className="h-4 w-4" />
            </button>

            {/* Demo / Live Mode Switcher — hidden in public demo builds */}
            {!IS_PUBLIC_DEMO && (
              <div
                className="flex items-center rounded-lg border border-[#253244] bg-[#111A27] p-0.5 text-xs"
                role="group"
                aria-label="Environment data mode"
              >
                <button
                  type="button"
                  onClick={() => setMode('demo')}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                    mode === 'demo'
                      ? 'bg-[#EAB308]/15 text-[#EAB308]'
                      : 'text-[#A8B5C7] hover:text-[#F1F5F9]'
                  }`}
                >
                  Demo
                </button>
                <button
                  type="button"
                  onClick={() => setMode('live')}
                  className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                    mode === 'live'
                      ? 'bg-[#22C55E]/15 text-[#22C55E]'
                      : 'text-[#A8B5C7] hover:text-[#F1F5F9]'
                  }`}
                >
                  Live
                </button>
              </div>
            )}

            {/* API connectivity pill */}
            <button
              type="button"
              onClick={() => navigate('/settings')}
              className="hidden items-center gap-2 rounded-lg border border-[#253244] bg-[#111A27] px-3 py-1.5 text-xs text-[#A8B5C7] transition-colors hover:border-[#33465E] hover:text-[#F1F5F9] xl:inline-flex"
              title="View backend, Nmap, and AI diagnostics"
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  systemStatus.backendReachable ? 'bg-[#22C55E]' : 'bg-[#75869B]'
                }`}
              />
              <span>
                {systemStatus.backendReachable ? 'API Connected' : 'API Offline'}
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
                className="relative rounded-lg border border-[#253244] bg-[#111A27] p-2 text-[#A8B5C7] transition-colors hover:border-[#33465E] hover:text-[#F1F5F9]"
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
                <div className="absolute right-0 z-30 mt-2 w-84 rounded-xl border border-[#253244] bg-[#111A27] shadow-2xl">
                  <div className="flex items-center justify-between border-b border-[#1B293A] px-4 py-3">
                    <span className="text-[13px] font-semibold text-[#F1F5F9]">
                      Security Alerts
                    </span>
                    <button
                      type="button"
                      onClick={markAllNotificationsRead}
                      className="text-xs font-medium text-[#14B8A6] hover:text-[#2DD4BF]"
                    >
                      Mark all read
                    </button>
                  </div>
                  <div className="max-h-76 divide-y divide-[#1B293A] overflow-y-auto">
                    {notifications.map((n) => (
                      <button
                        key={n.id}
                        type="button"
                        onClick={() => {
                          markNotificationRead(n.id);
                          setNotifOpen(false);
                          if (n.route) navigate(n.route);
                        }}
                        className={`block w-full px-4 py-3 text-left transition-colors hover:bg-[#162130] ${
                          n.read ? 'opacity-65' : ''
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <SeverityBadge severity={n.severity} compact />
                          <span className="text-[11px] text-[#75869B]">
                            {formatRelativeTime(n.timestamp)}
                          </span>
                        </div>
                        <div className="mt-1.5 text-[13px] font-medium text-[#F1F5F9]">
                          {n.title}
                        </div>
                        <div className="mt-0.5 text-xs text-[#A8B5C7]">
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
                className="flex items-center gap-2 rounded-lg border border-[#253244] bg-[#111A27] px-2.5 py-1.5 text-[13px] text-[#F1F5F9] transition-colors hover:border-[#33465E]"
                aria-label="User menu"
              >
                <User className="h-3.5 w-3.5 text-[#14B8A6]" />
                <span className="hidden sm:inline">Lab Admin</span>
              </button>

              {userMenuOpen && (
                <div className="absolute right-0 z-30 mt-2 w-56 rounded-xl border border-[#253244] bg-[#111A27] p-1.5 shadow-2xl">
                  <div className="border-b border-[#1B293A] px-3 py-2.5">
                    <div className="text-[13px] font-medium text-[#F1F5F9]">
                      SecOps Lab Operator
                    </div>
                    <div className="text-xs text-[#75869B]">
                      Scope: Authorized Lab Only
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setUserMenuOpen(false);
                      navigate('/settings');
                    }}
                    className="mt-1 flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-[13px] text-[#A8B5C7] hover:bg-[#162130] hover:text-[#F1F5F9]"
                  >
                    <Settings className="h-4 w-4" />
                    Platform Settings
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setUserMenuOpen(false);
                      navigate('/reports');
                    }}
                    className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-[13px] text-[#A8B5C7] hover:bg-[#162130] hover:text-[#F1F5F9]"
                  >
                    <FileText className="h-4 w-4" />
                    Export Assessment Report
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Public Demo banner — shown only in public demo builds */}
        {IS_PUBLIC_DEMO && (
          <div className="no-print flex items-center justify-center gap-2 border-b border-[#EAB308]/20 bg-[#EAB308]/8 px-4 py-1.5 text-xs text-[#EAB308]">
            <Sparkles className="h-3 w-3 shrink-0" />
            <span className="font-medium">Public Demo</span>
            <span className="text-[#EAB308]/70">—</span>
            <span>Simulated network intelligence. No backend required. Install locally for live Nmap scanning.</span>
          </div>
        )}

        {/* Compact mobile demo notice (shown only below md where topbar badge is hidden) */}
        {mode === 'demo' && !IS_PUBLIC_DEMO && (
          <div className="no-print flex items-center justify-between gap-2 border-b border-[#1B293A] bg-[#0C121D] px-4 py-1.5 text-xs text-[#EAB308] md:hidden">
            <span>Simulated Demo Dataset Active</span>
            <button
              type="button"
              onClick={() => navigate('/scanner')}
              className="font-medium underline"
            >
              Scan Live →
            </button>
          </div>
        )}

        {/* Active Page Outlet */}
        <main className="print-reset-container flex-1 overflow-y-auto px-4 py-6 lg:px-7">
          <div className="mx-auto max-w-[1600px]">
            <Outlet />
          </div>
        </main>
      </div>

      <CommandPalette />
    </div>
  );
};
