import { create } from 'zustand';
import {
  DEMO_ASSETS,
  DEMO_FINDINGS,
  DEMO_SCANS,
  DEMO_TOPOLOGY_EDGES,
} from '@/data/demoDataset';
import { IS_PUBLIC_DEMO } from '@/config/publicDemo';
import type {
  AnalystMessage,
  AppNotification,
  Asset,
  Finding,
  FindingStatus,
  ScanRecord,
  SystemStatus,
  TopologyEdge,
} from '@/types/security';

export type DataMode = 'demo' | 'live';

interface AppState {
  mode: DataMode;
  sidebarCollapsed: boolean;
  commandPaletteOpen: boolean;
  globalSearch: string;
  compactTables: boolean;

  // Demo & Live datasets
  demoAssets: Asset[];
  demoFindings: Finding[];
  demoScans: ScanRecord[];
  demoEdges: TopologyEdge[];

  liveAssets: Asset[];
  liveFindings: Finding[];
  liveScans: ScanRecord[];
  liveEdges: TopologyEdge[];

  systemStatus: SystemStatus;
  notifications: AppNotification[];
  analystMessages: AnalystMessage[];
  selectedScanContextId: string;

  // Actions
  setMode: (mode: DataMode) => void;
  toggleSidebar: () => void;
  setCommandPaletteOpen: (open: boolean) => void;
  setGlobalSearch: (q: string) => void;
  setCompactTables: (compact: boolean) => void;
  setSelectedScanContextId: (scanId: string) => void;

  updateFindingStatus: (
    findingId: string,
    status: FindingStatus,
    analystNotes?: string | null,
    verificationEvidence?: string | null,
  ) => void;
  setSystemStatus: (partial: Partial<SystemStatus>) => void;
  setLiveData: (payload: {
    assets: Asset[];
    findings: Finding[];
    scans: ScanRecord[];
    edges?: TopologyEdge[];
  }) => void;
  addLiveScanResult: (payload: {
    scan: ScanRecord;
    assets: Asset[];
    findings: Finding[];
  }) => void;
  updateAuthorizedTargets: (targets: string[]) => void;
  markNotificationRead: (id: string) => void;
  markAllNotificationsRead: () => void;
  addAnalystMessage: (msg: AnalystMessage) => void;
  clearAnalystMessages: () => void;
  resetDemoDataset: () => void;
}

const INITIAL_NOTIFICATIONS: AppNotification[] = [
  {
    id: 'notif-1',
    title: 'Critical exposure on db-primary01 (192.168.56.15)',
    description: 'Redis 7.0.15 responding without authentication on TCP 6379.',
    severity: 'critical',
    timestamp: '2026-11-26T14:18:36Z',
    read: false,
    route: '/vulnerabilities',
  },
  {
    id: 'notif-2',
    title: 'Plaintext Docker API detected (192.168.56.21)',
    description: 'Docker Engine socket listening on TCP 2375 without mTLS.',
    severity: 'critical',
    timestamp: '2026-11-26T14:18:36Z',
    read: false,
    route: '/vulnerabilities',
  },
  {
    id: 'notif-3',
    title: 'Scan completed: Full Lab Vulnerability Assessment',
    description: '12 hosts up, 33 open ports, 16 evidence-based findings recorded.',
    severity: 'info',
    timestamp: '2026-11-26T14:18:36Z',
    read: true,
    route: '/history',
  },
];

export const useAppStore = create<AppState>((set) => ({
  mode: IS_PUBLIC_DEMO ? 'demo' : ('demo' as DataMode),
  sidebarCollapsed: false,
  commandPaletteOpen: false,
  globalSearch: '',
  compactTables: false,

  demoAssets: DEMO_ASSETS,
  demoFindings: DEMO_FINDINGS,
  demoScans: DEMO_SCANS,
  demoEdges: DEMO_TOPOLOGY_EDGES,

  liveAssets: [],
  liveFindings: [],
  liveScans: [],
  liveEdges: [],

  systemStatus: {
    backendReachable: false,
    databaseConnected: false,
    databaseType: 'Local JSON Store (Fallback)',
    nmapAvailable: false,
    nmapVersion: null,
    aiAvailable: false,
    aiModel: 'gemini-3.1-flash-lite',
    authorizedTargets: ['127.0.0.1', 'localhost', '192.168.56.0/24', '10.10.0.0/24'],
    environment: 'demo',
  },

  notifications: INITIAL_NOTIFICATIONS,
  analystMessages: [],
  selectedScanContextId: DEMO_SCANS[DEMO_SCANS.length - 1].id,

  setMode: (mode) => {
    // In public demo builds, switching to live is permanently blocked
    if (IS_PUBLIC_DEMO) return;
    set((s) => ({
      mode,
      systemStatus: { ...s.systemStatus, environment: mode },
    }));
  },

  toggleSidebar: () => set((s) => ({ sidebarCollapsed: !s.sidebarCollapsed })),
  setCommandPaletteOpen: (open) => set({ commandPaletteOpen: open }),
  setGlobalSearch: (globalSearch) => set({ globalSearch }),
  setCompactTables: (compactTables) => set({ compactTables }),
  setSelectedScanContextId: (selectedScanContextId) => set({ selectedScanContextId }),

  updateFindingStatus: (findingId, status, analystNotes, verificationEvidence) =>
    set((s) => {
      const nowIso = new Date().toISOString();
      const applyUpdate = (f: Finding): Finding =>
        f.id === findingId
          ? {
              ...f,
              status,
              statusUpdatedAt: nowIso,
              ...(analystNotes !== undefined ? { analystNotes } : {}),
              ...(verificationEvidence !== undefined ? { verificationEvidence } : {}),
            }
          : f;
      if (s.mode === 'demo') {
        return { demoFindings: s.demoFindings.map(applyUpdate) };
      }
      return { liveFindings: s.liveFindings.map(applyUpdate) };
    }),

  setSystemStatus: (partial) =>
    set((s) => ({
      systemStatus: { ...s.systemStatus, ...partial },
    })),

  setLiveData: ({ assets, findings, scans, edges }) =>
    set((s) => ({
      liveAssets: assets,
      liveFindings: findings,
      liveScans: scans,
      liveEdges: edges ?? s.liveEdges,
    })),

  addLiveScanResult: ({ scan, assets, findings }) =>
    set((s) => {
      const existingAssetsMap = new Map(s.liveAssets.map((a) => [a.ip, a]));
      for (const a of assets) {
        existingAssetsMap.set(a.ip, a);
      }
      const mergedAssets = Array.from(existingAssetsMap.values());
      const incomingIds = new Set(findings.map((f) => f.id));
      const otherFindings = s.liveFindings.filter(
        (f) => !incomingIds.has(f.id) && f.scanId !== scan.id,
      );
      const mergedFindings = [...findings, ...otherFindings];
      const otherScans = s.liveScans.filter((sc) => sc.id !== scan.id);
      const mergedScans = [...otherScans, scan];
      return {
        liveAssets: mergedAssets,
        liveFindings: mergedFindings,
        liveScans: mergedScans,
        selectedScanContextId: scan.id,
      };
    }),

  updateAuthorizedTargets: (targets) =>
    set((s) => ({
      systemStatus: { ...s.systemStatus, authorizedTargets: targets },
    })),

  markNotificationRead: (id) =>
    set((s) => ({
      notifications: s.notifications.map((n) =>
        n.id === id ? { ...n, read: true } : n,
      ),
    })),

  markAllNotificationsRead: () =>
    set((s) => ({
      notifications: s.notifications.map((n) => ({ ...n, read: true })),
    })),

  addAnalystMessage: (msg) =>
    set((s) => ({
      analystMessages: [...s.analystMessages, msg],
    })),

  clearAnalystMessages: () => set({ analystMessages: [] }),

  resetDemoDataset: () =>
    set({
      demoAssets: DEMO_ASSETS,
      demoFindings: DEMO_FINDINGS,
      demoScans: DEMO_SCANS,
      demoEdges: DEMO_TOPOLOGY_EDGES,
      notifications: INITIAL_NOTIFICATIONS,
    }),
}));

export function useActiveDataset() {
  const mode = useAppStore((s) => s.mode);
  const demoAssets = useAppStore((s) => s.demoAssets);
  const demoFindings = useAppStore((s) => s.demoFindings);
  const demoScans = useAppStore((s) => s.demoScans);
  const demoEdges = useAppStore((s) => s.demoEdges);

  const liveAssets = useAppStore((s) => s.liveAssets);
  const liveFindings = useAppStore((s) => s.liveFindings);
  const liveScans = useAppStore((s) => s.liveScans);
  const liveEdges = useAppStore((s) => s.liveEdges);

  if (mode === 'demo') {
    return {
      isDemo: true,
      assets: demoAssets,
      findings: demoFindings,
      scans: demoScans,
      edges: demoEdges,
    };
  }
  return {
    isDemo: false,
    assets: liveAssets,
    findings: liveFindings,
    scans: liveScans,
    edges: liveEdges,
  };
}
