import React, { Suspense, useEffect } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AppShell } from '@/components/layout/AppShell';
import { OverviewPage } from '@/pages/OverviewPage';
import { ScannerPage } from '@/pages/ScannerPage';
import { AssetsPage } from '@/pages/AssetsPage';
import { apiClient } from '@/api/client';
import { useAppStore } from '@/store/useAppStore';

// Heavy pages — lazy-loaded on first navigation
const TopologyPage = React.lazy(() =>
  import('@/pages/TopologyPage').then((m) => ({ default: m.TopologyPage }))
);
const AnalystPage = React.lazy(() =>
  import('@/pages/AnalystPage').then((m) => ({ default: m.AnalystPage }))
);
const VulnerabilitiesPage = React.lazy(() =>
  import('@/pages/VulnerabilitiesPage').then((m) => ({ default: m.VulnerabilitiesPage }))
);
const HistoryPage = React.lazy(() =>
  import('@/pages/HistoryPage').then((m) => ({ default: m.HistoryPage }))
);
const ReportsPage = React.lazy(() =>
  import('@/pages/ReportsPage').then((m) => ({ default: m.ReportsPage }))
);
const SettingsPage = React.lazy(() =>
  import('@/pages/SettingsPage').then((m) => ({ default: m.SettingsPage }))
);

function PageFallback() {
  return (
    <div className="flex h-full items-center justify-center text-slate-500 text-sm">
      Loading…
    </div>
  );
}

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

const BackendBootstrap: React.FC = () => {
  const mode = useAppStore((s) => s.mode);
  const setSystemStatus = useAppStore((s) => s.setSystemStatus);
  const setLiveData = useAppStore((s) => s.setLiveData);

  useEffect(() => {
    let cancelled = false;
    async function sync() {
      try {
        const health = await apiClient.getHealth();
        if (cancelled) return;
        setSystemStatus(apiClient.toSystemStatus(health, mode));
        const live = await apiClient.getLiveSnapshot();
        if (cancelled) return;
        if (live.scans.length > 0 || live.assets.length > 0) {
          setLiveData(live);
        }
      } catch {
        if (!cancelled) {
          setSystemStatus({ backendReachable: false });
        }
      }
    }
    sync();
    return () => {
      cancelled = true;
    };
  }, [mode, setLiveData, setSystemStatus]);

  return null;
};

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <BackendBootstrap />
        <Routes>
          <Route element={<AppShell />}>
            <Route path="/" element={<OverviewPage />} />
            <Route path="/scanner" element={<ScannerPage />} />
            <Route path="/assets" element={<AssetsPage />} />
            <Route path="/topology" element={<Suspense fallback={<PageFallback />}><TopologyPage /></Suspense>} />
            <Route path="/vulnerabilities" element={<Suspense fallback={<PageFallback />}><VulnerabilitiesPage /></Suspense>} />
            <Route path="/analyst" element={<Suspense fallback={<PageFallback />}><AnalystPage /></Suspense>} />
            <Route path="/history" element={<Suspense fallback={<PageFallback />}><HistoryPage /></Suspense>} />
            <Route path="/reports" element={<Suspense fallback={<PageFallback />}><ReportsPage /></Suspense>} />
            <Route path="/settings" element={<Suspense fallback={<PageFallback />}><SettingsPage /></Suspense>} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </QueryClientProvider>
  );
}

export default App;
