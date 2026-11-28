import React, { useState } from 'react';
import {
  Activity,
  Bot,
  CheckCircle2,
  Database,
  Globe,
  Loader2,
  Plus,
  RotateCcw,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { apiClient, ApiError } from '@/api/client';
import { IS_PUBLIC_DEMO } from '@/config/publicDemo';

type DiagResult = {
  fastapi: { status: string; detail: string };
  nmap: { status: string; detail: string };
  mongodb: { status: string; detail: string };
  gemini: { status: string; detail: string; model?: string };
  nvd: { status: string; detail: string };
};

const DIAG_BADGE: Record<string, { label: string; cls: string }> = {
  operational: { label: 'Operational', cls: 'bg-[#22C55E]/15 text-[#22C55E] border-[#22C55E]/30' },
  configured_unverified: { label: 'Configured (Unverified)', cls: 'bg-[#60A5FA]/15 text-[#60A5FA] border-[#60A5FA]/30' },
  degraded: { label: 'Degraded / Fallback', cls: 'bg-[#EAB308]/15 text-[#EAB308] border-[#EAB308]/30' },
  model_not_found: { label: 'Model Unavailable (404)', cls: 'bg-[#F97316]/15 text-[#F97316] border-[#F97316]/30' },
  auth_error: { label: 'Auth Failed (401)', cls: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/30' },
  permission_denied: { label: 'Permission Denied (403)', cls: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/30' },
  rate_limited: { label: 'Rate Limited (429)', cls: 'bg-[#F97316]/15 text-[#F97316] border-[#F97316]/30' },
  timeout: { label: 'Timeout (504)', cls: 'bg-[#EAB308]/15 text-[#EAB308] border-[#EAB308]/30' },
  network_error: { label: 'Network Error', cls: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/30' },
  unavailable: { label: 'Unavailable', cls: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/30' },
  not_configured: { label: 'Not Configured', cls: 'bg-[#94A3B8]/15 text-[#94A3B8] border-[#94A3B8]/30' },
};

export const SettingsPage: React.FC = () => {
  const mode = useAppStore((s) => s.mode);
  const setMode = useAppStore((s) => s.setMode);
  const compactTables = useAppStore((s) => s.compactTables);
  const setCompactTables = useAppStore((s) => s.setCompactTables);
  const systemStatus = useAppStore((s) => s.systemStatus);
  const updateAuthorizedTargets = useAppStore((s) => s.updateAuthorizedTargets);
  const resetDemoDataset = useAppStore((s) => s.resetDemoDataset);

  const [newTarget, setNewTarget] = useState('');
  const [statusMessage, setStatusMessage] = useState<{ text: string; isError?: boolean } | null>(null);
  const [diag, setDiag] = useState<DiagResult | null>(null);
  const [verifying, setVerifying] = useState(false);

  const handleVerifyIntegrations = async () => {
    setVerifying(true);
    try {
      const res = await apiClient.verifyDiagnostics();
      setDiag(res);
      setStatusMessage({ text: 'Live integration verification completed.' });
    } catch {
      setStatusMessage({ text: 'Backend unreachable — cannot run live integration checks.', isError: true });
    } finally {
      setVerifying(false);
    }
  };

  const handleAddTarget = async () => {
    const trimmed = newTarget.trim();
    if (!trimmed) return;
    if (systemStatus.authorizedTargets.includes(trimmed)) {
      setStatusMessage({ text: 'Target is already in the allowlist.', isError: true });
      return;
    }
    const next = [...systemStatus.authorizedTargets, trimmed];
    if (systemStatus.backendReachable) {
      try {
        const res = await apiClient.updateAuthorizedTargets(next);
        updateAuthorizedTargets(res.authorizedTargets);
        setNewTarget('');
        setStatusMessage({ text: 'Allowlist validated and saved to backend.' });
      } catch (err) {
        if (err instanceof ApiError) {
          setStatusMessage({ text: err.detail, isError: true });
        }
      }
    } else {
      updateAuthorizedTargets(next);
      setNewTarget('');
      setStatusMessage({ text: 'Allowlist updated locally (backend offline).' });
    }
  };

  const handleRemoveTarget = async (t: string) => {
    if (systemStatus.authorizedTargets.length <= 1) {
      setStatusMessage({ text: 'At least one authorized target must remain configured.', isError: true });
      return;
    }
    const next = systemStatus.authorizedTargets.filter((item) => item !== t);
    updateAuthorizedTargets(next);
    if (systemStatus.backendReachable) {
      try {
        const res = await apiClient.updateAuthorizedTargets(next);
        updateAuthorizedTargets(res.authorizedTargets);
        setStatusMessage({ text: `Removed ${t} from allowlist.` });
      } catch (err) {
        if (err instanceof ApiError) {
          setStatusMessage({ text: err.detail, isError: true });
        }
      }
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-[26px] font-semibold tracking-tight text-[#F1F5F9] sm:text-[28px]">
            Platform Settings &amp; System Diagnostics
          </h1>
          <p className="mt-1 text-sm text-[#A8B5C7]">
            Inspect live integration diagnostics, manage the authorized lab scope allowlist, and configure workspace preferences.
          </p>
        </div>

        <button
          type="button"
          disabled={verifying || !systemStatus.backendReachable}
          onClick={handleVerifyIntegrations}
          className="inline-flex items-center gap-2 rounded-lg border border-[#253244] bg-[#111A27] px-4 py-2 text-[13px] font-medium text-[#F1F5F9] transition-colors hover:border-[#14B8A6]/50 hover:bg-[#162130] disabled:cursor-not-allowed disabled:opacity-45"
        >
          {verifying ? (
            <Loader2 className="h-4 w-4 animate-spin text-[#14B8A6]" />
          ) : (
            <Activity className="h-4 w-4 text-[#14B8A6]" />
          )}
          Verify Live Integrations
        </button>
      </div>

      {/* System Component Status Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <div className="rounded-xl border border-[#253244] bg-[#111A27] p-5">
          <div className="flex items-center justify-between text-xs font-medium text-[#A8B5C7]">
            <span>FastAPI Backend</span>
            <CheckCircle2
              className={`h-4 w-4 ${
                systemStatus.backendReachable ? 'text-[#22C55E]' : 'text-[#EAB308]'
              }`}
            />
          </div>
          <div className="mt-2.5 text-base font-semibold text-[#F1F5F9]">
            {systemStatus.backendReachable ? 'Operational' : 'Unavailable'}
          </div>
          <div className="font-mono-tech mt-1 text-xs text-[#75869B]">
            127.0.0.1:8000
          </div>
        </div>

        <div className="rounded-xl border border-[#253244] bg-[#111A27] p-5">
          <div className="flex items-center justify-between text-xs font-medium text-[#A8B5C7]">
            <span>Nmap Engine</span>
            <Terminal
              className={`h-4 w-4 ${
                systemStatus.nmapAvailable ? 'text-[#22C55E]' : 'text-[#EAB308]'
              }`}
            />
          </div>
          <div className="mt-2.5 text-base font-semibold text-[#F1F5F9]">
            {systemStatus.nmapAvailable ? 'Operational' : 'Unavailable'}
          </div>
          <div className="font-mono-tech mt-1 truncate text-xs text-[#75869B]">
            {systemStatus.nmapVersion ?? 'XML import available'}
          </div>
        </div>

        <div className="rounded-xl border border-[#253244] bg-[#111A27] p-5">
          <div className="flex items-center justify-between text-xs font-medium text-[#A8B5C7]">
            <span>Persistence Store</span>
            <Database
              className={`h-4 w-4 ${
                systemStatus.databaseConnected ? 'text-[#22C55E]' : 'text-[#60A5FA]'
              }`}
            />
          </div>
          <div className="mt-2.5 text-base font-semibold text-[#F1F5F9]">
            {systemStatus.databaseConnected ? 'Operational' : 'Local Fallback'}
          </div>
          <div className="mt-1 truncate text-xs text-[#75869B]">
            {systemStatus.databaseType}
          </div>
        </div>

        <div className="rounded-xl border border-[#253244] bg-[#111A27] p-5">
          <div className="flex items-center justify-between text-xs font-medium text-[#A8B5C7]">
            <span>Gemini AI Analyst</span>
            <Bot
              className={`h-4 w-4 ${
                systemStatus.aiAvailable ? 'text-[#14B8A6]' : 'text-[#EAB308]'
              }`}
            />
          </div>
          <div className="mt-2.5 flex items-center gap-2">
            {diag ? (
              <span
                className={`rounded border px-2 py-0.5 text-[11px] font-semibold ${
                  (DIAG_BADGE[diag.gemini.status] ?? DIAG_BADGE.degraded).cls
                }`}
              >
                {(DIAG_BADGE[diag.gemini.status] ?? DIAG_BADGE.degraded).label}
              </span>
            ) : (
              <span className="text-base font-semibold text-[#F1F5F9]">
                {systemStatus.aiAvailable ? 'Configured (Unverified)' : 'Not Configured'}
              </span>
            )}
          </div>
          <div className="mt-1.5 truncate text-xs text-[#75869B]">
            {diag ? diag.gemini.detail : `Model: ${systemStatus.aiModel}`}
          </div>
        </div>

        <div className="rounded-xl border border-[#253244] bg-[#111A27] p-5">
          <div className="flex items-center justify-between text-xs font-medium text-[#A8B5C7]">
            <span>NIST NVD Advisory</span>
            <Globe className="h-4 w-4 text-[#60A5FA]" />
          </div>
          <div className="mt-2.5 flex items-center gap-2">
            {diag ? (
              <span
                className={`rounded border px-2 py-0.5 text-[11px] font-semibold ${
                  (DIAG_BADGE[diag.nvd.status] ?? DIAG_BADGE.unavailable).cls
                }`}
              >
                {(DIAG_BADGE[diag.nvd.status] ?? DIAG_BADGE.unavailable).label}
              </span>
            ) : (
              <span className="text-base font-semibold text-[#F1F5F9]">
                Click Verify
              </span>
            )}
          </div>
          <div className="mt-1.5 truncate text-xs text-[#75869B]">
            {diag ? diag.nvd.detail : 'Cached in MongoDB / JSON'}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Authorized Lab Scope Allowlist */}
        <div className="rounded-xl border border-[#253244] bg-[#111A27] p-6 lg:col-span-7">
          <div className="mb-3 flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-[#14B8A6]" />
            <h2 className="text-base font-semibold text-[#F1F5F9]">
              Authorized Lab Target Allowlist
            </h2>
          </div>
          <p className="mb-4 text-[13px] leading-relaxed text-[#A8B5C7]">
            Only private/loopback IPs, lab hostnames, or CIDRs listed below can be scanned. Public internet targets and overly broad CIDRs are rejected server-side.
          </p>

          <div className="flex flex-wrap gap-2.5">
            <input
              type="text"
              value={newTarget}
              onChange={(e) => setNewTarget(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleAddTarget()}
              placeholder="e.g., 192.168.56.0/24 or 127.0.0.1"
              className="font-mono-tech min-w-[220px] flex-1 rounded-lg border border-[#253244] bg-[#0C121D] px-3.5 py-2.5 text-[13px] text-[#F1F5F9] focus:border-[#14B8A6] focus:outline-none"
            />
            <button
              type="button"
              onClick={handleAddTarget}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#14B8A6] px-4 py-2.5 text-[13px] font-semibold text-[#080D16] transition-colors hover:bg-[#2DD4BF]"
            >
              <Plus className="h-4 w-4" />
              Add Scope
            </button>
          </div>

          {statusMessage && (
            <div
              className={`mt-2.5 text-xs font-medium ${
                statusMessage.isError ? 'text-[#EF4444]' : 'text-[#14B8A6]'
              }`}
            >
              {statusMessage.text}
            </div>
          )}

          <div className="mt-4 space-y-2">
            {systemStatus.authorizedTargets.map((t) => (
              <div
                key={t}
                className="flex items-center justify-between rounded-lg border border-[#1B293A] bg-[#0C121D] px-3.5 py-2.5 text-[13px]"
              >
                <span className="font-mono-tech text-[#F1F5F9]">{t}</span>
                <button
                  type="button"
                  onClick={() => handleRemoveTarget(t)}
                  className="rounded p-1 text-[#75869B] transition-colors hover:bg-[#162130] hover:text-[#EF4444]"
                  aria-label={`Remove ${t}`}
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            ))}
          </div>
        </div>

        {/* Appearance & Demo Controls */}
        <div className="space-y-4 rounded-xl border border-[#253244] bg-[#111A27] p-6 lg:col-span-5">
          <h2 className="text-base font-semibold text-[#F1F5F9]">
            Workspace &amp; Interface Preferences
          </h2>

          <div className="space-y-3 text-[13px]">
            <div className="flex items-center justify-between gap-3 rounded-xl border border-[#1B293A] bg-[#0C121D] p-3.5">
              <div>
                <div className="font-medium text-[#F1F5F9]">Active Data Mode</div>
                <div className="text-xs text-[#A8B5C7]">
                  {IS_PUBLIC_DEMO
                    ? 'Public demo — fixed to Demo mode'
                    : 'Switch between seeded demo or live scan telemetry'}
                </div>
              </div>
              {IS_PUBLIC_DEMO ? (
                <span className="rounded-lg border border-[#EAB308]/30 bg-[#EAB308]/10 px-3 py-1.5 text-xs font-medium text-[#EAB308]">
                  Demo
                </span>
              ) : (
                <select
                  value={mode}
                  onChange={(e) => setMode(e.target.value as 'demo' | 'live')}
                  className="rounded-lg border border-[#253244] bg-[#111A27] px-3 py-1.5 text-xs font-medium text-[#F1F5F9]"
                >
                  <option value="demo">Demo</option>
                  <option value="live">Live</option>
                </select>
              )}
            </div>

            <label className="flex cursor-pointer items-center justify-between gap-3 rounded-xl border border-[#1B293A] bg-[#0C121D] p-3.5">
              <div>
                <div className="font-medium text-[#F1F5F9]">Compact Table Density</div>
                <div className="text-xs text-[#A8B5C7]">
                  Tighter row spacing in Asset Inventory tables
                </div>
              </div>
              <input
                type="checkbox"
                checked={compactTables}
                onChange={(e) => setCompactTables(e.target.checked)}
                className="h-4 w-4 accent-[#14B8A6]"
              />
            </label>

            <button
              type="button"
              onClick={() => {
                resetDemoDataset();
                setStatusMessage({ text: 'Demo dataset restored to initial baseline.' });
              }}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-[#253244] bg-[#162130] px-4 py-2.5 text-[13px] font-medium text-[#F1F5F9] transition-colors hover:border-[#33465E]"
            >
              <RotateCcw className="h-4 w-4" />
              Reset Demo Dataset
            </button>
          </div>

          <div className="border-t border-[#1B293A] pt-4 text-xs text-[#A8B5C7]">
            <div className="text-sm font-semibold text-[#F1F5F9]">SentinelX AI</div>
            <div className="text-[#14B8A6]">Discover. Analyze. Prioritize. Protect.</div>
            <div className="mt-1.5 text-[#75869B]">
              Authorized Network Security &amp; Vulnerability Intelligence Platform · Localhost-bound Nmap &amp; Gemini Integration
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
