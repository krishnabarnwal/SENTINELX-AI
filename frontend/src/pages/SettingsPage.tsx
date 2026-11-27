import React, { useState } from 'react';
import {
  Bot,
  CheckCircle2,
  Database,
  Plus,
  RotateCcw,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';
import { useAppStore } from '@/store/useAppStore';
import { apiClient, ApiError } from '@/api/client';

export const SettingsPage: React.FC = () => {
  const mode = useAppStore((s) => s.mode);
  const setMode = useAppStore((s) => s.setMode);
  const compactTables = useAppStore((s) => s.compactTables);
  const setCompactTables = useAppStore((s) => s.setCompactTables);
  const systemStatus = useAppStore((s) => s.systemStatus);
  const updateAuthorizedTargets = useAppStore((s) => s.updateAuthorizedTargets);
  const resetDemoDataset = useAppStore((s) => s.resetDemoDataset);

  const [newTarget, setNewTarget] = useState('');
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const handleAddTarget = async () => {
    const trimmed = newTarget.trim();
    if (!trimmed) return;
    if (systemStatus.authorizedTargets.includes(trimmed)) return;
    const next = [...systemStatus.authorizedTargets, trimmed];
    updateAuthorizedTargets(next);
    setNewTarget('');
    if (systemStatus.backendReachable) {
      try {
        const res = await apiClient.updateAuthorizedTargets(next);
        updateAuthorizedTargets(res.authorizedTargets);
        setStatusMessage('Allowlist saved to backend.');
      } catch (err) {
        if (err instanceof ApiError) setStatusMessage(err.detail);
      }
    } else {
      setStatusMessage('Allowlist updated locally (backend offline).');
    }
  };

  const handleRemoveTarget = async (t: string) => {
    const next = systemStatus.authorizedTargets.filter((item) => item !== t);
    updateAuthorizedTargets(next);
    if (systemStatus.backendReachable) {
      try {
        const res = await apiClient.updateAuthorizedTargets(next);
        updateAuthorizedTargets(res.authorizedTargets);
      } catch {
        // ignore
      }
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-[#F1F5F9]">
          Platform Settings &amp; System Diagnostics
        </h1>
        <p className="text-xs text-[#94A3B8]">
          Manage authorized lab scope, data mode preferences, and verify scanner, database, and Gemini AI status.
        </p>
      </div>

      {/* System Component Status Cards */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
        <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-4">
          <div className="flex items-center justify-between text-xs text-[#94A3B8]">
            <span>FastAPI Backend</span>
            <CheckCircle2
              className={`h-4 w-4 ${
                systemStatus.backendReachable ? 'text-[#22C55E]' : 'text-[#EAB308]'
              }`}
            />
          </div>
          <div className="mt-2 text-sm font-semibold text-[#F1F5F9]">
            {systemStatus.backendReachable ? 'Connected' : 'Offline (Demo Safe)'}
          </div>
          <div className="font-mono-tech mt-1 text-[11px] text-[#94A3B8]">
            127.0.0.1:8000
          </div>
        </div>

        <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-4">
          <div className="flex items-center justify-between text-xs text-[#94A3B8]">
            <span>Nmap Engine</span>
            <Terminal
              className={`h-4 w-4 ${
                systemStatus.nmapAvailable ? 'text-[#22C55E]' : 'text-[#EAB308]'
              }`}
            />
          </div>
          <div className="mt-2 text-sm font-semibold text-[#F1F5F9]">
            {systemStatus.nmapAvailable ? 'Installed & Ready' : 'Not Detected'}
          </div>
          <div className="font-mono-tech mt-1 text-[11px] text-[#94A3B8]">
            {systemStatus.nmapVersion ?? 'XML import available'}
          </div>
        </div>

        <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-4">
          <div className="flex items-center justify-between text-xs text-[#94A3B8]">
            <span>Persistence Store</span>
            <Database
              className={`h-4 w-4 ${
                systemStatus.databaseConnected ? 'text-[#22C55E]' : 'text-[#3B82F6]'
              }`}
            />
          </div>
          <div className="mt-2 text-sm font-semibold text-[#F1F5F9]">
            {systemStatus.databaseConnected ? 'MongoDB Connected' : 'Local Store'}
          </div>
          <div className="mt-1 truncate text-[11px] text-[#94A3B8]">
            {systemStatus.databaseType}
          </div>
        </div>

        <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-4">
          <div className="flex items-center justify-between text-xs text-[#94A3B8]">
            <span>Gemini AI Analyst</span>
            <Bot
              className={`h-4 w-4 ${
                systemStatus.aiAvailable ? 'text-[#14B8A6]' : 'text-[#EAB308]'
              }`}
            />
          </div>
          <div className="mt-2 text-sm font-semibold text-[#F1F5F9]">
            {systemStatus.aiAvailable ? 'API Configured' : 'Fallback Mode'}
          </div>
          <div className="font-mono-tech mt-1 text-[11px] text-[#94A3B8]">
            Model: {systemStatus.aiModel} (Key hidden)
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Authorized Lab Scope Allowlist */}
        <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-5 lg:col-span-7">
          <div className="mb-3 flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-[#14B8A6]" />
            <h2 className="text-sm font-semibold text-[#F1F5F9]">
              Authorized Lab Target Allowlist
            </h2>
          </div>
          <p className="mb-3 text-xs text-[#94A3B8]">
            Only private/loopback IPs, lab hostnames, or CIDRs listed below can be scanned. Public internet targets are rejected by backend security controls.
          </p>

          <div className="flex gap-2">
            <input
              type="text"
              value={newTarget}
              onChange={(e) => setNewTarget(e.target.value)}
              placeholder="e.g., 192.168.56.0/24 or 127.0.0.1"
              className="font-mono-tech flex-1 rounded-md border border-[#202C3C] bg-[#0B101A] px-3 py-2 text-xs text-[#F1F5F9] focus:border-[#14B8A6] focus:outline-none"
            />
            <button
              type="button"
              onClick={handleAddTarget}
              className="inline-flex items-center gap-1 rounded-md bg-[#14B8A6] px-3 py-2 text-xs font-semibold text-[#080C14] hover:bg-[#2DD4BF]"
            >
              <Plus className="h-3.5 w-3.5" />
              Add Scope
            </button>
          </div>

          {statusMessage && (
            <div className="mt-2 text-[11px] text-[#14B8A6]">{statusMessage}</div>
          )}

          <div className="mt-3 space-y-1.5">
            {systemStatus.authorizedTargets.map((t) => (
              <div
                key={t}
                className="flex items-center justify-between rounded border border-[#202C3C] bg-[#0B101A] px-3 py-2 text-xs"
              >
                <span className="font-mono-tech text-[#F1F5F9]">{t}</span>
                <button
                  type="button"
                  onClick={() => handleRemoveTarget(t)}
                  className="text-[#94A3B8] hover:text-[#EF4444]"
                  aria-label={`Remove ${t}`}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>

        {/* Appearance & Demo Controls */}
        <div className="space-y-4 rounded-lg border border-[#202C3C] bg-[#101722] p-5 lg:col-span-5">
          <h2 className="text-sm font-semibold text-[#F1F5F9]">
            Workspace &amp; Demonstration Controls
          </h2>

          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between rounded border border-[#202C3C] bg-[#0B101A] p-3">
              <div>
                <div className="font-medium text-[#F1F5F9]">Active Data Mode</div>
                <div className="text-[11px] text-[#94A3B8]">
                  Switch between seeded lab demo or live scan telemetry
                </div>
              </div>
              <select
                value={mode}
                onChange={(e) => setMode(e.target.value as 'demo' | 'live')}
                className="rounded border border-[#202C3C] bg-[#101722] px-2 py-1 text-xs text-[#F1F5F9]"
              >
                <option value="demo">Demo</option>
                <option value="live">Live</option>
              </select>
            </div>

            <label className="flex cursor-pointer items-center justify-between rounded border border-[#202C3C] bg-[#0B101A] p-3">
              <div>
                <div className="font-medium text-[#F1F5F9]">Compact Table Density</div>
                <div className="text-[11px] text-[#94A3B8]">
                  Tighter row spacing in Asset Inventory &amp; tables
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
                setStatusMessage('Demo dataset restored to initial baseline.');
              }}
              className="inline-flex w-full items-center justify-center gap-2 rounded-md border border-[#202C3C] bg-[#151E2B] px-3 py-2 text-xs font-medium text-[#F1F5F9] hover:border-[#2E3E54]"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset Demo Dataset
            </button>
          </div>

          <div className="border-t border-[#202C3C] pt-3 text-[11px] text-[#94A3B8]">
            <div className="font-semibold text-[#F1F5F9]">SentinelX AI v1.0.0</div>
            <div>Discover. Analyze. Prioritize. Protect.</div>
            <div className="mt-1">
              Academic Cybersecurity Platform · Localhost-bound Nmap &amp; Gemini Integration
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
