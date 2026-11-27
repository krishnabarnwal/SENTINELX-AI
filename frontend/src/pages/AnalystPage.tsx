import React, { useMemo, useState } from 'react';
import Markdown from 'react-markdown';
import {
  AlertCircle,
  Bot,
  Loader2,
  Send,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { useActiveDataset, useAppStore } from '@/store/useAppStore';
import { apiClient } from '@/api/client';
import { deriveDashboardMetrics, SEVERITY_ORDER } from '@/lib/metrics';
import type { AnalystMessage } from '@/types/security';

const SUGGESTED_QUESTIONS = [
  'What are the most important security risks in my lab?',
  'Explain this scan result.',
  'Which services should I review first?',
  'How can I improve the security posture?',
  'Generate an executive security summary.',
  'What changed since the previous scan?',
];

function buildLocalDeterministicAnswer(
  question: string,
  assets: ReturnType<typeof useActiveDataset>['assets'],
  findings: ReturnType<typeof useActiveDataset>['findings'],
  scans: ReturnType<typeof useActiveDataset>['scans'],
): string {
  const metrics = deriveDashboardMetrics(assets, findings, scans);
  const q = question.toLowerCase();
  const topFindings = [...findings]
    .filter((f) => f.status === 'open')
    .sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity])
    .slice(0, 5);

  if (q.includes('changed') || q.includes('previous')) {
    return [
      '### Scan-over-Scan Change Summary (Deterministic Analysis)',
      '',
      '**Observed Metrics:**',
      `- Active posture score: **${metrics.postureScore}/100** (${metrics.deltas.postureDelta >= 0 ? '+' : ''}${metrics.deltas.postureDelta} pts vs previous completed scan)`,
      `- Discovered assets: **${metrics.totalAssets}** (${metrics.deltas.assetsDelta >= 0 ? '+' : ''}${metrics.deltas.assetsDelta} delta)`,
      `- Open ports: **${metrics.totalOpenPorts}** (${metrics.deltas.portsDelta >= 0 ? '+' : ''}${metrics.deltas.portsDelta} delta)`,
      `- Critical + High risks: **${metrics.criticalCount + metrics.highCount}** (${metrics.deltas.criticalHighDelta >= 0 ? '+' : ''}${metrics.deltas.criticalHighDelta} delta)`,
      '',
      '**Assumptions & Limitations:** Deltas reflect hosts responsive during each scan window; firewall rules or sleeping VMs may alter host counts.',
      '',
      '**Recommendation:** Review Scan History comparison view for host-by-host port additions or removals.',
    ].join('\n');
  }

  if (q.includes('executive') || q.includes('summary')) {
    return [
      '### Executive Security Summary (Deterministic Analysis)',
      '',
      `**Scope:** ${metrics.totalAssets} discovered lab assets with ${metrics.totalOpenPorts} open TCP/UDP ports. Current Security Posture Score: **${metrics.postureScore}/100**.`,
      '',
      '**Key Observations:**',
      `- **${metrics.criticalCount} Critical** and **${metrics.highCount} High** findings remain open.`,
      ...topFindings
        .slice(0, 3)
        .map(
          (f) =>
            `- \`${f.assetIp}${f.port ? `:${f.port}` : ''}\` — **${f.title}** (${f.classification.replace('_', ' ')})`,
        ),
      '',
      '**Prioritized Remediation Plan:**',
      ...topFindings
        .slice(0, 3)
        .map((f, i) => `${i + 1}. **${f.assetIp}** — ${f.remediation}`),
    ].join('\n');
  }

  return [
    '### Security Analyst Assessment (Deterministic Local Mode)',
    '',
    '**Confirmed Scan Observations:**',
    ...topFindings.map(
      (f) =>
        `- **[${f.severity.toUpperCase()}]** \`${f.assetIp}${f.port ? `:${f.port}` : ''}\` — ${f.title}. *Evidence:* ${f.evidence}`,
    ),
    '',
    '**Analytical Distinction:** Open ports and service banners indicate exposure or configuration risk; they are not treated as verified exploits without independent validation.',
    '',
    '**Recommended Next Actions:**',
    ...topFindings
      .slice(0, 4)
      .map((f, idx) => `${idx + 1}. **P${f.remediationPriority}** (${f.assetIp}): ${f.remediation}`),
  ].join('\n');
}

export const AnalystPage: React.FC = () => {
  const { assets, findings, scans } = useActiveDataset();
  const systemStatus = useAppStore((s) => s.systemStatus);
  const analystMessages = useAppStore((s) => s.analystMessages);
  const addAnalystMessage = useAppStore((s) => s.addAnalystMessage);
  const clearAnalystMessages = useAppStore((s) => s.clearAnalystMessages);
  const selectedScanContextId = useAppStore((s) => s.selectedScanContextId);
  const setSelectedScanContextId = useAppStore((s) => s.setSelectedScanContextId);

  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);

  const activeScan = useMemo(
    () => scans.find((s) => s.id === selectedScanContextId) ?? scans[scans.length - 1] ?? null,
    [scans, selectedScanContextId],
  );

  const submitQuestion = async (questionText: string) => {
    const trimmed = questionText.trim();
    if (!trimmed || loading) return;

    const userMsg: AnalystMessage = {
      id: `msg-${Date.now()}-u`,
      role: 'user',
      content: trimmed,
      timestamp: new Date().toISOString(),
      scanContextId: activeScan?.id,
    };
    addAnalystMessage(userMsg);
    setInput('');
    setLoading(true);

    try {
      const res = await apiClient.askAnalyst({
        question: trimmed,
        scanId: activeScan?.id,
        assets,
        findings,
        scans,
      });
      addAnalystMessage({
        id: `msg-${Date.now()}-a`,
        role: 'assistant',
        content: res.answer,
        timestamp: new Date().toISOString(),
        mode: res.mode,
        referencedAssetIds: res.referencedAssetIds,
        referencedFindingIds: res.referencedFindingIds,
        scanContextId: activeScan?.id,
      });
    } catch {
      const fallback = buildLocalDeterministicAnswer(
        trimmed,
        assets,
        findings,
        scans,
      );
      addAnalystMessage({
        id: `msg-${Date.now()}-a`,
        role: 'assistant',
        content: fallback,
        timestamp: new Date().toISOString(),
        mode: 'deterministic_fallback',
        scanContextId: activeScan?.id,
      });
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex h-[calc(100vh-145px)] min-h-[540px] flex-col gap-4">
      {/* Header & Scan Context */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#202C3C] bg-[#101722] px-4 py-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-md border border-[#14B8A6]/30 bg-[#14B8A6]/10 text-[#14B8A6]">
            <Bot className="h-4 w-4" />
          </div>
          <div>
            <h1 className="text-sm font-semibold text-[#F1F5F9]">
              AI Security Analyst
            </h1>
            <p className="text-[11px] text-[#94A3B8]">
              {systemStatus.aiAvailable
                ? `Gemini (${systemStatus.aiModel}) · Grounded in sanitized scan telemetry`
                : 'Deterministic Analyst Fallback · Set GEMINI_API_KEY in backend .env for Gemini'}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={activeScan?.id ?? ''}
            onChange={(e) => setSelectedScanContextId(e.target.value)}
            className="rounded-md border border-[#202C3C] bg-[#0B101A] px-2.5 py-1.5 text-xs text-[#F1F5F9] focus:outline-none"
            aria-label="Select scan context"
          >
            {scans.length === 0 ? (
              <option value="">No scan context available</option>
            ) : (
              scans.map((s) => (
                <option key={s.id} value={s.id}>
                  Context: {s.name} ({s.target})
                </option>
              ))
            )}
          </select>

          {analystMessages.length > 0 && (
            <button
              type="button"
              onClick={clearAnalystMessages}
              className="inline-flex items-center gap-1 rounded-md border border-[#202C3C] bg-[#151E2B] px-2.5 py-1.5 text-xs text-[#94A3B8] hover:text-[#F1F5F9]"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear
            </button>
          )}
        </div>
      </div>

      {/* Main Split: Prompts Sidebar (4 cols) + Chat Thread (8 cols) */}
      <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Suggested Prompts & Guardrails */}
        <div className="flex flex-col justify-between gap-4 rounded-lg border border-[#202C3C] bg-[#101722] p-4 lg:col-span-4">
          <div>
            <div className="mb-2.5 flex items-center gap-1.5 text-xs font-semibold text-[#F1F5F9]">
              <Sparkles className="h-3.5 w-3.5 text-[#14B8A6]" />
              Suggested Analyst Queries
            </div>
            <div className="space-y-1.5">
              {SUGGESTED_QUESTIONS.map((q) => (
                <button
                  key={q}
                  type="button"
                  disabled={loading}
                  onClick={() => submitQuestion(q)}
                  className="w-full rounded-md border border-[#202C3C] bg-[#0B101A] px-3 py-2 text-left text-xs text-[#94A3B8] transition-colors hover:border-[#14B8A6]/40 hover:text-[#F1F5F9] disabled:opacity-50"
                >
                  {q}
                </button>
              ))}
            </div>
          </div>

          <div className="rounded-md border border-[#202C3C] bg-[#0B101A] p-3 text-[11px] text-[#94A3B8]">
            <div className="mb-1 flex items-center gap-1.5 font-semibold text-[#F1F5F9]">
              <ShieldCheck className="h-3.5 w-3.5 text-[#22C55E]" />
              Defensive Guardrails Active
            </div>
            <ul className="list-disc space-y-1 pl-4">
              <li>Receives sanitized assets &amp; findings only (no secrets).</li>
              <li>Cannot generate or run arbitrary scanner/shell commands.</li>
              <li>Distinguishes observations, assumptions, and remediation steps.</li>
            </ul>
          </div>
        </div>

        {/* Conversation Panel */}
        <div className="flex min-h-0 flex-col rounded-lg border border-[#202C3C] bg-[#101722] lg:col-span-8">
          <div className="flex-1 space-y-4 overflow-y-auto p-4">
            {analystMessages.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center text-center">
                <Bot className="mb-2 h-8 w-8 text-[#14B8A6]" />
                <h2 className="text-sm font-semibold text-[#F1F5F9]">
                  Ready to analyze {assets.length} lab assets &amp; {findings.length} findings
                </h2>
                <p className="mt-1 max-w-md text-xs text-[#94A3B8]">
                  Select one of the suggested prompts on the left or ask a specific question about exposed ports, remediation priority, or executive posture.
                </p>
              </div>
            ) : (
              analystMessages.map((msg) => (
                <div
                  key={msg.id}
                  className={`flex ${
                    msg.role === 'user' ? 'justify-end' : 'justify-start'
                  }`}
                >
                  <div
                    className={`max-w-[88%] rounded-lg border px-4 py-3 text-xs leading-relaxed ${
                      msg.role === 'user'
                        ? 'border-[#14B8A6]/35 bg-[#14B8A6]/12 text-[#F1F5F9]'
                        : 'border-[#202C3C] bg-[#0B101A] text-[#F1F5F9]'
                    }`}
                  >
                    {msg.role === 'assistant' && (
                      <div className="mb-2 flex items-center justify-between gap-2 border-b border-[#202C3C] pb-1.5 text-[10px] text-[#94A3B8]">
                        <span className="font-semibold text-[#14B8A6]">
                          SentinelX Analyst
                        </span>
                        <span className="rounded border border-[#202C3C] bg-[#101722] px-1.5 py-0.5">
                          {msg.mode === 'gemini'
                            ? 'Gemini AI'
                            : 'Deterministic Fallback'}
                        </span>
                      </div>
                    )}
                    <div className="prose prose-invert prose-xs max-w-none [&_h3]:mb-1.5 [&_h3]:text-xs [&_h3]:font-semibold [&_h3]:text-[#F1F5F9] [&_li]:my-0.5 [&_p]:my-1.5 [&_strong]:text-[#F1F5F9] [&_ul]:my-1 [&_ul]:list-disc [&_ul]:pl-4 [&_ol]:my-1 [&_ol]:list-decimal [&_ol]:pl-4 [&_code]:font-mono-tech [&_code]:rounded [&_code]:bg-[#151E2B] [&_code]:px-1 [&_code]:py-0.5 [&_code]:text-[#14B8A6]">
                      <Markdown>{msg.content}</Markdown>
                    </div>
                  </div>
                </div>
              ))
            )}

            {loading && (
              <div className="flex items-center gap-2 text-xs text-[#94A3B8]">
                <Loader2 className="h-4 w-4 animate-spin text-[#14B8A6]" />
                Analyzing sanitized scan telemetry...
              </div>
            )}
          </div>

          {/* Input Form */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              submitQuestion(input);
            }}
            className="flex items-center gap-2 border-t border-[#202C3C] bg-[#0B101A] p-3"
          >
            {!systemStatus.backendReachable && (
              <span title="Backend offline — deterministic local fallback will respond">
                <AlertCircle className="h-4 w-4 shrink-0 text-[#EAB308]" />
              </span>
            )}
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about scan findings, service exposure, or remediation priority..."
              className="flex-1 bg-transparent text-xs text-[#F1F5F9] placeholder-[#94A3B8] focus:outline-none"
            />
            <button
              type="submit"
              disabled={loading || !input.trim()}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#14B8A6] px-3 py-1.5 text-xs font-semibold text-[#080C14] hover:bg-[#2DD4BF] disabled:opacity-45"
            >
              <Send className="h-3.5 w-3.5" />
              Ask
            </button>
          </form>
        </div>
      </div>
    </div>
  );
};
