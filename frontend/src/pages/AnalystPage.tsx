import React, { useEffect, useMemo, useRef, useState } from 'react';
import Markdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import {
  AlertCircle,
  Bot,
  Check,
  Copy,
  Loader2,
  PanelRightClose,
  PanelRightOpen,
  RotateCcw,
  Send,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { useActiveDataset, useAppStore } from '@/store/useAppStore';
import { apiClient } from '@/api/client';
import { useAssessmentContext } from '@/hooks/useAssessmentContext';
import { deriveDashboardMetrics, SEVERITY_ORDER } from '@/lib/metrics';
import { SentinelLogo } from '@/components/ui/SentinelLogo';
import type { AnalystMessage } from '@/types/security';

const SUGGESTED_QUESTIONS = [
  {
    title: 'Summarize security posture',
    prompt: 'Summarize my security posture and highlight immediate exposure risks.',
  },
  {
    title: 'Prioritize top risks',
    prompt: 'Which security risks should I prioritize first and why?',
  },
  {
    title: 'Explain exposed services',
    prompt: 'Explain my exposed services and which ports present the highest attack surface.',
  },
  {
    title: 'Create remediation plan',
    prompt: 'Create a step-by-step prioritized remediation plan for the open findings.',
  },
  {
    title: 'Compare latest scans',
    prompt: 'What changed since the previous completed scan?',
  },
  {
    title: 'Executive summary',
    prompt: 'Generate an executive security summary suitable for stakeholders.',
  },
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

  if (q.includes('changed') || q.includes('previous') || q.includes('compare')) {
    return [
      '### Scan-over-Scan Change Summary (Deterministic Analysis)',
      '',
      '**Observed Metrics:**',
      `- Active posture score: **${metrics.postureScore}/100** (${metrics.deltas.postureDelta >= 0 ? '+' : ''}${metrics.deltas.postureDelta} pts vs previous completed scan)`,
      `- Discovered assets: **${metrics.totalAssets}** (${metrics.deltas.assetsDelta >= 0 ? '+' : ''}${metrics.deltas.assetsDelta} delta)`,
      `- Open ports: **${metrics.totalOpenPorts}** (${metrics.deltas.portsDelta >= 0 ? '+' : ''}${metrics.deltas.portsDelta} delta)`,
      `- Critical + High risks: **${metrics.criticalCount + metrics.highCount}** (${metrics.deltas.criticalHighDelta >= 0 ? '+' : ''}${metrics.deltas.criticalHighDelta} delta)`,
      '',
      '**Assumptions & Limitations:** Deltas reflect hosts responsive during each scan window; firewall rules or offline hosts may alter counts.',
      '',
      '**Recommendation:** Review Scan History comparison view for host-by-host port additions or removals.',
    ].join('\n');
  }

  if (q.includes('executive') || q.includes('summary') || q.includes('posture')) {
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
  const { scans } = useActiveDataset();
  const {
    activeScan,
    assets: scopedAssets,
    findings: scopedFindings,
    scans: scopedScans,
    isLoading: contextLoading,
    isSnapshotValid,
  } = useAssessmentContext();
  const scoped = useMemo(
    () => ({ assets: scopedAssets, findings: scopedFindings, scans: scopedScans }),
    [scopedAssets, scopedFindings, scopedScans],
  );
  const systemStatus = useAppStore((s) => s.systemStatus);
  const analystMessages = useAppStore((s) => s.analystMessages);
  const addAnalystMessage = useAppStore((s) => s.addAnalystMessage);
  const clearAnalystMessages = useAppStore((s) => s.clearAnalystMessages);
  const setSelectedScanContextId = useAppStore((s) => s.setSelectedScanContextId);

  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [showContextSidebar, setShowContextSidebar] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const threadEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    threadEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [analystMessages.length, loading]);

  const submitQuestion = async (questionText: string) => {
    const trimmed = questionText.trim();
    if (!trimmed || loading || contextLoading || !isSnapshotValid) return;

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
        assets: scoped.assets,
        findings: scoped.findings,
        scans: scoped.scans,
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
        scoped.assets,
        scoped.findings,
        scoped.scans,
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

  const handleCopy = async (id: string, content: string) => {
    try {
      await navigator.clipboard.writeText(content);
      setCopiedId(id);
      setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1800);
    } catch {
      // ignore clipboard restrictions
    }
  };

  const lastUserMessage = useMemo(
    () => [...analystMessages].reverse().find((m) => m.role === 'user') ?? null,
    [analystMessages],
  );

  return (
    <div className="flex h-[calc(100vh-140px)] min-h-[580px] flex-col gap-4">
      {/* Header & Scan Context */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#253244] bg-[#111A27] px-5 py-3.5">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-[#14B8A6]/30 bg-[#14B8A6]/12 text-[#14B8A6]">
            <Bot className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-[#F1F5F9]">
              AI Security Analyst
            </h1>
            <p className="text-xs text-[#A8B5C7]">
              {systemStatus.aiAvailable
                ? `Gemini (${systemStatus.aiModel}) · Grounded in sanitized scan telemetry`
                : 'Deterministic Analyst Fallback · Configure GEMINI_API_KEY in backend .env for Gemini'}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={activeScan?.id ?? ''}
            onChange={(e) => setSelectedScanContextId(e.target.value)}
            className="rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-1.5 text-xs font-medium text-[#F1F5F9] focus:outline-none"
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

          <button
            type="button"
            onClick={() => setShowContextSidebar((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#253244] bg-[#162130] px-3 py-1.5 text-xs font-medium text-[#A8B5C7] hover:text-[#F1F5F9]"
            title="Toggle context & guardrails panel"
          >
            {showContextSidebar ? (
              <PanelRightClose className="h-3.5 w-3.5" />
            ) : (
              <PanelRightOpen className="h-3.5 w-3.5" />
            )}
            Context
          </button>

          {analystMessages.length > 0 && (
            <button
              type="button"
              onClick={clearAnalystMessages}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#253244] bg-[#162130] px-3 py-1.5 text-xs font-medium text-[#A8B5C7] hover:text-[#F1F5F9]"
            >
              <Trash2 className="h-3.5 w-3.5" />
              New Chat
            </button>
          )}
        </div>
      </div>

      {/* Main Conversation-Centered Workspace */}
      <div className="flex min-h-0 flex-1 gap-4">
        {/* Conversation Panel */}
        <div className="flex min-h-0 flex-1 flex-col rounded-xl border border-[#253244] bg-[#111A27]">
          <div className="flex-1 overflow-y-auto p-5">
            {analystMessages.length === 0 ? (
              <div className="mx-auto flex h-full max-w-3xl flex-col items-center justify-center py-6 text-center">
                <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-[#253244] bg-[#0C121D] shadow-lg">
                  <SentinelLogo size={34} />
                </div>
                <h2 className="text-[22px] font-semibold tracking-tight text-[#F1F5F9]">
                  SentinelX Security Copilot
                </h2>
                <p className="mt-1.5 max-w-xl text-sm text-[#A8B5C7]">
                  Grounded in{' '}
                  <span className="font-mono-tech font-semibold text-[#F1F5F9]">
                    {scoped.assets.length} assets
                  </span>{' '}
                  and{' '}
                  <span className="font-mono-tech font-semibold text-[#F1F5F9]">
                    {scoped.findings.length} findings
                  </span>
                  {activeScan ? ` from ${activeScan.name}` : ''}. Ask a question or start from a prompt below.
                </p>

                <div className="mt-7 grid w-full grid-cols-1 gap-2.5 text-left sm:grid-cols-2 lg:grid-cols-3">
                  {SUGGESTED_QUESTIONS.map((item) => (
                    <button
                      key={item.title}
                      type="button"
                      disabled={loading}
                      onClick={() => submitQuestion(item.prompt)}
                      className="group rounded-xl border border-[#253244] bg-[#0C121D] p-3.5 transition-colors hover:border-[#14B8A6]/50 hover:bg-[#162130] disabled:opacity-50"
                    >
                      <div className="flex items-center gap-1.5 text-[13px] font-semibold text-[#F1F5F9] group-hover:text-[#2DD4BF]">
                        <Sparkles className="h-3.5 w-3.5 text-[#14B8A6]" />
                        {item.title}
                      </div>
                      <p className="mt-1 line-clamp-2 text-xs text-[#75869B]">
                        {item.prompt}
                      </p>
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              <div className="mx-auto max-w-4xl space-y-5">
                {analystMessages.map((msg) => (
                  <div
                    key={msg.id}
                    className={`flex ${
                      msg.role === 'user' ? 'justify-end' : 'justify-start'
                    }`}
                  >
                    <div
                      className={`max-w-[88%] rounded-xl border px-4 py-3.5 text-[13.5px] leading-relaxed ${
                        msg.role === 'user'
                          ? 'border-[#14B8A6]/35 bg-[#14B8A6]/12 text-[#F1F5F9]'
                          : 'w-full border-[#253244] bg-[#0C121D] text-[#F1F5F9]'
                      }`}
                    >
                      {msg.role === 'assistant' && (
                        <div className="mb-2.5 flex items-center justify-between gap-2 border-b border-[#1B293A] pb-2 text-xs text-[#A8B5C7]">
                          <div className="flex items-center gap-2">
                            <Bot className="h-3.5 w-3.5 text-[#14B8A6]" />
                            <span className="font-semibold text-[#F1F5F9]">
                              SentinelX Analyst
                            </span>
                            <span
                              className={`rounded-md border px-2 py-0.5 text-[11px] font-medium ${
                                msg.mode === 'gemini'
                                  ? 'border-[#14B8A6]/30 bg-[#14B8A6]/10 text-[#14B8A6]'
                                  : 'border-[#253244] bg-[#111A27] text-[#A8B5C7]'
                              }`}
                            >
                              {msg.mode === 'gemini'
                                ? 'Gemini AI'
                                : 'Deterministic Fallback'}
                            </span>
                          </div>
                          <button
                            type="button"
                            onClick={() => handleCopy(msg.id, msg.content)}
                            className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] text-[#75869B] hover:bg-[#162130] hover:text-[#F1F5F9]"
                            title="Copy response"
                          >
                            {copiedId === msg.id ? (
                              <>
                                <Check className="h-3 w-3 text-[#22C55E]" />
                                Copied
                              </>
                            ) : (
                              <>
                                <Copy className="h-3 w-3" />
                                Copy
                              </>
                            )}
                          </button>
                        </div>
                      )}
                      <div className="prose prose-invert prose-sm max-w-none [&_h3]:mb-2 [&_h3]:mt-3 [&_h3]:text-sm [&_h3]:font-semibold [&_h3]:text-[#F1F5F9] [&_li]:my-1 [&_p]:my-2 [&_strong]:text-[#F1F5F9] [&_ul]:my-1.5 [&_ul]:list-disc [&_ul]:pl-5 [&_ol]:my-1.5 [&_ol]:list-decimal [&_ol]:pl-5 [&_code]:font-mono-tech [&_code]:rounded [&_code]:bg-[#162130] [&_code]:px-1.5 [&_code]:py-0.5 [&_code]:text-xs [&_code]:text-[#2DD4BF]">

                      <Markdown
                        remarkPlugins={[remarkGfm]}
                        components={{
                          table: ({ children }) => (
                            <div className="my-4 w-full overflow-x-auto rounded-lg border border-[#253244]">
                              <table className="w-full border-collapse text-left text-xs">
                                {children}
                              </table>
                            </div>
                          ),
                          th: ({ children }) => (
                            <th className="border-b border-[#253244] bg-[#162130] px-4 py-3 font-semibold text-[#14B8A6]">
                              {children}
                            </th>
                          ),
                          td: ({ children }) => (
                            <td className="border-b border-[#253244] px-4 py-3 text-[#A8B5C7]">
                              {children}
                            </td>
                          ),
                          tr: ({ children }) => (
                            <tr className="transition-colors hover:bg-[#162130]">
                              {children}
                            </tr>
                          ),
                        }}
                      >
                        {msg.content}
                      </Markdown>

                      </div>
                    </div>
                  </div>
                ))}

                {loading && (
                  <div className="flex items-center gap-2.5 rounded-xl border border-[#253244] bg-[#0C121D] px-4 py-3 text-[13px] text-[#A8B5C7]">
                    <Loader2 className="h-4 w-4 animate-spin text-[#14B8A6]" />
                    Analyzing sanitized scan telemetry...
                  </div>
                )}

                <div ref={threadEndRef} />
              </div>
            )}
          </div>

          {/* Multiline Composer */}
          <div className="border-t border-[#1B293A] bg-[#0C121D] p-3.5">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                submitQuestion(input);
              }}
              className="mx-auto max-w-4xl"
            >
              <div className="flex items-end gap-2.5 rounded-xl border border-[#253244] bg-[#111A27] p-2.5 transition-colors focus-within:border-[#14B8A6]/60">
                <textarea
                  rows={2}
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && !e.shiftKey) {
                      e.preventDefault();
                      submitQuestion(input);
                    }
                  }}
                  placeholder="Ask about exposed ports, remediation priority, or executive posture... (Enter to send, Shift+Enter for newline)"
                  className="max-h-36 min-h-[44px] flex-1 resize-none bg-transparent px-1.5 py-1 text-[13.5px] text-[#F1F5F9] placeholder-[#75869B] focus:outline-none"
                />
                <div className="flex items-center gap-1.5">
                  {lastUserMessage && !loading && (
                    <button
                      type="button"
                      onClick={() => submitQuestion(lastUserMessage.content)}
                      title="Retry last query"
                      className="rounded-lg border border-[#253244] bg-[#162130] p-2.5 text-[#A8B5C7] hover:text-[#F1F5F9]"
                    >
                      <RotateCcw className="h-4 w-4" />
                    </button>
                  )}
                  <button
                    type="submit"
                    disabled={loading || !input.trim()}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-[#14B8A6] px-4 py-2.5 text-[13px] font-semibold text-[#080D16] transition-colors hover:bg-[#2DD4BF] disabled:cursor-not-allowed disabled:opacity-45"
                  >
                    {loading ? (
                      <Loader2 className="h-4 w-4 animate-spin" />
                    ) : (
                      <Send className="h-4 w-4" />
                    )}
                    Send
                  </button>
                </div>
              </div>
              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 px-1 text-[11px] text-[#75869B]">
                <span className="flex items-center gap-1.5">
                  {!systemStatus.backendReachable && (
                    <AlertCircle className="h-3.5 w-3.5 text-[#EAB308]" />
                  )}
                  Scope: {activeScan ? `${activeScan.name} (${scoped.assets.length} assets)` : `${scoped.assets.length} assets`}
                </span>
                <span>Sanitized telemetry only · Defensive guidance</span>
              </div>
            </form>
          </div>
        </div>

        {/* Collapsible Context & Guardrails Sidebar */}
        {showContextSidebar && (
          <aside className="hidden w-80 shrink-0 flex-col justify-between gap-4 rounded-xl border border-[#253244] bg-[#111A27] p-4 lg:flex">
            <div className="space-y-4">
              <div>
                <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                  <Sparkles className="h-3.5 w-3.5 text-[#14B8A6]" />
                  Quick Prompts
                </div>
                <div className="space-y-1.5">
                  {SUGGESTED_QUESTIONS.map((item) => (
                    <button
                      key={item.title}
                      type="button"
                      disabled={loading}
                      onClick={() => submitQuestion(item.prompt)}
                      className="w-full rounded-lg border border-[#1B293A] bg-[#0C121D] px-3 py-2 text-left text-xs text-[#A8B5C7] transition-colors hover:border-[#14B8A6]/40 hover:text-[#F1F5F9] disabled:opacity-50"
                    >
                      {item.title}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="rounded-lg border border-[#1B293A] bg-[#0C121D] p-3.5 text-xs text-[#A8B5C7]">
              <div className="mb-1.5 flex items-center gap-1.5 font-semibold text-[#F1F5F9]">
                <ShieldCheck className="h-4 w-4 text-[#22C55E]" />
                Defensive Guardrails Active
              </div>
              <ul className="list-disc space-y-1 pl-4 text-[11.5px] leading-relaxed">
                <li>Receives sanitized assets &amp; findings only (no secrets).</li>
                <li>Cannot generate or execute arbitrary scanner/shell commands.</li>
                <li>Distinguishes observations, assumptions, and remediation steps.</li>
              </ul>
            </div>
          </aside>
        )}
      </div>
    </div>
  );
};
