import React, { useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Activity,
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  Bot,
  Clock,
  FileText,
  Network,
  Radar,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useActiveDataset, useAppStore } from '@/store/useAppStore';
import {
  deriveDashboardMetrics,
  formatDuration,
  formatRelativeTime,
  SEVERITY_COLORS,
} from '@/lib/metrics';
import { SeverityBadge } from '@/components/ui/Badges';
import { EmptyState } from '@/components/ui/EmptyState';

const DeltaPill: React.FC<{
  value: number;
  suffix?: string;
  positiveIsGood?: boolean;
}> = ({ value, suffix = '', positiveIsGood = false }) => {
  if (value === 0) {
    return (
      <span className="font-mono-tech text-[11px] text-[#94A3B8]">
        0{suffix} vs prev
      </span>
    );
  }
  const isPositive = value > 0;
  const isGood = positiveIsGood ? isPositive : !isPositive;
  return (
    <span
      className={`inline-flex items-center gap-0.5 font-mono-tech text-[11px] font-medium ${
        isGood ? 'text-[#22C55E]' : 'text-[#F97316]'
      }`}
    >
      {isPositive ? (
        <ArrowUpRight className="h-3 w-3" />
      ) : (
        <ArrowDownRight className="h-3 w-3" />
      )}
      {isPositive ? `+${value}` : value}
      {suffix} vs prev
    </span>
  );
};

export const OverviewPage: React.FC = () => {
  const navigate = useNavigate();
  const { isDemo, assets, findings, scans } = useActiveDataset();
  const setMode = useAppStore((s) => s.setMode);

  const metrics = useMemo(
    () => deriveDashboardMetrics(assets, findings, scans),
    [assets, findings, scans],
  );

  const prioritizedRemediations = useMemo(
    () =>
      findings
        .filter((f) => f.status === 'open')
        .sort((a, b) => a.remediationPriority - b.remediationPriority)
        .slice(0, 4),
    [findings],
  );

  const recentScans = useMemo(
    () =>
      [...scans]
        .sort(
          (a, b) =>
            new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime(),
        )
        .slice(0, 4),
    [scans],
  );

  if (assets.length === 0 && scans.length === 0) {
    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-[#F1F5F9]">
              Security Command Center
            </h1>
            <p className="text-xs text-[#94A3B8]">
              Live network posture, exposed services, and prioritized risk intelligence.
            </p>
          </div>
          <button
            type="button"
            onClick={() => navigate('/scanner')}
            className="inline-flex items-center gap-2 rounded-md bg-[#14B8A6] px-3.5 py-2 text-xs font-semibold text-[#080C14] hover:bg-[#0D9488]"
          >
            <Radar className="h-4 w-4" />
            New Authorized Scan
          </button>
        </div>

        <EmptyState
          title="No live scans recorded yet"
          description="Run an authorized Nmap scan on your lab network, import an Nmap XML file, or switch back to the Demo dataset to explore the platform."
          icon={<Radar className="h-5 w-5 text-[#14B8A6]" />}
          action={
            <div className="flex flex-wrap items-center justify-center gap-2">
              <button
                type="button"
                onClick={() => navigate('/scanner')}
                className="rounded-md bg-[#14B8A6] px-3.5 py-2 text-xs font-semibold text-[#080C14]"
              >
                Open Network Scanner
              </button>
              <button
                type="button"
                onClick={() => setMode('demo')}
                className="rounded-md border border-[#202C3C] bg-[#151E2B] px-3.5 py-2 text-xs font-medium text-[#F1F5F9]"
              >
                Load Demo Environment
              </button>
            </div>
          }
        />
      </div>
    );
  }

  const postureColor =
    metrics.postureScore >= 80
      ? '#22C55E'
      : metrics.postureScore >= 60
        ? '#EAB308'
        : '#EF4444';

  return (
    <div className="space-y-5">
      {/* Command Center Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-lg font-semibold tracking-tight text-[#F1F5F9]">
              Security Command Center
            </h1>
            <span
              className={`rounded border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${
                isDemo
                  ? 'border-[#EAB308]/30 bg-[#EAB308]/10 text-[#EAB308]'
                  : 'border-[#22C55E]/30 bg-[#22C55E]/10 text-[#22C55E]'
              }`}
            >
              {isDemo ? 'Demo Dataset' : 'Live Lab Data'}
            </span>
          </div>
          <p className="mt-0.5 text-xs text-[#94A3B8]">
            Network exposure telemetry, service enumeration analysis, and evidence-backed remediation priorities.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-1.5 rounded-md border border-[#202C3C] bg-[#101722] px-3 py-1.5 text-xs text-[#94A3B8]">
            <Clock className="h-3.5 w-3.5 text-[#14B8A6]" />
            <span>Last scan:</span>
            <span className="font-mono-tech text-[#F1F5F9]">
              {formatRelativeTime(metrics.lastScanTimestamp)}
            </span>
          </div>

          <button
            type="button"
            onClick={() => navigate('/reports')}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#202C3C] bg-[#101722] px-3 py-2 text-xs font-medium text-[#F1F5F9] hover:border-[#2E3E54] hover:bg-[#151E2B]"
          >
            <FileText className="h-3.5 w-3.5 text-[#94A3B8]" />
            Report
          </button>

          <button
            type="button"
            onClick={() => navigate('/scanner')}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#14B8A6] px-3.5 py-2 text-xs font-semibold text-[#080C14] transition-colors hover:bg-[#2DD4BF]"
          >
            <Radar className="h-3.5 w-3.5" />
            New Scan
          </button>
        </div>
      </div>

      {/* Asymmetric Hero Strip: Posture Score (4 cols) + KPI Grid (8 cols) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Posture Score Card */}
        <div className="flex flex-col justify-between rounded-lg border border-[#202C3C] bg-[#101722] p-4 lg:col-span-4">
          <div className="flex items-start justify-between">
            <div>
              <div className="group relative text-[11px] font-medium uppercase tracking-wider text-[#94A3B8]">
                Security Posture Score
                <span className="ml-1.5 cursor-help text-[#94A3B8]/60" title="How is this calculated?">ⓘ</span>
                <div className="pointer-events-none absolute left-0 top-6 z-20 hidden w-72 rounded-md border border-[#202C3C] bg-[#0B101A] p-3 text-[11px] font-normal normal-case tracking-normal text-[#94A3B8] shadow-lg group-hover:pointer-events-auto group-hover:block">
                  <div className="mb-1.5 font-semibold text-[#F1F5F9]">Posture Score Methodology</div>
                  <p>Score starts at 100 (capped at 99 when hosts exist) and subtracts penalties for each open/acknowledged finding:</p>
                  <ul className="mt-1 list-disc space-y-0.5 pl-3.5">
                    <li><span className="text-[#EF4444]">Critical</span>: −8.5 pts each</li>
                    <li><span className="text-[#F97316]">High</span>: −3.2 pts each</li>
                    <li><span className="text-[#EAB308]">Medium</span>: −0.9 pts each</li>
                    <li><span className="text-[#3B82F6]">Low</span>: −0.25 pts each</li>
                  </ul>
                  <p className="mt-1.5">Minimum floor: 12. This is a deterministic exposure metric, not a certified security assessment.</p>
                </div>
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span
                  className="font-mono-tech text-3xl font-bold"
                  style={{ color: postureColor }}
                >
                  {metrics.postureScore}
                </span>
                <span className="text-xs text-[#94A3B8]">/ 100</span>
              </div>
            </div>
            <DeltaPill
              value={metrics.deltas.postureDelta}
              suffix=" pts"
              positiveIsGood
            />
          </div>

          <div className="my-3">
            <div className="h-2 w-full overflow-hidden rounded-full bg-[#151E2B]">
              <div
                className="h-full rounded-full transition-all duration-500"
                style={{
                  width: `${metrics.postureScore}%`,
                  backgroundColor: postureColor,
                }}
              />
            </div>
          </div>

          <div className="grid grid-cols-4 gap-2 border-t border-[#202C3C] pt-3 text-center">
            {metrics.severityDistribution.slice(0, 4).map((item) => (
              <div key={item.severity}>
                <div
                  className="font-mono-tech text-sm font-semibold"
                  style={{ color: item.color }}
                >
                  {item.count}
                </div>
                <div className="text-[10px] uppercase tracking-wider text-[#94A3B8]">
                  {item.label}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* 4 Telemetry Metrics */}
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 lg:col-span-8">
          <button
            type="button"
            onClick={() => navigate('/assets')}
            className="flex flex-col justify-between rounded-lg border border-[#202C3C] bg-[#101722] p-4 text-left transition-colors hover:border-[#2E3E54]"
          >
            <div className="flex items-center justify-between text-[#94A3B8]">
              <span className="text-[11px] font-medium uppercase tracking-wider">
                Lab Assets
              </span>
              <Server className="h-4 w-4 text-[#3B82F6]" />
            </div>
            <div className="mt-3">
              <div className="font-mono-tech text-2xl font-bold text-[#F1F5F9]">
                {metrics.totalAssets}
              </div>
              <div className="mt-1 flex items-center justify-between">
                <span className="text-[11px] text-[#94A3B8]">
                  {metrics.onlineAssets} online
                </span>
                <DeltaPill value={metrics.deltas.assetsDelta} positiveIsGood />
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => navigate('/assets')}
            className="flex flex-col justify-between rounded-lg border border-[#202C3C] bg-[#101722] p-4 text-left transition-colors hover:border-[#2E3E54]"
          >
            <div className="flex items-center justify-between text-[#94A3B8]">
              <span className="text-[11px] font-medium uppercase tracking-wider">
                Open Ports
              </span>
              <Activity className="h-4 w-4 text-[#14B8A6]" />
            </div>
            <div className="mt-3">
              <div className="font-mono-tech text-2xl font-bold text-[#F1F5F9]">
                {metrics.totalOpenPorts}
              </div>
              <div className="mt-1 flex items-center justify-between">
                <span className="text-[11px] text-[#94A3B8]">Observed TCP/UDP</span>
                <DeltaPill value={metrics.deltas.portsDelta} />
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => navigate('/vulnerabilities')}
            className="flex flex-col justify-between rounded-lg border border-[#202C3C] bg-[#101722] p-4 text-left transition-colors hover:border-[#2E3E54]"
          >
            <div className="flex items-center justify-between text-[#94A3B8]">
              <span className="text-[11px] font-medium uppercase tracking-wider">
                Active Findings
              </span>
              <ShieldCheck className="h-4 w-4 text-[#EAB308]" />
            </div>
            <div className="mt-3">
              <div className="font-mono-tech text-2xl font-bold text-[#F1F5F9]">
                {metrics.openFindingsCount}
              </div>
              <div className="mt-1 flex items-center justify-between">
                <span className="text-[11px] text-[#94A3B8]">
                  {metrics.totalFindingsCount} total logged
                </span>
                <DeltaPill value={metrics.deltas.findingsDelta} />
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => navigate('/vulnerabilities?severity=critical')}
            className="flex flex-col justify-between rounded-lg border border-[#202C3C] bg-[#101722] p-4 text-left transition-colors hover:border-[#EF4444]/40"
          >
            <div className="flex items-center justify-between text-[#94A3B8]">
              <span className="text-[11px] font-medium uppercase tracking-wider">
                Critical + High
              </span>
              <ShieldAlert className="h-4 w-4 text-[#EF4444]" />
            </div>
            <div className="mt-3">
              <div className="font-mono-tech text-2xl font-bold text-[#EF4444]">
                {metrics.criticalCount + metrics.highCount}
              </div>
              <div className="mt-1 flex items-center justify-between">
                <span className="text-[11px] text-[#94A3B8]">
                  {metrics.criticalCount} Crit · {metrics.highCount} High
                </span>
                <DeltaPill value={metrics.deltas.criticalHighDelta} />
              </div>
            </div>
          </button>
        </div>
      </div>

      {/* Main Analytics Row: Posture Trend (7 cols) + Severity & Service Exposure (5 cols) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Security Posture Trend Chart */}
        <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-4 lg:col-span-7">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-[#F1F5F9]">
                Security Posture &amp; Risk Trend
              </h2>
              <p className="text-[11px] text-[#94A3B8]">
                Posture score progression vs. active findings across completed scans
              </p>
            </div>
            <div className="flex items-center gap-3 text-[11px] text-[#94A3B8]">
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[#14B8A6]" />
                Posture Score
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[#F97316]" />
                Active Findings
              </span>
            </div>
          </div>

          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={metrics.postureTrend}
                margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
              >
                <defs>
                  <linearGradient id="postureGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#14B8A6" stopOpacity={0.28} />
                    <stop offset="95%" stopColor="#14B8A6" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#202C3C" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="dateLabel"
                  stroke="#94A3B8"
                  fontSize={11}
                  tickLine={false}
                  axisLine={{ stroke: '#202C3C' }}
                />
                <YAxis
                  stroke="#94A3B8"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                  domain={[0, 100]}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B101A',
                    borderColor: '#202C3C',
                    borderRadius: '6px',
                    fontSize: '12px',
                    color: '#F1F5F9',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="score"
                  name="Posture Score"
                  stroke="#14B8A6"
                  strokeWidth={2}
                  fill="url(#postureGrad)"
                />
                <Area
                  type="monotone"
                  dataKey="findings"
                  name="Active Findings"
                  stroke="#F97316"
                  strokeWidth={1.75}
                  fill="transparent"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Severity Distribution + Most Exposed Services */}
        <div className="flex flex-col gap-4 lg:col-span-5">
          <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-4">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-[#F1F5F9]">
                Findings by Severity
              </h2>
              <button
                type="button"
                onClick={() => navigate('/vulnerabilities')}
                className="text-[11px] font-medium text-[#14B8A6] hover:underline"
              >
                Inspect all →
              </button>
            </div>
            <div className="h-28 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={metrics.severityDistribution}
                  margin={{ top: 4, right: 8, left: -24, bottom: 0 }}
                >
                  <CartesianGrid stroke="#202C3C" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="label"
                    stroke="#94A3B8"
                    fontSize={11}
                    tickLine={false}
                    axisLine={{ stroke: '#202C3C' }}
                  />
                  <YAxis
                    stroke="#94A3B8"
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                    allowDecimals={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0B101A',
                      borderColor: '#202C3C',
                      borderRadius: '6px',
                      fontSize: '12px',
                      color: '#F1F5F9',
                    }}
                  />
                  <Bar dataKey="count" name="Findings" radius={[3, 3, 0, 0]}>
                    {metrics.severityDistribution.map((entry) => (
                      <Cell key={entry.severity} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="flex-1 rounded-lg border border-[#202C3C] bg-[#101722] p-4">
            <div className="mb-2.5 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-[#F1F5F9]">
                Most Exposed Services
              </h2>
              <span className="text-[11px] text-[#94A3B8]">Hosts per port</span>
            </div>
            <div className="space-y-2">
              {metrics.exposedServices.slice(0, 5).map((svc) => (
                <div
                  key={`${svc.service}:${svc.port}`}
                  className="flex items-center justify-between gap-3 text-xs"
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="font-mono-tech rounded border border-[#202C3C] bg-[#151E2B] px-1.5 py-0.5 text-[11px] text-[#F1F5F9]">
                      {svc.port}
                    </span>
                    <span className="truncate font-medium text-[#F1F5F9]">
                      {svc.service}
                    </span>
                  </div>
                  <div className="flex items-center gap-2.5">
                    <div className="h-1.5 w-20 overflow-hidden rounded-full bg-[#151E2B]">
                      <div
                        className="h-full rounded-full"
                        style={{
                          width: `${Math.min(100, (svc.hostCount / Math.max(metrics.totalAssets, 1)) * 100 * 1.4)}%`,
                          backgroundColor: SEVERITY_COLORS[svc.maxSeverity],
                        }}
                      />
                    </div>
                    <span className="font-mono-tech w-8 text-right text-[11px] text-[#94A3B8]">
                      {svc.hostCount}h
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Bottom Operational Row: Asset Risk Ranking (6 cols) + AI Summary & Remediation (6 cols) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Asset Risk Ranking + Topology Quick Link */}
        <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-4 lg:col-span-6">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-[#F1F5F9]">
                Asset Risk Ranking
              </h2>
              <p className="text-[11px] text-[#94A3B8]">
                Highest-risk discovered hosts ordered by deterministic exposure score
              </p>
            </div>
            <button
              type="button"
              onClick={() => navigate('/topology')}
              className="inline-flex items-center gap-1 rounded border border-[#202C3C] bg-[#151E2B] px-2.5 py-1 text-[11px] font-medium text-[#F1F5F9] hover:border-[#2E3E54]"
            >
              <Network className="h-3.5 w-3.5 text-[#3B82F6]" />
              Topology
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#202C3C] text-[11px] uppercase tracking-wider text-[#94A3B8]">
                  <th className="pb-2 font-medium">Host / IP</th>
                  <th className="pb-2 font-medium">OS</th>
                  <th className="pb-2 text-center font-medium">Ports</th>
                  <th className="pb-2 font-medium">Risk</th>
                  <th className="pb-2 text-right font-medium">Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#202C3C]/70">
                {metrics.topRiskAssets.map((asset) => (
                  <tr
                    key={asset.id}
                    onClick={() => navigate(`/assets?q=${encodeURIComponent(asset.ip)}`)}
                    className="cursor-pointer transition-colors hover:bg-[#151E2B]"
                  >
                    <td className="py-2.5 pr-2">
                      <div className="font-mono-tech font-medium text-[#F1F5F9]">
                        {asset.ip}
                      </div>
                      <div className="truncate text-[11px] text-[#94A3B8]">
                        {asset.hostname ?? 'Unresolved hostname'}
                      </div>
                    </td>
                    <td className="max-w-[140px] truncate py-2.5 pr-2 text-[11px] text-[#94A3B8]">
                      {asset.osName ?? 'Unknown'}
                    </td>
                    <td className="py-2.5 text-center font-mono-tech text-[#F1F5F9]">
                      {asset.services.length}
                    </td>
                    <td className="py-2.5">
                      <SeverityBadge severity={asset.riskLevel} compact />
                    </td>
                    <td className="py-2.5 text-right font-mono-tech font-semibold text-[#F1F5F9]">
                      {asset.riskScore}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* AI Security Summary + Prioritized Remediation + Recent Scans */}
        <div className="flex flex-col gap-4 lg:col-span-6">
          <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-4">
            <div className="mb-2.5 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Bot className="h-4 w-4 text-[#14B8A6]" />
                <h2 className="text-sm font-semibold text-[#F1F5F9]">
                  AI Security Brief &amp; Top Remediations
                </h2>
              </div>
              <button
                type="button"
                onClick={() => navigate('/analyst')}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-[#14B8A6] hover:underline"
              >
                Ask AI Analyst
                <ArrowRight className="h-3 w-3" />
              </button>
            </div>

            <p className="rounded-md border border-[#202C3C] bg-[#0B101A] p-3 text-xs leading-relaxed text-[#94A3B8]">
              Across <strong className="text-[#F1F5F9]">{metrics.totalAssets} assets</strong> and{' '}
              <strong className="text-[#F1F5F9]">{metrics.totalOpenPorts} open ports</strong>,{' '}
              <strong className="text-[#EF4444]">
                {metrics.criticalCount} critical
              </strong>{' '}
              and{' '}
              <strong className="text-[#F97316]">{metrics.highCount} high</strong>{' '}
              findings require immediate review. Prioritize locking down unauthenticated infrastructure sockets (Redis TCP 6379, Docker TCP 2375) before addressing cleartext management services.
            </p>

            <div className="mt-3 space-y-2">
              {prioritizedRemediations.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() =>
                    navigate(`/vulnerabilities?q=${encodeURIComponent(f.ruleId)}`)
                  }
                  className="flex w-full items-start justify-between gap-3 rounded-md border border-[#202C3C] bg-[#151E2B]/60 px-3 py-2 text-left transition-colors hover:border-[#2E3E54]"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono-tech text-[10px] font-semibold text-[#14B8A6]">
                        P{f.remediationPriority}
                      </span>
                      <span className="truncate text-xs font-medium text-[#F1F5F9]">
                        {f.title}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate text-[11px] text-[#94A3B8]">
                      <span className="font-mono-tech">{f.assetIp}</span>
                      {f.port ? `:${f.port}` : ''} — {f.remediation}
                    </div>
                  </div>
                  <SeverityBadge severity={f.severity} compact />
                </button>
              ))}
            </div>
          </div>

          {/* Recent Scan Activity */}
          <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-4">
            <div className="mb-2.5 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-[#F1F5F9]">
                Recent Scan Activity
              </h2>
              <button
                type="button"
                onClick={() => navigate('/history')}
                className="text-[11px] font-medium text-[#14B8A6] hover:underline"
              >
                Full history →
              </button>
            </div>
            <div className="space-y-1.5">
              {recentScans.map((sc) => (
                <div
                  key={sc.id}
                  className="flex items-center justify-between gap-2 rounded border border-[#202C3C]/70 bg-[#0B101A] px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="truncate font-medium text-[#F1F5F9]">
                      {sc.name}
                    </div>
                    <div className="font-mono-tech text-[11px] text-[#94A3B8]">
                      {sc.target} · {sc.hostsUp} hosts · {formatDuration(sc.durationSeconds)}
                    </div>
                  </div>
                  <span className="rounded border border-[#22C55E]/30 bg-[#22C55E]/10 px-2 py-0.5 text-[10px] font-medium uppercase text-[#22C55E]">
                    {sc.status}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
