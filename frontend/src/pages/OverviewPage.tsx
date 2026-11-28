import React, { useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Area,
  AreaChart,
  CartesianGrid,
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
  Info,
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
      <span className="font-mono-tech text-xs text-[#75869B]">
        0{suffix} vs prev
      </span>
    );
  }
  const isPositive = value > 0;
  const isGood = positiveIsGood ? isPositive : !isPositive;
  return (
    <span
      className={`inline-flex items-center gap-0.5 font-mono-tech text-xs font-medium ${
        isGood ? 'text-[#22C55E]' : 'text-[#F97316]'
      }`}
    >
      {isPositive ? (
        <ArrowUpRight className="h-3.5 w-3.5" />
      ) : (
        <ArrowDownRight className="h-3.5 w-3.5" />
      )}
      {isPositive ? `+${value}` : value}
      {suffix} vs prev
    </span>
  );
};

const PostureRing: React.FC<{ score: number; color: string }> = ({ score, color }) => {
  const radius = 50;
  const stroke = 9;
  const normalizedRadius = radius - stroke / 2;
  const circumference = normalizedRadius * 2 * Math.PI;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  return (
    <div className="relative flex h-28 w-28 shrink-0 items-center justify-center">
      <svg height={radius * 2} width={radius * 2} className="-rotate-90" aria-hidden="true">
        <circle
          stroke="#192638"
          fill="transparent"
          strokeWidth={stroke}
          r={normalizedRadius}
          cx={radius}
          cy={radius}
        />
        <circle
          stroke={color}
          fill="transparent"
          strokeWidth={stroke}
          strokeDasharray={`${circumference} ${circumference}`}
          style={{
            strokeDashoffset,
            transition: 'stroke-dashoffset 450ms ease',
          }}
          strokeLinecap="round"
          r={normalizedRadius}
          cx={radius}
          cy={radius}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span
          className="font-mono-tech text-[30px] font-bold leading-none tabular-nums"
          style={{ color }}
        >
          {score}
        </span>
        <span className="mt-1 text-[11px] font-medium text-[#75869B]">/ 100</span>
      </div>
    </div>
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
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-[26px] font-semibold tracking-tight text-[#F1F5F9] sm:text-[28px]">
              Security Command Center
            </h1>
            <p className="mt-1 text-sm text-[#A8B5C7]">
              Live network posture, exposed services, and prioritized risk intelligence.
            </p>
          </div>
          <button
            type="button"
            onClick={() => navigate('/scanner')}
            className="inline-flex items-center gap-2 rounded-lg bg-[#14B8A6] px-4 py-2.5 text-[13px] font-semibold text-[#080D16] transition-colors hover:bg-[#2DD4BF]"
          >
            <Radar className="h-4 w-4" />
            New Authorized Scan
          </button>
        </div>

        <EmptyState
          title="No live scans recorded yet"
          description="Run an authorized Nmap scan on your lab network, import an Nmap XML file, or switch back to the Demo dataset to explore the platform."
          icon={<Radar className="h-6 w-6 text-[#14B8A6]" />}
          action={
            <div className="flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                onClick={() => navigate('/scanner')}
                className="rounded-lg bg-[#14B8A6] px-4 py-2 text-[13px] font-semibold text-[#080D16] hover:bg-[#2DD4BF]"
              >
                Open Network Scanner
              </button>
              <button
                type="button"
                onClick={() => setMode('demo')}
                className="rounded-lg border border-[#253244] bg-[#162130] px-4 py-2 text-[13px] font-medium text-[#F1F5F9] hover:border-[#33465E]"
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

  const postureCondition =
    metrics.criticalCount > 0
      ? {
          label: 'Critical Exposure',
          note: `${metrics.criticalCount} unresolved critical finding(s) require immediate action`,
        }
      : [...scans].filter((s) => s.status === 'completed').pop()?.profile === 'quick_discovery'
        ? {
            label: 'Limited Coverage',
            note: 'Host discovery only — run a port/service scan for full posture',
          }
        : metrics.highCount > 0
          ? {
              label: 'Moderate Exposure',
              note: `${metrics.highCount} unresolved high-risk finding(s) require attention`,
            }
          : metrics.postureScore >= 80
            ? { label: 'Strong Posture', note: 'Low active exposure across monitored hosts' }
            : metrics.postureScore >= 60
              ? { label: 'Moderate Exposure', note: 'Critical & high-risk services require attention' }
              : { label: 'Elevated Risk', note: 'Immediate remediation advised for exposed sockets' };

  const maxSeverityCount = Math.max(
    1,
    ...metrics.severityDistribution.map((s) => s.count),
  );

  const criticalAndHigh = metrics.criticalCount + metrics.highCount;

  return (
    <div className="space-y-6">
      {/* Command Center Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-[26px] font-semibold tracking-tight text-[#F1F5F9] sm:text-[28px]">
              Security Command Center
            </h1>
            <span
              className={`rounded-md border px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${
                isDemo
                  ? 'border-[#EAB308]/30 bg-[#EAB308]/10 text-[#EAB308]'
                  : 'border-[#22C55E]/30 bg-[#22C55E]/10 text-[#22C55E]'
              }`}
            >
              {isDemo ? 'Demo Dataset' : 'Live Lab Data'}
            </span>
          </div>
          <p className="mt-1 text-sm text-[#A8B5C7]">
            Authorized network exposure telemetry, service enumeration analysis, and evidence-backed remediation priorities.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-2 rounded-lg border border-[#253244] bg-[#111A27] px-3 py-2 text-xs text-[#A8B5C7]">
            <Clock className="h-3.5 w-3.5 text-[#14B8A6]" />
            <span>Last scan:</span>
            <span className="font-mono-tech font-medium text-[#F1F5F9]">
              {formatRelativeTime(metrics.lastScanTimestamp)}
            </span>
          </div>

          <button
            type="button"
            onClick={() => navigate('/reports')}
            className="inline-flex items-center gap-2 rounded-lg border border-[#253244] bg-[#111A27] px-3.5 py-2 text-[13px] font-medium text-[#F1F5F9] transition-colors hover:border-[#33465E] hover:bg-[#162130]"
          >
            <FileText className="h-4 w-4 text-[#A8B5C7]" />
            Report
          </button>

          <button
            type="button"
            onClick={() => navigate('/scanner')}
            className="inline-flex items-center gap-2 rounded-lg bg-[#14B8A6] px-4 py-2 text-[13px] font-semibold text-[#080D16] transition-colors hover:bg-[#2DD4BF]"
          >
            <Radar className="h-4 w-4" />
            New Scan
          </button>
        </div>
      </div>

      {/* Hero Row: Security Posture Gauge (5 cols) + 4 KPI Cards (7 cols) */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Security Posture Hero */}
        <div className="flex flex-col justify-between rounded-xl border border-[#253244] bg-[#111A27] p-5 xl:col-span-5">
          <div className="flex items-start justify-between gap-3">
            <div className="group relative flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
              <span>Security Posture Heuristic</span>
              <button
                type="button"
                className="text-[#75869B] hover:text-[#F1F5F9]"
                aria-label="Posture score methodology"
              >
                <Info className="h-3.5 w-3.5" />
              </button>
              <div className="pointer-events-none absolute left-0 top-6 z-20 hidden w-80 rounded-xl border border-[#253244] bg-[#0C121D] p-3.5 text-xs font-normal normal-case tracking-normal text-[#A8B5C7] shadow-2xl group-hover:pointer-events-auto group-hover:block group-focus-within:block">
                <div className="mb-1.5 font-semibold text-[#F1F5F9]">
                  Posture Score Methodology
                </div>
                <p>
                  Starts at 100 (capped at 99 when hosts exist) and subtracts penalties for open or acknowledged findings:
                </p>
                <ul className="mt-1.5 list-disc space-y-0.5 pl-4">
                  <li><span className="text-[#EF4444] font-medium">Critical</span>: −8.5 pts</li>
                  <li><span className="text-[#F97316] font-medium">High</span>: −3.2 pts</li>
                  <li><span className="text-[#EAB308] font-medium">Medium</span>: −0.9 pts</li>
                  <li><span className="text-[#22C55E] font-medium">Low</span>: −0.25 pts</li>
                </ul>
                <p className="mt-2 text-[11px] text-[#75869B]">
                  Floor: 12. Deterministic exposure heuristic — not a certified security rating.
                </p>
              </div>
            </div>
            <DeltaPill
              value={metrics.deltas.postureDelta}
              suffix=" pts"
              positiveIsGood
            />
          </div>

          <div className="my-4 flex items-center gap-5">
            <PostureRing score={metrics.postureScore} color={postureColor} />
            <div className="min-w-0 flex-1 space-y-1.5">
              <div className="flex items-center gap-2">
                <span
                  className="text-base font-semibold"
                  style={{ color: postureColor }}
                >
                  {postureCondition.label}
                </span>
              </div>
              <p className="text-[13px] leading-snug text-[#A8B5C7]">
                {postureCondition.note}
              </p>
              <p className="text-[11px] text-[#75869B]">
                Internal heuristic across {metrics.openFindingsCount} active findings
              </p>
            </div>
          </div>

          <div className="grid grid-cols-4 gap-2 border-t border-[#1B293A] pt-3.5 text-center">
            {metrics.severityDistribution.slice(0, 4).map((item) => (
              <div key={item.severity} className="rounded-lg bg-[#0C121D] py-2">
                <div
                  className="font-mono-tech text-base font-bold tabular-nums"
                  style={{ color: item.color }}
                >
                  {item.count}
                </div>
                <div className="mt-0.5 text-[11px] font-medium text-[#75869B]">
                  {item.label}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* 4 Telemetry KPIs */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:col-span-7">
          <button
            type="button"
            onClick={() => navigate('/assets')}
            className="flex flex-col justify-between rounded-xl border border-[#253244] bg-[#111A27] p-5 text-left transition-colors hover:border-[#33465E] hover:bg-[#162130]/60"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                Discovered Assets
              </span>
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#60A5FA]/12 text-[#60A5FA]">
                <Server className="h-4 w-4" />
              </div>
            </div>
            <div className="mt-4">
              <div className="font-mono-tech text-[34px] font-bold leading-none text-[#F1F5F9] tabular-nums">
                {metrics.totalAssets}
              </div>
              <div className="mt-2.5 flex items-center justify-between gap-2">
                <span className="text-xs text-[#A8B5C7]">
                  {metrics.onlineAssets} hosts online
                </span>
                <DeltaPill value={metrics.deltas.assetsDelta} positiveIsGood />
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => navigate('/assets')}
            className="flex flex-col justify-between rounded-xl border border-[#253244] bg-[#111A27] p-5 text-left transition-colors hover:border-[#33465E] hover:bg-[#162130]/60"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                Open Ports
              </span>
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#14B8A6]/12 text-[#14B8A6]">
                <Activity className="h-4 w-4" />
              </div>
            </div>
            <div className="mt-4">
              <div className="font-mono-tech text-[34px] font-bold leading-none text-[#F1F5F9] tabular-nums">
                {metrics.totalOpenPorts}
              </div>
              <div className="mt-2.5 flex items-center justify-between gap-2">
                <span className="text-xs text-[#A8B5C7]">Observed TCP/UDP</span>
                <DeltaPill value={metrics.deltas.portsDelta} />
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => navigate('/vulnerabilities')}
            className="flex flex-col justify-between rounded-xl border border-[#253244] bg-[#111A27] p-5 text-left transition-colors hover:border-[#33465E] hover:bg-[#162130]/60"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                Active Findings
              </span>
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#EAB308]/12 text-[#EAB308]">
                <ShieldCheck className="h-4 w-4" />
              </div>
            </div>
            <div className="mt-4">
              <div className="font-mono-tech text-[34px] font-bold leading-none text-[#F1F5F9] tabular-nums">
                {metrics.openFindingsCount}
              </div>
              <div className="mt-2.5 flex items-center justify-between gap-2">
                <span className="text-xs text-[#A8B5C7]">
                  {metrics.totalFindingsCount} total logged
                </span>
                <DeltaPill value={metrics.deltas.findingsDelta} />
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => navigate('/vulnerabilities?severity=critical')}
            className="flex flex-col justify-between rounded-xl border border-[#253244] bg-[#111A27] p-5 text-left transition-colors hover:border-[#EF4444]/40 hover:bg-[#162130]/60"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                Critical + High Risk
              </span>
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#EF4444]/12 text-[#EF4444]">
                <ShieldAlert className="h-4 w-4" />
              </div>
            </div>
            <div className="mt-4">
              <div className="font-mono-tech text-[34px] font-bold leading-none text-[#EF4444] tabular-nums">
                {criticalAndHigh}
              </div>
              <div className="mt-2.5 flex items-center justify-between gap-2">
                <span className="text-xs text-[#A8B5C7]">
                  {metrics.criticalCount} Critical · {metrics.highCount} High
                </span>
                <DeltaPill value={metrics.deltas.criticalHighDelta} />
              </div>
            </div>
          </button>
        </div>
      </div>

      {/* Main Analytics Row: Posture Trend (7 cols) + Severity & Exposed Services (5 cols) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Security Posture Trend Chart */}
        <div className="rounded-xl border border-[#253244] bg-[#111A27] p-5 lg:col-span-7">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-[#F1F5F9]">
                Security Posture &amp; Risk Trend
              </h2>
              <p className="mt-0.5 text-xs text-[#A8B5C7]">
                Heuristic posture progression vs. active findings across completed scans
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs text-[#A8B5C7]">
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-[#14B8A6]" />
                Posture Score
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-[#F97316]" />
                Active Findings
              </span>
            </div>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={metrics.postureTrend}
                margin={{ top: 10, right: 14, left: -12, bottom: 0 }}
              >
                <defs>
                  <linearGradient id="postureGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#14B8A6" stopOpacity={0.32} />
                    <stop offset="95%" stopColor="#14B8A6" stopOpacity={0.0} />
                  </linearGradient>
                  <linearGradient id="findingsGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#F97316" stopOpacity={0.2} />
                    <stop offset="95%" stopColor="#F97316" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#1B293A" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="dateLabel"
                  stroke="#75869B"
                  fontSize={12}
                  tickLine={false}
                  axisLine={{ stroke: '#253244' }}
                />
                <YAxis
                  stroke="#75869B"
                  fontSize={12}
                  tickLine={false}
                  axisLine={false}
                  domain={[0, 100]}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0C121D',
                    borderColor: '#253244',
                    borderRadius: '8px',
                    fontSize: '12px',
                    color: '#F1F5F9',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="score"
                  name="Posture Score"
                  stroke="#14B8A6"
                  strokeWidth={2.25}
                  fill="url(#postureGrad)"
                  dot={{ r: 3.5, fill: '#14B8A6', strokeWidth: 0 }}
                  activeDot={{ r: 5 }}
                />
                <Area
                  type="monotone"
                  dataKey="findings"
                  name="Active Findings"
                  stroke="#F97316"
                  strokeWidth={2}
                  fill="url(#findingsGrad)"
                  dot={{ r: 3, fill: '#F97316', strokeWidth: 0 }}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Severity Distribution + Most Exposed Services */}
        <div className="flex flex-col gap-4 lg:col-span-5">
          {/* Severity Distribution (Horizontal bars with counts) */}
          <div className="rounded-xl border border-[#253244] bg-[#111A27] p-5">
            <div className="mb-3.5 flex items-center justify-between">
              <h2 className="text-base font-semibold text-[#F1F5F9]">
                Severity Distribution
              </h2>
              <button
                type="button"
                onClick={() => navigate('/vulnerabilities')}
                className="text-xs font-medium text-[#14B8A6] hover:text-[#2DD4BF]"
              >
                Inspect all →
              </button>
            </div>
            <div className="space-y-2.5">
              {metrics.severityDistribution.map((entry) => (
                <div key={entry.severity} className="flex items-center gap-3 text-xs">
                  <span className="w-16 font-medium text-[#A8B5C7]">
                    {entry.label}
                  </span>
                  <div className="h-2 flex-1 overflow-hidden rounded-full bg-[#192638]">
                    <div
                      className="h-full rounded-full transition-all duration-300"
                      style={{
                        width: `${entry.count === 0 ? 0 : Math.max(8, (entry.count / maxSeverityCount) * 100)}%`,
                        backgroundColor: entry.color,
                      }}
                    />
                  </div>
                  <span className="font-mono-tech w-8 text-right font-semibold text-[#F1F5F9] tabular-nums">
                    {entry.count}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* Most Exposed Services */}
          <div className="flex-1 rounded-xl border border-[#253244] bg-[#111A27] p-5">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="text-base font-semibold text-[#F1F5F9]">
                Most Exposed Services
              </h2>
              <span className="text-xs text-[#75869B]">Hosts per port</span>
            </div>
            <div className="space-y-2.5">
              {metrics.exposedServices.slice(0, 5).map((svc) => (
                <div
                  key={`${svc.service}:${svc.port}`}
                  className="flex items-center justify-between gap-3 text-[13px]"
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span className="font-mono-tech rounded-md border border-[#253244] bg-[#162130] px-2 py-0.5 text-xs font-medium text-[#F1F5F9]">
                      {svc.port}
                    </span>
                    <span className="truncate font-medium text-[#F1F5F9]">
                      {svc.service}
                    </span>
                  </div>
                  <div className="flex items-center gap-3">
                    <div className="h-2 w-24 overflow-hidden rounded-full bg-[#192638]">
                      <div
                        className="h-full rounded-full"
                        style={{
                          width: `${Math.min(100, (svc.hostCount / Math.max(metrics.totalAssets, 1)) * 100 * 1.4)}%`,
                          backgroundColor: SEVERITY_COLORS[svc.maxSeverity],
                        }}
                      />
                    </div>
                    <span className="font-mono-tech w-9 text-right text-xs font-medium text-[#A8B5C7] tabular-nums">
                      {svc.hostCount}h
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Bottom Operational Row */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Highest-Risk Assets */}
        <div className="rounded-xl border border-[#253244] bg-[#111A27] p-5 lg:col-span-6">
          <div className="mb-4 flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-[#F1F5F9]">
                Highest-Risk Assets
              </h2>
              <p className="mt-0.5 text-xs text-[#A8B5C7]">
                Discovered hosts ordered by deterministic exposure score
              </p>
            </div>
            <button
              type="button"
              onClick={() => navigate('/topology')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#253244] bg-[#162130] px-3 py-1.5 text-xs font-medium text-[#F1F5F9] transition-colors hover:border-[#33465E]"
            >
              <Network className="h-3.5 w-3.5 text-[#60A5FA]" />
              Topology
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px]">
              <thead>
                <tr className="border-b border-[#1B293A] text-[11px] font-semibold uppercase tracking-wider text-[#75869B]">
                  <th className="pb-2.5 font-semibold">Host / IP</th>
                  <th className="pb-2.5 font-semibold">OS</th>
                  <th className="pb-2.5 text-center font-semibold">Ports</th>
                  <th className="pb-2.5 font-semibold">Risk</th>
                  <th className="pb-2.5 text-right font-semibold">Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B293A]">
                {metrics.topRiskAssets.map((asset) => (
                  <tr
                    key={asset.id}
                    onClick={() => navigate(`/assets?q=${encodeURIComponent(asset.ip)}`)}
                    className="cursor-pointer transition-colors hover:bg-[#162130]"
                  >
                    <td className="py-3 pr-2">
                      <div className="font-mono-tech font-semibold text-[#F1F5F9]">
                        {asset.ip}
                      </div>
                      <div className="truncate text-xs text-[#A8B5C7]">
                        {asset.hostname ?? 'Unresolved hostname'}
                      </div>
                    </td>
                    <td className="max-w-[160px] truncate py-3 pr-2 text-xs text-[#A8B5C7]">
                      {asset.osName ?? 'Unknown'}
                    </td>
                    <td className="py-3 text-center font-mono-tech text-[13px] text-[#F1F5F9] tabular-nums">
                      {asset.services.length}
                    </td>
                    <td className="py-3">
                      <SeverityBadge severity={asset.riskLevel} compact />
                    </td>
                    <td className="py-3 text-right font-mono-tech font-bold text-[#F1F5F9] tabular-nums">
                      {asset.riskScore}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* AI Security Brief + Prioritized Remediation + Recent Scans */}
        <div className="flex flex-col gap-4 lg:col-span-6">
          <div className="rounded-xl border border-[#253244] bg-[#111A27] p-5">
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Bot className="h-4 w-4 text-[#14B8A6]" />
                <h2 className="text-base font-semibold text-[#F1F5F9]">
                  AI Security Brief &amp; Prioritized Remediation
                </h2>
              </div>
              <button
                type="button"
                onClick={() => navigate('/analyst')}
                className="inline-flex items-center gap-1 text-xs font-medium text-[#14B8A6] hover:text-[#2DD4BF]"
              >
                Ask AI Analyst
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            <p className="rounded-lg border border-[#1B293A] bg-[#0C121D] p-3.5 text-[13px] leading-relaxed text-[#A8B5C7]">
              Across <strong className="text-[#F1F5F9]">{metrics.totalAssets} assets</strong> and{' '}
              <strong className="text-[#F1F5F9]">{metrics.totalOpenPorts} open ports</strong>,{' '}
              <strong className="text-[#EF4444]">
                {metrics.criticalCount} critical
              </strong>{' '}
              and{' '}
              <strong className="text-[#F97316]">{metrics.highCount} high</strong>{' '}
              findings require priority triage.{' '}
              {prioritizedRemediations[0]
                ? `Top priority: ${prioritizedRemediations[0].title} on ${prioritizedRemediations[0].assetIp}.`
                : 'No open remediation items remain.'}
            </p>

            <div className="mt-3.5 space-y-2">
              {prioritizedRemediations.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() =>
                    navigate(`/vulnerabilities?q=${encodeURIComponent(f.ruleId)}`)
                  }
                  className="flex w-full items-start justify-between gap-3 rounded-lg border border-[#1B293A] bg-[#162130]/60 px-3.5 py-2.5 text-left transition-colors hover:border-[#253244] hover:bg-[#162130]"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono-tech text-xs font-semibold text-[#14B8A6]">
                        P{f.remediationPriority}
                      </span>
                      <span className="truncate text-[13px] font-medium text-[#F1F5F9]">
                        {f.title}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate text-xs text-[#A8B5C7]">
                      <span className="font-mono-tech text-[#F1F5F9]">{f.assetIp}</span>
                      {f.port ? `:${f.port}` : ''} — {f.remediation}
                    </div>
                  </div>
                  <SeverityBadge severity={f.severity} compact />
                </button>
              ))}
            </div>
          </div>

          {/* Recent Scan Activity */}
          <div className="rounded-xl border border-[#253244] bg-[#111A27] p-5">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="text-base font-semibold text-[#F1F5F9]">
                Recent Scan Activity
              </h2>
              <button
                type="button"
                onClick={() => navigate('/history')}
                className="text-xs font-medium text-[#14B8A6] hover:text-[#2DD4BF]"
              >
                Full history →
              </button>
            </div>
            <div className="space-y-2">
              {recentScans.map((sc) => (
                <div
                  key={sc.id}
                  className="flex items-center justify-between gap-3 rounded-lg border border-[#1B293A] bg-[#0C121D] px-3.5 py-2.5 text-[13px]"
                >
                  <div className="min-w-0">
                    <div className="truncate font-medium text-[#F1F5F9]">
                      {sc.name}
                    </div>
                    <div className="mt-0.5 font-mono-tech text-xs text-[#A8B5C7]">
                      {sc.target} · {sc.hostsUp} hosts · {formatDuration(sc.durationSeconds)}
                    </div>
                  </div>
                  <span className="rounded-md border border-[#22C55E]/30 bg-[#22C55E]/10 px-2.5 py-0.5 text-[11px] font-semibold uppercase text-[#22C55E]">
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
