import React, { useMemo } from 'react';
import { Download, FileSpreadsheet, Printer } from 'lucide-react';
import { useAssessmentContext } from '@/hooks/useAssessmentContext';
import { deriveDashboardMetrics, SEVERITY_ORDER } from '@/lib/metrics';
import { SentinelLogo } from '@/components/ui/SentinelLogo';

export const ReportsPage: React.FC = () => {
  const {
    isDemo,
    activeScan: latestScan,
    assets,
    findings,
    scans,
    isLoading,
    isSnapshotValid,
  } = useAssessmentContext();
  const rawMetrics = useMemo(
    () => deriveDashboardMetrics(assets, findings, scans),
    [assets, findings, scans],
  );
  // For an individual completed assessment with a valid snapshot, use its stored postureScore
  const metrics = useMemo(() => {
    if (isSnapshotValid && latestScan?.status === 'completed' && typeof latestScan.postureScore === 'number') {
      return { ...rawMetrics, postureScore: latestScan.postureScore };
    }
    return rawMetrics;
  }, [rawMetrics, isSnapshotValid, latestScan]);

  const orderedFindings = useMemo(
    () =>
      [...findings].sort((a, b) => {
        const diff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
        return diff !== 0 ? diff : a.remediationPriority - b.remediationPriority;
      }),
    [findings],
  );

  const exportJson = () => {
    const payload = {
      generatedAt: new Date().toISOString(),
      environment: isDemo ? 'demonstration' : 'live',
      summary: {
        postureScore: metrics.postureScore,
        totalAssets: metrics.totalAssets,
        totalOpenPorts: metrics.totalOpenPorts,
        openFindingsCount: metrics.openFindingsCount,
        criticalCount: metrics.criticalCount,
        highCount: metrics.highCount,
      },
      latestScan,
      assets,
      findings: orderedFindings,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelx-security-report-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportCsv = () => {
    const escapeCsv = (val: string | number | null | undefined) => {
      const s = String(val ?? '');
      return `"${s.replace(/"/g, '""')}"`;
    };
    const headers = [
      'Rule ID',
      'Severity',
      'Classification',
      'Status',
      'Asset IP',
      'Hostname',
      'Port',
      'Service',
      'Title',
      'Evidence',
      'Remediation',
    ];
    const rows = orderedFindings.map((f) =>
      [
        f.ruleId,
        f.severity,
        f.classification,
        f.status,
        f.assetIp,
        f.assetHostname ?? '',
        f.port ?? '',
        f.service ?? '',
        f.title,
        f.evidence,
        f.remediation,
      ]
        .map(escapeCsv)
        .join(','),
    );
    const csv = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelx-findings-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const severityBadgeDocClass = (sev: string) => {
    switch (sev) {
      case 'critical':
        return 'border-red-600 bg-red-50 text-red-800';
      case 'high':
        return 'border-orange-600 bg-orange-50 text-orange-800';
      case 'medium':
        return 'border-amber-600 bg-amber-50 text-amber-800';
      case 'low':
        return 'border-emerald-600 bg-emerald-50 text-emerald-800';
      default:
        return 'border-blue-600 bg-blue-50 text-blue-800';
    }
  };

  return (
    <div className="space-y-6">
      {/* Export Toolbar */}
      <div className="no-print flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-[26px] font-semibold tracking-tight text-[#F1F5F9] sm:text-[28px]">
            Security Assessment Report
          </h1>
          <p className="mt-1 text-sm text-[#A8B5C7]">
            Formal document preview — export machine-readable JSON/CSV or print directly to PDF.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={exportJson}
            disabled={isLoading || !isSnapshotValid}
            className="inline-flex items-center gap-2 rounded-lg border border-[#253244] bg-[#111A27] px-3.5 py-2 text-[13px] font-medium text-[#F1F5F9] transition-colors hover:border-[#33465E] hover:bg-[#162130] disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Download className="h-4 w-4 text-[#60A5FA]" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={exportCsv}
            disabled={isLoading || !isSnapshotValid}
            className="inline-flex items-center gap-2 rounded-lg border border-[#253244] bg-[#111A27] px-3.5 py-2 text-[13px] font-medium text-[#F1F5F9] transition-colors hover:border-[#33465E] hover:bg-[#162130] disabled:cursor-not-allowed disabled:opacity-50"
          >
            <FileSpreadsheet className="h-4 w-4 text-[#14B8A6]" />
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            disabled={isLoading || !isSnapshotValid}
            className="inline-flex items-center gap-2 rounded-lg bg-[#14B8A6] px-4 py-2 text-[13px] font-semibold text-[#080D16] transition-colors hover:bg-[#2DD4BF] disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Printer className="h-4 w-4" />
            Print / Save PDF
          </button>
        </div>
      </div>

      {/* Document Sheet Preview */}
      <article className="print-only-light mx-auto max-w-5xl space-y-7 rounded-xl border border-slate-300 bg-white p-6 text-slate-900 shadow-2xl sm:p-10">
        {/* Title Header */}
        <header className="border-b-2 border-slate-200 pb-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex items-start gap-3.5">
              <SentinelLogo size={36} className="no-print shrink-0" />
              <div>
                <div className="text-xs font-bold uppercase tracking-widest text-teal-700">
                  SentinelX AI · Network Security Assessment
                </div>
                <h2 className="mt-1 text-2xl font-bold tracking-tight text-slate-900">
                  {latestScan?.name ?? 'Authorized Lab Network Assessment'}
                </h2>
                <p className="mt-1.5 text-xs text-slate-600">
                  Generated: {new Date().toLocaleString()} · Environment:{' '}
                  <strong>{isDemo ? 'Demonstration Dataset' : 'Live Lab Scan Results'}</strong>
                  {latestScan ? ` · Scan ID: ${latestScan.id}` : ''}
                </p>
              </div>
            </div>

            <div className="rounded-lg border border-slate-300 bg-slate-50 px-4 py-2.5 text-right">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Posture Heuristic
              </div>
              <div className="font-mono-tech text-2xl font-bold text-slate-900">
                {metrics.postureScore}
                <span className="text-sm font-normal text-slate-500"> / 100</span>
              </div>
            </div>
          </div>
        </header>

        {/* Executive Summary & Scope */}
        <section className="grid grid-cols-1 gap-5 md:grid-cols-2">
          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4">
            <h3 className="mb-2 text-xs font-bold uppercase tracking-wider text-teal-800">
              1. Executive Summary
            </h3>
            <p className="text-[13px] leading-relaxed text-slate-700">
              This assessment evaluated <strong>{metrics.totalAssets}</strong> discovered hosts and{' '}
              <strong>{metrics.totalOpenPorts}</strong> open ports. A total of{' '}
              <strong>{metrics.openFindingsCount}</strong> active findings were recorded:{' '}
              <strong>{metrics.criticalCount} Critical</strong>,{' '}
              <strong>{metrics.highCount} High</strong>,{' '}
              <strong>{metrics.mediumCount} Medium</strong>, and{' '}
              <strong>{metrics.lowCount} Low</strong>.
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4">
            <h3 className="mb-2 text-xs font-bold uppercase tracking-wider text-teal-800">
              2. Scope &amp; Methodology
            </h3>
            <p className="text-[13px] leading-relaxed text-slate-700">
              Target scope:{' '}
              <code className="font-mono-tech rounded bg-slate-200 px-1.5 py-0.5 text-xs text-slate-900">
                {latestScan?.target ?? 'Authorized Lab'}
              </code>
              . Methodology applies controlled Nmap host discovery, port scanning, and service banner enumeration (<code className="font-mono-tech text-xs">-sV</code>) followed by deterministic risk rules.
            </p>
          </div>
        </section>

        {/* Severity Summary Row */}
        <section>
          <h3 className="mb-2.5 text-xs font-bold uppercase tracking-wider text-teal-800">
            3. Severity Distribution
          </h3>
          <div className="grid grid-cols-5 gap-2.5 text-center">
            {metrics.severityDistribution.map((item) => (
              <div
                key={item.severity}
                className="rounded-lg border border-slate-200 bg-slate-50 py-2.5"
              >
                <div className="font-mono-tech text-lg font-bold text-slate-900">
                  {item.count}
                </div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-600">
                  {item.label}
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Asset Inventory Summary */}
        <section>
          <h3 className="mb-2.5 text-xs font-bold uppercase tracking-wider text-teal-800">
            4. Discovered Asset Inventory &amp; Open Services
          </h3>
          <div className="overflow-x-auto rounded-lg border border-slate-300">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-300 bg-slate-100 text-[11px] font-semibold uppercase text-slate-700">
                  <th className="px-3 py-2.5">IP Address</th>
                  <th className="px-3 py-2.5">Hostname</th>
                  <th className="px-3 py-2.5">Operating System</th>
                  <th className="px-3 py-2.5">Open Ports / Services</th>
                  <th className="px-3 py-2.5 text-right">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {assets.map((a) => (
                  <tr key={a.id} className="break-inside-avoid">
                    <td className="font-mono-tech px-3 py-2 font-semibold text-slate-900">
                      {a.ip}
                    </td>
                    <td className="px-3 py-2 text-slate-800">{a.hostname ?? 'Unknown'}</td>
                    <td className="px-3 py-2 text-slate-600">
                      {a.osName ?? 'Unknown'}
                    </td>
                    <td className="font-mono-tech px-3 py-2 text-slate-800">
                      {a.services.map((s) => `${s.port}/${s.service}`).join(', ') || 'None'}
                    </td>
                    <td className="px-3 py-2 text-right font-semibold uppercase text-slate-900">
                      {a.riskLevel}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Findings & Remediation Plan */}
        <section>
          <h3 className="mb-2.5 text-xs font-bold uppercase tracking-wider text-teal-800">
            5. Prioritized Findings &amp; Remediation Plan
          </h3>
          <div className="space-y-3">
            {orderedFindings.map((f) => (
              <div
                key={f.id}
                className="break-inside-avoid rounded-lg border border-slate-300 bg-white p-3.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[13px] font-bold text-slate-900">
                    P{f.remediationPriority} · {f.title}
                  </span>
                  <span
                    className={`rounded border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${severityBadgeDocClass(
                      f.severity,
                    )}`}
                  >
                    {f.severity}
                  </span>
                </div>
                <div className="mt-1 font-mono-tech text-[11px] text-slate-600">
                  Target: {f.assetIp}
                  {f.port ? `:${f.port}` : ''} · Classification: {f.classification} · Status: {f.status}
                </div>
                <p className="mt-2 text-xs text-slate-700">
                  <strong>Evidence:</strong> {f.evidence}
                </p>
                <p className="mt-1 text-xs text-slate-900">
                  <strong>Remediation:</strong> {f.remediation}
                </p>
              </div>
            ))}
          </div>
        </section>

        {/* Limitations */}
        <section className="rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs leading-relaxed text-slate-700">
          <strong className="text-slate-900">6. Assessment Limitations:</strong>{' '}
          Passive or unauthenticated Nmap service enumeration identifies exposed ports and version banners; it does not perform intrusive exploitation or credentialed configuration audits. Unverified version matches require independent patch-level verification, and the posture score is an internal heuristic rather than a certified rating.
        </section>
      </article>
    </div>
  );
};
