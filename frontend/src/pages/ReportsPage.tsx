import React, { useMemo } from 'react';
import { Download, FileSpreadsheet, Printer } from 'lucide-react';
import { useActiveDataset } from '@/store/useAppStore';
import { deriveDashboardMetrics, SEVERITY_ORDER } from '@/lib/metrics';
import { SeverityBadge } from '@/components/ui/Badges';

export const ReportsPage: React.FC = () => {
  const { isDemo, assets, findings, scans } = useActiveDataset();
  const metrics = useMemo(
    () => deriveDashboardMetrics(assets, findings, scans),
    [assets, findings, scans],
  );

  const orderedFindings = useMemo(
    () =>
      [...findings].sort((a, b) => {
        const diff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
        return diff !== 0 ? diff : a.remediationPriority - b.remediationPriority;
      }),
    [findings],
  );

  const latestScan = scans[scans.length - 1] ?? null;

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

  return (
    <div className="space-y-5">
      {/* Export Toolbar */}
      <div className="no-print flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F1F5F9]">
            Security Assessment Report
          </h1>
          <p className="text-xs text-[#94A3B8]">
            Export structured findings in JSON/CSV or print a formal PDF assessment report.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={exportJson}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#202C3C] bg-[#101722] px-3 py-2 text-xs font-medium text-[#F1F5F9] hover:border-[#2E3E54]"
          >
            <Download className="h-3.5 w-3.5 text-[#3B82F6]" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={exportCsv}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#202C3C] bg-[#101722] px-3 py-2 text-xs font-medium text-[#F1F5F9] hover:border-[#2E3E54]"
          >
            <FileSpreadsheet className="h-3.5 w-3.5 text-[#14B8A6]" />
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#14B8A6] px-3.5 py-2 text-xs font-semibold text-[#080C14] hover:bg-[#2DD4BF]"
          >
            <Printer className="h-3.5 w-3.5" />
            Print / Save PDF
          </button>
        </div>
      </div>

      {/* Printable Report Document */}
      <article className="print-only-light space-y-6 rounded-lg border border-[#202C3C] bg-[#101722] p-6 text-xs">
        {/* Title Banner */}
        <header className="border-b border-[#202C3C] pb-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-widest text-[#14B8A6]">
                SentinelX AI · Network Security Assessment Report
              </div>
              <h2 className="mt-1 text-xl font-bold">
                {latestScan?.name ?? 'Authorized Lab Network Assessment'}
              </h2>
              <p className="mt-1 text-[#94A3B8]">
                Generated: {new Date().toLocaleString()} · Data Source:{' '}
                {isDemo ? 'Demonstration Dataset' : 'Live Lab Scan Results'}
              </p>
            </div>
            <div className="rounded border border-[#202C3C] px-3 py-2 text-right">
              <div className="text-[10px] uppercase text-[#94A3B8]">
                Posture Score
              </div>
              <div className="font-mono-tech text-xl font-bold text-[#14B8A6]">
                {metrics.postureScore}/100
              </div>
            </div>
          </div>
        </header>

        {/* Executive Summary & Scope */}
        <section className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="rounded border border-[#202C3C] p-4">
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[#14B8A6]">
              1. Executive Summary
            </h3>
            <p className="leading-relaxed text-[#94A3B8]">
              This assessment evaluated <strong className="text-[#F1F5F9]">{metrics.totalAssets}</strong> discovered hosts and{' '}
              <strong className="text-[#F1F5F9]">{metrics.totalOpenPorts}</strong> open ports. A total of{' '}
              <strong className="text-[#F1F5F9]">{metrics.openFindingsCount}</strong> active findings were identified:{' '}
              {metrics.criticalCount} Critical, {metrics.highCount} High, {metrics.mediumCount} Medium, and {metrics.lowCount} Low.
            </p>
          </div>
          <div className="rounded border border-[#202C3C] p-4">
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[#14B8A6]">
              2. Scope &amp; Methodology
            </h3>
            <p className="leading-relaxed text-[#94A3B8]">
              Target scope: <code className="font-mono-tech">{latestScan?.target ?? 'Authorized Lab'}</code>.
              Methodology uses controlled Nmap host discovery, port scanning, and service banner enumeration (<code className="font-mono-tech">-sV</code>) followed by deterministic risk rules.
            </p>
          </div>
        </section>

        {/* Asset Inventory Summary */}
        <section>
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[#14B8A6]">
            3. Discovered Asset Inventory &amp; Open Services
          </h3>
          <div className="overflow-x-auto rounded border border-[#202C3C]">
            <table className="w-full text-left text-[11px]">
              <thead>
                <tr className="border-b border-[#202C3C] text-[#94A3B8]">
                  <th className="px-3 py-2">IP Address</th>
                  <th className="px-3 py-2">Hostname</th>
                  <th className="px-3 py-2">Operating System</th>
                  <th className="px-3 py-2">Open Ports / Services</th>
                  <th className="px-3 py-2">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#202C3C]/70">
                {assets.map((a) => (
                  <tr key={a.id}>
                    <td className="font-mono-tech px-3 py-2 font-medium">
                      {a.ip}
                    </td>
                    <td className="px-3 py-2">{a.hostname ?? 'Unknown'}</td>
                    <td className="px-3 py-2 text-[#94A3B8]">
                      {a.osName ?? 'Unknown'}
                    </td>
                    <td className="font-mono-tech px-3 py-2">
                      {a.services.map((s) => `${s.port}/${s.service}`).join(', ') || 'None'}
                    </td>
                    <td className="px-3 py-2 uppercase">{a.riskLevel}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Findings & Remediation Plan */}
        <section>
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[#14B8A6]">
            4. Prioritized Findings &amp; Remediation Plan
          </h3>
          <div className="space-y-2.5">
            {orderedFindings.map((f) => (
              <div
                key={f.id}
                className="rounded border border-[#202C3C] p-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold">
                    P{f.remediationPriority} · {f.title}
                  </span>
                  <SeverityBadge severity={f.severity} compact />
                </div>
                <div className="mt-1 font-mono-tech text-[11px] text-[#94A3B8]">
                  Target: {f.assetIp}
                  {f.port ? `:${f.port}` : ''} · Classification: {f.classification}
                </div>
                <p className="mt-1.5 text-[11px] text-[#94A3B8]">
                  <strong>Evidence:</strong> {f.evidence}
                </p>
                <p className="mt-1 text-[11px]">
                  <strong>Remediation:</strong> {f.remediation}
                </p>
              </div>
            ))}
          </div>
        </section>

        {/* Limitations */}
        <section className="rounded border border-[#202C3C] p-4 text-[11px] text-[#94A3B8]">
          <strong className="text-[#F1F5F9]">5. Assessment Limitations:</strong>{' '}
          Passive or unauthenticated Nmap service enumeration identifies exposed ports and version banners; it does not perform intrusive exploitation or credentialed configuration audits. Unverified version matches require manual patch-level verification.
        </section>
      </article>
    </div>
  );
};
