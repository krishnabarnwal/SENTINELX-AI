import React, { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Search, ShieldAlert } from 'lucide-react';
import { useActiveDataset, useAppStore } from '@/store/useAppStore';
import { apiClient } from '@/api/client';
import type {
  EvidenceClassification,
  Finding,
  FindingStatus,
  Severity,
} from '@/types/security';
import {
  ClassificationBadge,
  FindingStatusBadge,
  SeverityBadge,
} from '@/components/ui/Badges';
import { EmptyState } from '@/components/ui/EmptyState';
import { SEVERITY_COLORS, SEVERITY_ORDER } from '@/lib/metrics';

export const VulnerabilitiesPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const { isDemo, findings, assets } = useActiveDataset();
  const updateFindingStatus = useAppStore((s) => s.updateFindingStatus);

  const [query, setQuery] = useState(searchParams.get('q') ?? '');
  const [severityFilter, setSeverityFilter] = useState<string>(
    searchParams.get('severity') ?? 'all',
  );
  const [classificationFilter, setClassificationFilter] = useState<string>('all');
  const [assetFilter, setAssetFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);

  useEffect(() => {
    const q = searchParams.get('q');
    const sev = searchParams.get('severity');
    if (q !== null) setQuery(q);
    if (sev !== null) setSeverityFilter(sev);
  }, [searchParams]);

  const severityCounts = useMemo(() => {
    const counts: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    for (const f of findings) counts[f.severity] += 1;
    return counts;
  }, [findings]);

  const filteredFindings = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings
      .filter((f) => {
        if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
        if (classificationFilter !== 'all' && f.classification !== classificationFilter)
          return false;
        if (assetFilter !== 'all' && f.assetIp !== assetFilter) return false;
        if (statusFilter !== 'all' && f.status !== statusFilter) return false;
        if (!q) return true;
        return (
          f.title.toLowerCase().includes(q) ||
          f.assetIp.toLowerCase().includes(q) ||
          (f.assetHostname ?? '').toLowerCase().includes(q) ||
          (f.service ?? '').toLowerCase().includes(q) ||
          f.ruleId.toLowerCase().includes(q) ||
          (f.cveId ?? '').toLowerCase().includes(q) ||
          f.evidence.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
        if (sevDiff !== 0) return sevDiff;
        return a.remediationPriority - b.remediationPriority;
      });
  }, [
    findings,
    query,
    severityFilter,
    classificationFilter,
    assetFilter,
    statusFilter,
  ]);

  const selectedFinding: Finding | null = useMemo(() => {
    if (filteredFindings.length === 0) return null;
    return (
      filteredFindings.find((f) => f.id === selectedFindingId) ??
      filteredFindings[0]
    );
  }, [filteredFindings, selectedFindingId]);

  const handleStatusChange = async (finding: Finding, newStatus: FindingStatus) => {
    updateFindingStatus(finding.id, newStatus);
    if (!isDemo) {
      try {
        await apiClient.updateFindingStatus(finding.id, newStatus);
      } catch {
        // Store remains updated locally; backend sync will retry when available
      }
    }
  };

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F1F5F9]">
            Vulnerability &amp; Exposure Intelligence
          </h1>
          <p className="text-xs text-[#94A3B8]">
            Evidence-based findings separating confirmed observations, configuration risks, and unverified version correlations.
          </p>
        </div>
      </div>

      {/* Clickable Severity Summary Strip */}
      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-6">
        <button
          type="button"
          onClick={() => setSeverityFilter('all')}
          className={`rounded-md border px-3 py-2 text-left transition-colors ${
            severityFilter === 'all'
              ? 'border-[#14B8A6] bg-[#14B8A6]/10'
              : 'border-[#202C3C] bg-[#101722] hover:border-[#2E3E54]'
          }`}
        >
          <div className="text-[10px] uppercase tracking-wider text-[#94A3B8]">All</div>
          <div className="font-mono-tech text-lg font-bold text-[#F1F5F9]">
            {findings.length}
          </div>
        </button>

        {(['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map((sev) => (
          <button
            key={sev}
            type="button"
            onClick={() => setSeverityFilter(severityFilter === sev ? 'all' : sev)}
            className={`rounded-md border px-3 py-2 text-left transition-colors ${
              severityFilter === sev
                ? 'border-[#14B8A6] bg-[#14B8A6]/10'
                : 'border-[#202C3C] bg-[#101722] hover:border-[#2E3E54]'
            }`}
          >
            <div className="text-[10px] uppercase tracking-wider text-[#94A3B8]">
              {sev}
            </div>
            <div
              className="font-mono-tech text-lg font-bold"
              style={{ color: SEVERITY_COLORS[sev] }}
            >
              {severityCounts[sev]}
            </div>
          </button>
        ))}
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2.5 rounded-lg border border-[#202C3C] bg-[#101722] p-3">
        <div className="flex min-w-[210px] flex-1 items-center gap-2 rounded-md border border-[#202C3C] bg-[#0B101A] px-2.5 py-1.5">
          <Search className="h-3.5 w-3.5 text-[#94A3B8]" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search finding title, IP, service, rule ID, evidence..."
            className="w-full bg-transparent text-xs text-[#F1F5F9] placeholder-[#94A3B8] focus:outline-none"
          />
        </div>

        <select
          value={classificationFilter}
          onChange={(e) => setClassificationFilter(e.target.value)}
          className="rounded-md border border-[#202C3C] bg-[#0B101A] px-2.5 py-1.5 text-xs text-[#F1F5F9] focus:outline-none"
          aria-label="Filter by evidence classification"
        >
          <option value="all">All Classifications</option>
          {(
            [
              ['configuration_risk', 'Configuration Risk'],
              ['confirmed_observation', 'Confirmed Observation'],
              ['potential_vulnerability', 'Potential Vulnerability'],
              ['verified_vulnerability', 'Verified Vulnerability'],
              ['insufficient_evidence', 'Insufficient Evidence'],
            ] as Array<[EvidenceClassification, string]>
          ).map(([k, label]) => (
            <option key={k} value={k}>
              {label}
            </option>
          ))}
        </select>

        <select
          value={assetFilter}
          onChange={(e) => setAssetFilter(e.target.value)}
          className="font-mono-tech rounded-md border border-[#202C3C] bg-[#0B101A] px-2.5 py-1.5 text-xs text-[#F1F5F9] focus:outline-none"
          aria-label="Filter by asset"
        >
          <option value="all">All Assets</option>
          {assets.map((a) => (
            <option key={a.id} value={a.ip}>
              {a.ip}
            </option>
          ))}
        </select>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-md border border-[#202C3C] bg-[#0B101A] px-2.5 py-1.5 text-xs text-[#F1F5F9] focus:outline-none"
          aria-label="Filter by finding status"
        >
          <option value="all">All Statuses</option>
          <option value="open">Open</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="remediated">Remediated</option>
          <option value="false_positive">False Positive</option>
        </select>
      </div>

      {/* Master-Detail View */}
      {filteredFindings.length === 0 ? (
        <EmptyState
          title="No findings match the current filters"
          description="Clear one or more filters to view recorded security observations and risks."
          icon={<ShieldAlert className="h-5 w-5" />}
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          {/* Findings List */}
          <div className="max-h-[640px] space-y-2 overflow-y-auto pr-1 lg:col-span-6">
            {filteredFindings.map((f) => {
              const active = selectedFinding?.id === f.id;
              return (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setSelectedFindingId(f.id)}
                  className={`w-full rounded-lg border p-3.5 text-left transition-colors ${
                    active
                      ? 'border-[#14B8A6] bg-[#151E2B]'
                      : 'border-[#202C3C] bg-[#101722] hover:border-[#2E3E54]'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="text-xs font-semibold text-[#F1F5F9]">
                      {f.title}
                    </span>
                    <SeverityBadge severity={f.severity} compact />
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px] text-[#94A3B8]">
                    <span className="font-mono-tech text-[#F1F5F9]">
                      {f.assetIp}
                      {f.port ? `:${f.port}` : ''}
                    </span>
                    <span>·</span>
                    <span>{f.service ?? 'host'}</span>
                    <span>·</span>
                    <FindingStatusBadge status={f.status} />
                  </div>
                </button>
              );
            })}
          </div>

          {/* Detail Panel */}
          {selectedFinding && (
            <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-5 lg:col-span-6">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#202C3C] pb-4">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={selectedFinding.severity} />
                    <ClassificationBadge
                      classification={selectedFinding.classification}
                    />
                    <span className="font-mono-tech rounded border border-[#202C3C] bg-[#0B101A] px-2 py-0.5 text-[10px] text-[#94A3B8]">
                      {selectedFinding.ruleId}
                    </span>
                  </div>
                  <h2 className="mt-2.5 text-base font-semibold text-[#F1F5F9]">
                    {selectedFinding.title}
                  </h2>
                  <div className="mt-1 text-xs text-[#94A3B8]">
                    Host:{' '}
                    <span className="font-mono-tech text-[#F1F5F9]">
                      {selectedFinding.assetIp}
                    </span>{' '}
                    {selectedFinding.assetHostname
                      ? `(${selectedFinding.assetHostname})`
                      : ''}
                    {selectedFinding.port
                      ? ` · Port ${selectedFinding.port}/${selectedFinding.protocol ?? 'tcp'}`
                      : ''}
                  </div>
                </div>

                <div>
                  <label className="mb-1 block text-[10px] uppercase tracking-wider text-[#94A3B8]">
                    Status
                  </label>
                  <select
                    value={selectedFinding.status}
                    onChange={(e) =>
                      handleStatusChange(
                        selectedFinding,
                        e.target.value as FindingStatus,
                      )
                    }
                    className="rounded-md border border-[#202C3C] bg-[#0B101A] px-2.5 py-1.5 text-xs text-[#F1F5F9] focus:border-[#14B8A6] focus:outline-none"
                  >
                    <option value="open">Open</option>
                    <option value="acknowledged">Acknowledged</option>
                    <option value="remediated">Remediated</option>
                    <option value="false_positive">False Positive</option>
                  </select>
                </div>
              </div>

              <div className="mt-4 space-y-4 text-xs">
                {/* Metadata row */}
                <div className="grid grid-cols-3 gap-2.5 rounded-md border border-[#202C3C] bg-[#0B101A] p-3">
                  <div>
                    <div className="text-[10px] uppercase text-[#94A3B8]">
                      Confidence
                    </div>
                    <div className="mt-0.5 font-medium capitalize text-[#F1F5F9]">
                      {selectedFinding.confidence}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase text-[#94A3B8]">
                      CVE Reference
                    </div>
                    <div className="font-mono-tech mt-0.5 text-[#F1F5F9]">
                      {selectedFinding.cveId ?? 'Not assigned (Config/Obs)'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase text-[#94A3B8]">
                      CVSS Score
                    </div>
                    <div className="font-mono-tech mt-0.5 text-[#F1F5F9]">
                      {selectedFinding.cvssScore != null
                        ? `${selectedFinding.cvssScore} (${selectedFinding.cvssSource ?? 'NVD'})`
                        : 'Not scored'}
                    </div>
                  </div>
                </div>

                {/* Evidence */}
                <div>
                  <h3 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                    Observed Scan Evidence
                  </h3>
                  <div className="rounded-md border border-[#202C3C] bg-[#080C14] p-3 font-mono-tech text-[11px] leading-relaxed text-[#F1F5F9]">
                    {selectedFinding.evidence}
                  </div>
                </div>

                {/* Potential Impact */}
                <div>
                  <h3 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                    Potential Impact
                  </h3>
                  <p className="leading-relaxed text-[#94A3B8]">
                    {selectedFinding.impact}
                  </p>
                </div>

                {/* Remediation */}
                <div>
                  <h3 className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-[#14B8A6]">
                    Recommended Remediation (Priority P{selectedFinding.remediationPriority})
                  </h3>
                  <div className="rounded-md border border-[#14B8A6]/25 bg-[#14B8A6]/8 p-3 leading-relaxed text-[#F1F5F9]">
                    {selectedFinding.remediation}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
