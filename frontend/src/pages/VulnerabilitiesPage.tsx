import React, { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Check, Copy, ExternalLink, Search, ShieldAlert } from 'lucide-react';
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
  const [copiedEvidence, setCopiedEvidence] = useState(false);
  const [notesDraft, setNotesDraft] = useState('');
  const [evidenceDraft, setEvidenceDraft] = useState('');
  const [notesSavedMsg, setNotesSavedMsg] = useState<string | null>(null);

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

  useEffect(() => {
    setNotesDraft(selectedFinding?.analystNotes ?? '');
    setEvidenceDraft(selectedFinding?.verificationEvidence ?? '');
    setNotesSavedMsg(null);
  }, [selectedFinding?.id, selectedFinding?.analystNotes, selectedFinding?.verificationEvidence]);

  const handleStatusChange = async (
    finding: Finding,
    newStatus: FindingStatus,
    notes?: string,
    evidence?: string,
  ) => {
    const nextNotes = notes !== undefined ? notes : finding.analystNotes;
    const nextEvidence = evidence !== undefined ? evidence : finding.verificationEvidence;
    updateFindingStatus(finding.id, newStatus, nextNotes, nextEvidence);
    if (!isDemo) {
      try {
        await apiClient.updateFindingStatus(finding.id, newStatus, nextNotes, nextEvidence);
      } catch {
        // Store remains updated locally; backend sync will retry when available
      }
    }
    setNotesSavedMsg('Review record saved.');
    setTimeout(() => setNotesSavedMsg(null), 2000);
  };

  const handleCopyEvidence = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedEvidence(true);
      setTimeout(() => setCopiedEvidence(false), 1800);
    } catch {
      // ignore clipboard restrictions
    }
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-[26px] font-semibold tracking-tight text-[#F1F5F9] sm:text-[28px]">
            Vulnerability &amp; Exposure Intelligence
          </h1>
          <p className="mt-1 text-sm text-[#A8B5C7]">
            Evidence-based findings separating confirmed observations, configuration risks, and unverified version correlations.
          </p>
        </div>
      </div>

      {/* Clickable Severity Summary Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-6">
        <button
          type="button"
          onClick={() => setSeverityFilter('all')}
          className={`rounded-xl border px-4 py-3 text-left transition-colors ${
            severityFilter === 'all'
              ? 'border-[#14B8A6] bg-[#14B8A6]/10'
              : 'border-[#253244] bg-[#111A27] hover:border-[#33465E]'
          }`}
        >
          <div className="text-[11px] font-semibold uppercase tracking-wider text-[#75869B]">
            All
          </div>
          <div className="mt-1 font-mono-tech text-2xl font-bold text-[#F1F5F9] tabular-nums">
            {findings.length}
          </div>
        </button>

        {(['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map((sev) => (
          <button
            key={sev}
            type="button"
            onClick={() => setSeverityFilter(severityFilter === sev ? 'all' : sev)}
            className={`rounded-xl border px-4 py-3 text-left transition-colors ${
              severityFilter === sev
                ? 'border-[#14B8A6] bg-[#14B8A6]/10'
                : 'border-[#253244] bg-[#111A27] hover:border-[#33465E]'
            }`}
          >
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[#75869B]">
              {sev}
            </div>
            <div
              className="mt-1 font-mono-tech text-2xl font-bold tabular-nums"
              style={{ color: SEVERITY_COLORS[sev] }}
            >
              {severityCounts[sev]}
            </div>
          </button>
        ))}
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2.5 rounded-xl border border-[#253244] bg-[#111A27] p-3.5">
        <div className="flex min-w-[220px] flex-1 items-center gap-2 rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-2">
          <Search className="h-4 w-4 text-[#75869B]" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search finding title, IP, service, rule ID, CVE, or evidence..."
            className="w-full bg-transparent text-[13px] text-[#F1F5F9] placeholder-[#75869B] focus:outline-none"
          />
        </div>

        <select
          value={classificationFilter}
          onChange={(e) => setClassificationFilter(e.target.value)}
          className="rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-2 text-[13px] text-[#F1F5F9] focus:outline-none"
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
          className="font-mono-tech rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-2 text-[13px] text-[#F1F5F9] focus:outline-none"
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
          className="rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-2 text-[13px] text-[#F1F5F9] focus:outline-none"
          aria-label="Filter by finding status"
        >
          <option value="all">All Statuses</option>
          <option value="open">Open</option>
          <option value="under_review">Under Review</option>
          <option value="remediation_planned">Remediation Planned</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="remediated">Resolved (Evidenced)</option>
          <option value="accepted_risk">Accepted Risk</option>
          <option value="false_positive">Not Applicable / FP</option>
        </select>
      </div>

      {/* Master-Detail View */}
      {filteredFindings.length === 0 ? (
        <EmptyState
          title="No findings match the current filters"
          description="Clear one or more filters to view recorded security observations and risks."
          icon={<ShieldAlert className="h-6 w-6 text-[#14B8A6]" />}
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          {/* Findings List */}
          <div className="max-h-[680px] space-y-2.5 overflow-y-auto pr-1 lg:col-span-5">
            {filteredFindings.map((f) => {
              const active = selectedFinding?.id === f.id;
              return (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setSelectedFindingId(f.id)}
                  className={`w-full rounded-xl border p-4 text-left transition-colors ${
                    active
                      ? 'border-[#14B8A6] bg-[#162130]'
                      : 'border-[#253244] bg-[#111A27] hover:border-[#33465E]'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2.5">
                    <span className="text-[13.5px] font-semibold leading-snug text-[#F1F5F9]">
                      {f.title}
                    </span>
                    <SeverityBadge severity={f.severity} compact />
                  </div>
                  <div className="mt-2.5 flex flex-wrap items-center gap-2 text-xs text-[#A8B5C7]">
                    <span className="font-mono-tech font-medium text-[#F1F5F9]">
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
            <div className="rounded-xl border border-[#253244] bg-[#111A27] p-6 lg:col-span-7">
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#1B293A] pb-5">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={selectedFinding.severity} />
                    <ClassificationBadge
                      classification={selectedFinding.classification}
                    />
                    <span className="font-mono-tech rounded-md border border-[#253244] bg-[#0C121D] px-2 py-0.5 text-[11px] text-[#A8B5C7]">
                      {selectedFinding.ruleId}
                    </span>
                  </div>
                  <h2 className="mt-3 text-lg font-semibold leading-snug text-[#F1F5F9]">
                    {selectedFinding.title}
                  </h2>
                  <div className="mt-1.5 text-[13px] text-[#A8B5C7]">
                    Host:{' '}
                    <span className="font-mono-tech font-medium text-[#F1F5F9]">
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
                  <label className="mb-1 block text-[11px] font-semibold uppercase tracking-wider text-[#75869B]">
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
                    className="rounded-lg border border-[#253244] bg-[#0C121D] px-3 py-2 text-[13px] text-[#F1F5F9] focus:border-[#14B8A6] focus:outline-none"
                  >
                    <option value="open">Open</option>
                    <option value="under_review">Under Review</option>
                    <option value="remediation_planned">Remediation Planned</option>
                    <option value="acknowledged">Acknowledged</option>
                    <option value="remediated">Resolved (Evidenced)</option>
                    <option value="accepted_risk">Accepted Risk</option>
                    <option value="false_positive">Not Applicable / FP</option>
                  </select>
                </div>
              </div>

              <div className="mt-5 space-y-5 text-[13px]">
                {/* Metadata strip */}
                <div className="grid grid-cols-1 gap-3 rounded-xl border border-[#1B293A] bg-[#0C121D] p-4 sm:grid-cols-3">
                  <div>
                    <div className="text-[11px] font-medium uppercase text-[#75869B]">
                      Confidence
                    </div>
                    <div className="mt-1 font-semibold capitalize text-[#F1F5F9]">
                      {selectedFinding.confidence}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] font-medium uppercase text-[#75869B]">
                      CVE Reference
                    </div>
                    <div className="font-mono-tech mt-1 text-[#F1F5F9]">
                      {selectedFinding.cveId ?? 'Not assigned (Config/Obs)'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] font-medium uppercase text-[#75869B]">
                      CVSS Score
                    </div>
                    <div className="font-mono-tech mt-1 text-[#F1F5F9]">
                      {selectedFinding.cvssScore != null
                        ? `${selectedFinding.cvssScore} (${selectedFinding.cvssSource ?? 'NVD'})`
                        : 'Not scored'}
                    </div>
                  </div>
                </div>

                {/* First-seen / Last-seen */}
                {(selectedFinding.firstSeen || selectedFinding.lastSeen || selectedFinding.detectedAt) && (
                  <div className="flex flex-wrap gap-4 text-xs text-[#75869B]">
                    <span>
                      First seen:{' '}
                      <span className="font-mono-tech text-[#A8B5C7]">
                        {new Date(selectedFinding.firstSeen ?? selectedFinding.detectedAt).toLocaleString()}
                      </span>
                    </span>
                    {selectedFinding.lastSeen && (
                      <span>
                        Last seen:{' '}
                        <span className="font-mono-tech text-[#A8B5C7]">
                          {new Date(selectedFinding.lastSeen).toLocaleString()}
                        </span>
                      </span>
                    )}
                  </div>
                )}

                {/* Evidence */}
                <div>
                  <div className="mb-2 flex items-center justify-between">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                      Observed Scan Evidence
                    </h3>
                    <button
                      type="button"
                      onClick={() => handleCopyEvidence(selectedFinding.evidence)}
                      className="inline-flex items-center gap-1 rounded-md border border-[#253244] bg-[#0C121D] px-2 py-1 text-[11px] text-[#A8B5C7] hover:text-[#F1F5F9]"
                    >
                      {copiedEvidence ? (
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
                  <div className="rounded-xl border border-[#253244] bg-[#080D16] p-4 font-mono-tech text-xs leading-relaxed text-[#F1F5F9]">
                    {selectedFinding.evidence}
                  </div>
                </div>

                {/* Potential Impact */}
                <div>
                  <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                    Potential Impact
                  </h3>
                  <p className="leading-relaxed text-[#A8B5C7]">
                    {selectedFinding.impact}
                  </p>
                </div>

                {/* Remediation */}
                <div>
                  <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-[#14B8A6]">
                    Recommended Remediation (Priority P{selectedFinding.remediationPriority})
                  </h3>
                  <div className="rounded-xl border border-[#14B8A6]/30 bg-[#14B8A6]/8 p-4 leading-relaxed text-[#F1F5F9]">
                    {selectedFinding.remediation}
                  </div>
                </div>

                {/* Human-Controlled Remediation Review */}
                <div className="rounded-xl border border-[#1B293A] bg-[#0C121D] p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                      Analyst Review &amp; Verification Record
                    </h3>
                    {selectedFinding.statusUpdatedAt && (
                      <span className="font-mono-tech text-[11px] text-[#75869B]">
                        Updated {new Date(selectedFinding.statusUpdatedAt).toLocaleString()}
                      </span>
                    )}
                  </div>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div>
                      <label className="mb-1 block text-[11px] font-medium text-[#A8B5C7]">
                        Analyst Notes / Justification
                      </label>
                      <textarea
                        rows={2}
                        value={notesDraft}
                        onChange={(e) => setNotesDraft(e.target.value)}
                        placeholder="Document review rationale, risk acceptance, or remediation plan..."
                        className="w-full rounded-lg border border-[#253244] bg-[#111A27] px-3 py-2 text-xs text-[#F1F5F9] placeholder-[#75869B] focus:border-[#14B8A6] focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-[11px] font-medium text-[#A8B5C7]">
                        Verification Evidence (Scan ID / Config Ref)
                      </label>
                      <textarea
                        rows={2}
                        value={evidenceDraft}
                        onChange={(e) => setEvidenceDraft(e.target.value)}
                        placeholder="Reference re-scan ID or firewall rule verifying fix..."
                        className="w-full rounded-lg border border-[#253244] bg-[#111A27] px-3 py-2 text-xs text-[#F1F5F9] placeholder-[#75869B] focus:border-[#14B8A6] focus:outline-none"
                      />
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[11px] text-[#75869B]">
                      Status updates are analyst-recorded and do not prove the target was modified until verified by a new scan.
                    </span>
                    <div className="flex items-center gap-2">
                      {notesSavedMsg && (
                        <span className="text-xs font-medium text-[#22C55E]">{notesSavedMsg}</span>
                      )}
                      <button
                        type="button"
                        onClick={() =>
                          handleStatusChange(
                            selectedFinding,
                            selectedFinding.status,
                            notesDraft,
                            evidenceDraft,
                          )
                        }
                        className="rounded-lg border border-[#14B8A6]/40 bg-[#14B8A6]/15 px-3 py-1.5 text-xs font-semibold text-[#14B8A6] hover:bg-[#14B8A6]/25"
                      >
                        Save Review Notes
                      </button>
                    </div>
                  </div>
                </div>

                {/* External References */}
                {selectedFinding.references && selectedFinding.references.length > 0 && (
                  <div>
                    <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-[#A8B5C7]">
                      Advisory References
                    </h3>
                    <div className="space-y-1">
                      {selectedFinding.references.map((ref) => (
                        <a
                          key={ref}
                          href={ref}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1.5 text-xs text-[#60A5FA] hover:underline"
                        >
                          <ExternalLink className="h-3 w-3" />
                          {ref}
                        </a>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
