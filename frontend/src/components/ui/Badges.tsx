import React from 'react';
import type {
  EvidenceClassification,
  FindingStatus,
  Severity,
} from '@/types/security';

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: 'bg-[#EF4444]/12 text-[#EF4444] border-[#EF4444]/30',
  high: 'bg-[#F97316]/12 text-[#F97316] border-[#F97316]/30',
  medium: 'bg-[#EAB308]/12 text-[#EAB308] border-[#EAB308]/30',
  low: 'bg-[#22C55E]/12 text-[#22C55E] border-[#22C55E]/30',
  info: 'bg-[#60A5FA]/12 text-[#60A5FA] border-[#60A5FA]/30',
};

const SEVERITY_DOT: Record<Severity, string> = {
  critical: 'bg-[#EF4444]',
  high: 'bg-[#F97316]',
  medium: 'bg-[#EAB308]',
  low: 'bg-[#22C55E]',
  info: 'bg-[#60A5FA]',
};

export const SeverityBadge: React.FC<{
  severity: Severity;
  compact?: boolean;
}> = ({ severity, compact = false }) => {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border font-medium uppercase tracking-wider ${
        compact ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-0.5 text-[11px]'
      } ${SEVERITY_STYLES[severity]}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT[severity]}`} />
      {severity}
    </span>
  );
};

const CLASSIFICATION_LABELS: Record<
  EvidenceClassification,
  { label: string; style: string }
> = {
  confirmed_observation: {
    label: 'Confirmed Observation',
    style: 'bg-[#3B82F6]/10 text-[#60A5FA] border-[#3B82F6]/25',
  },
  configuration_risk: {
    label: 'Configuration Risk',
    style: 'bg-[#F97316]/10 text-[#F97316] border-[#F97316]/25',
  },
  potential_vulnerability: {
    label: 'Potential Vulnerability',
    style: 'bg-[#EAB308]/10 text-[#EAB308] border-[#EAB308]/25',
  },
  verified_vulnerability: {
    label: 'Verified Vulnerability',
    style: 'bg-[#EF4444]/10 text-[#EF4444] border-[#EF4444]/25',
  },
  insufficient_evidence: {
    label: 'Insufficient Evidence',
    style: 'bg-[#94A3B8]/10 text-[#94A3B8] border-[#94A3B8]/25',
  },
};

export const ClassificationBadge: React.FC<{
  classification: EvidenceClassification;
}> = ({ classification }) => {
  const cfg = CLASSIFICATION_LABELS[classification];
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-medium ${cfg.style}`}
    >
      {cfg.label}
    </span>
  );
};

const STATUS_STYLES: Record<FindingStatus, string> = {
  open: 'bg-[#EF4444]/10 text-[#FCA5A5] border-[#EF4444]/25',
  under_review: 'bg-[#EAB308]/10 text-[#FDE047] border-[#EAB308]/25',
  remediation_planned: 'bg-[#60A5FA]/10 text-[#93C5FD] border-[#60A5FA]/25',
  acknowledged: 'bg-[#3B82F6]/10 text-[#93C5FD] border-[#3B82F6]/25',
  remediated: 'bg-[#22C55E]/10 text-[#86EFAC] border-[#22C55E]/25',
  accepted_risk: 'bg-[#F97316]/10 text-[#FDBA74] border-[#F97316]/25',
  false_positive: 'bg-[#94A3B8]/10 text-[#94A3B8] border-[#94A3B8]/25',
};

const STATUS_LABELS: Record<FindingStatus, string> = {
  open: 'Open',
  under_review: 'Under Review',
  remediation_planned: 'Remediation Planned',
  acknowledged: 'Acknowledged',
  remediated: 'Resolved (Evidenced)',
  accepted_risk: 'Accepted Risk',
  false_positive: 'Not Applicable / FP',
};

export const FindingStatusBadge: React.FC<{ status: FindingStatus }> = ({
  status,
}) => (
  <span
    className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-medium ${STATUS_STYLES[status]}`}
  >
    {STATUS_LABELS[status]}
  </span>
);
