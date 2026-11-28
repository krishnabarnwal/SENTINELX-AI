import { IS_PUBLIC_DEMO } from '@/config/publicDemo';
import type {
  Asset,
  Finding,
  FindingStatus,
  ScanProfileId,
  ScanRecord,
  SystemStatus,
} from '@/types/security';

const API_BASE =
  import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000/api/v1';

export class ApiError extends Error {
  status: number;
  detail: string;
  constructor(status: number, detail: string) {
    super(detail);
    this.status = status;
    this.detail = detail;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  if (IS_PUBLIC_DEMO) {
    throw new ApiError(
      403,
      'Network requests are disabled in public demo mode. Live scanning and backend telemetry require a private local installation.',
    );
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      ...(init?.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...(init?.headers ?? {}),
    },
  });

  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const json = await res.json();
      detail = json.detail || json.message || detail;
    } catch {
      // ignore json parse failure
    }
    throw new ApiError(res.status, detail);
  }
  return res.json() as Promise<T>;
}

export interface HealthResponse {
  status: string;
  nmapAvailable: boolean;
  nmapVersion: string | null;
  aiAvailable: boolean;
  aiModel: string;
  databaseConnected: boolean;
  databaseType: string;
  authorizedTargets: string[];
}

export interface StartScanRequest {
  name?: string;
  target: string;
  profile: ScanProfileId;
  authorizedConfirmed: boolean;
}

export interface ScanValidationResponse {
  valid: boolean;
  authorized: boolean;
  normalizedTarget: string;
  estimatedHosts: number;
  reason: string;
  commandPreview: string;
}

export interface AnalystQueryRequest {
  question: string;
  scanId?: string;
  assets: Asset[];
  findings: Finding[];
  scans: ScanRecord[];
}

export interface AnalystQueryResponse {
  answer: string;
  mode: 'gemini' | 'deterministic_fallback';
  modelUsed: string;
  referencedFindingIds: string[];
  referencedAssetIds: string[];
  disclaimer: string;
}

export const apiClient = {
  getHealth: () => request<HealthResponse>('/health'),

  getLiveSnapshot: () =>
    request<{
      assets: Asset[];
      findings: Finding[];
      scans: ScanRecord[];
    }>('/dashboard/live'),

  validateTarget: (target: string, profile: ScanProfileId) =>
    request<ScanValidationResponse>('/scans/validate', {
      method: 'POST',
      body: JSON.stringify({ target, profile }),
    }),

  startScan: (payload: StartScanRequest) =>
    request<ScanRecord>('/scans', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getScan: (scanId: string) =>
    request<{ scan: ScanRecord; assets: Asset[]; findings: Finding[] }>(
      `/scans/${encodeURIComponent(scanId)}`,
    ),

  cancelScan: (scanId: string) =>
    request<ScanRecord>(`/scans/${encodeURIComponent(scanId)}/cancel`, {
      method: 'POST',
    }),

  importNmapXml: (xmlContent: string, scanName?: string) =>
    request<{ scan: ScanRecord; assets: Asset[]; findings: Finding[] }>(
      '/scans/import-xml',
      {
        method: 'POST',
        body: JSON.stringify({ xmlContent, scanName }),
      },
    ),

  updateFindingStatus: (
    findingId: string,
    status: FindingStatus,
    analystNotes?: string | null,
    verificationEvidence?: string | null,
  ) =>
    request<Finding>(`/findings/${encodeURIComponent(findingId)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status, analystNotes, verificationEvidence }),
    }),

  verifyDiagnostics: () =>
    request<{
      fastapi: { status: string; detail: string };
      nmap: { status: string; detail: string };
      mongodb: { status: string; detail: string };
      gemini: { status: string; detail: string; model?: string };
      nvd: { status: string; detail: string };
    }>('/diagnostics/verify', { method: 'POST' }),

  updateAuthorizedTargets: (targets: string[]) =>
    request<{ authorizedTargets: string[] }>('/settings/authorized-targets', {
      method: 'PUT',
      body: JSON.stringify({ targets }),
    }),

  askAnalyst: (payload: AnalystQueryRequest) =>
    request<AnalystQueryResponse>('/analyst/query', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  toSystemStatus: (
    h: HealthResponse,
    env: SystemStatus['environment'],
  ): Partial<SystemStatus> => ({
    backendReachable: true,
    nmapAvailable: h.nmapAvailable,
    nmapVersion: h.nmapVersion,
    aiAvailable: h.aiAvailable,
    aiModel: h.aiModel,
    databaseConnected: h.databaseConnected,
    databaseType: h.databaseType,
    authorizedTargets: h.authorizedTargets,
    environment: env,
  }),
};
