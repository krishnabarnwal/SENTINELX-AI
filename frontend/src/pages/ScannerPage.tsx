import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileUp,
  Info,
  Loader2,
  Play,
  Radar,
  ShieldCheck,
  Square,
  Terminal,
} from 'lucide-react';
import { apiClient, ApiError } from '@/api/client';
import { useAppStore } from '@/store/useAppStore';
import type { ScanProfileId, ScanRecord } from '@/types/security';
import { formatDuration } from '@/lib/metrics';
import { SeverityBadge } from '@/components/ui/Badges';

interface ProfileOption {
  id: ScanProfileId;
  label: string;
  flags: string;
  description: string;
  estSeconds: string;
}

const SCAN_PROFILES: ProfileOption[] = [
  {
    id: 'quick_discovery',
    label: 'Quick Host Discovery',
    flags: '-sn',
    description: 'ICMP/ARP/TCP ping sweep to identify live lab hosts without port scanning.',
    estSeconds: '5–20s',
  },
  {
    id: 'port_audit_top1000',
    label: 'Top 1000 Port Audit',
    flags: '-sT --top-ports 1000',
    description: 'TCP connect scan across the 1000 most common ports without service probes.',
    estSeconds: '15–45s',
  },
  {
    id: 'standard_service',
    label: 'Standard Service Enumeration',
    flags: '-sV --top-ports 1000',
    description: 'Identifies open ports and probes active service banners and versions.',
    estSeconds: '30–120s',
  },
  {
    id: 'deep_version_os',
    label: 'Deep Service & OS Detection',
    flags: '-sV -O --top-ports 1000',
    description: 'Performs service version enumeration and TCP/IP stack OS fingerprinting.',
    estSeconds: '60–180s',
  },
];

const SAMPLE_NMAP_XML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -O --top-ports 1000 -oX - 192.168.56.101" start="1732620000" version="7.95">
  <host starttime="1732620000" endtime="1732620014">
    <status state="up" reason="echo-reply"/>
    <address addr="192.168.56.101" addrtype="ipv4"/>
    <hostnames><hostname name="lab-app-imported.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.3p1"/></port>
      <port protocol="tcp" portid="23"><state state="open" reason="syn-ack"/><service name="telnet" product="Linux telnetd"/></port>
      <port protocol="tcp" portid="6379"><state state="open" reason="syn-ack"/><service name="redis" product="Redis key-value store" version="7.0.11"/></port>
    </ports>
    <os><osmatch name="Ubuntu 22.04 LTS (Linux 5.15)" accuracy="94"/></os>
  </host>
  <runstats><finished time="1732620015" elapsed="15.1"/></runstats>
</nmaprun>`;

export const ScannerPage: React.FC = () => {
  const systemStatus = useAppStore((s) => s.systemStatus);
  const setSystemStatus = useAppStore((s) => s.setSystemStatus);
  const addLiveScanResult = useAppStore((s) => s.addLiveScanResult);
  const setMode = useAppStore((s) => s.setMode);

  const [scanName, setScanName] = useState('Authorized Lab Subnet Scan');
  const [target, setTarget] = useState('127.0.0.1');
  const [profile, setProfile] = useState<ScanProfileId>('standard_service');
  const [authorizedConfirmed, setAuthorizedConfirmed] = useState(false);

  const [activeScan, setActiveScan] = useState<ScanRecord | null>(null);
  const [scanResultDetails, setScanResultDetails] = useState<{
    hosts: number;
    findings: number;
    topFindings: Array<{ id: string; title: string; severity: 'critical' | 'high' | 'medium' | 'low' | 'info'; assetIp: string }>;
  } | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  // XML Import state
  const [xmlInput, setXmlInput] = useState('');
  const [xmlImportName, setXmlImportName] = useState('Imported Nmap XML Scan');
  const [isImportingXml, setIsImportingXml] = useState(false);

  // Refresh backend health on mount
  useEffect(() => {
    apiClient
      .getHealth()
      .then((h) => setSystemStatus(apiClient.toSystemStatus(h, systemStatus.environment)))
      .catch(() => setSystemStatus({ backendReachable: false }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Poll active scan while running
  useEffect(() => {
    if (!activeScan || (activeScan.status !== 'running' && activeScan.status !== 'queued')) {
      return;
    }
    const timer = window.setInterval(async () => {
      try {
        const res = await apiClient.getScan(activeScan.id);
        setActiveScan(res.scan);
        if (res.scan.status === 'completed') {
          addLiveScanResult(res);
          setMode('live');
          setScanResultDetails({
            hosts: res.assets.length,
            findings: res.findings.length,
            topFindings: res.findings.slice(0, 5).map((f) => ({
              id: f.id,
              title: f.title,
              severity: f.severity,
              assetIp: f.assetIp,
            })),
          });
        } else if (res.scan.status === 'failed') {
          setErrorMsg(res.scan.errorMessage || 'Scan failed during execution.');
        }
      } catch (err) {
        if (err instanceof ApiError) {
          setErrorMsg(err.detail);
        }
      }
    }, 1500);
    return () => window.clearInterval(timer);
  }, [activeScan, addLiveScanResult, setMode]);

  const selectedProfile = useMemo(
    () => SCAN_PROFILES.find((p) => p.id === profile) ?? SCAN_PROFILES[2],
    [profile],
  );

  const sanitizedTarget = target.trim();
  const hasUnsafeChars = /[;&|`$<>\\!\s]/.test(sanitizedTarget);
  const commandPreview = `nmap ${selectedProfile.flags} -oX - ${sanitizedTarget || '<target>'}`;

  const handleLaunchScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setScanResultDetails(null);

    if (!sanitizedTarget) {
      setErrorMsg('Enter an authorized IP, hostname, or CIDR target.');
      return;
    }
    if (hasUnsafeChars) {
      setErrorMsg('Target contains disallowed characters or whitespace. Only single IP, hostname, or CIDR is allowed.');
      return;
    }
    if (!authorizedConfirmed) {
      setErrorMsg('You must confirm explicit authorization to scan this lab target.');
      return;
    }

    setIsSubmitting(true);
    try {
      const scan = await apiClient.startScan({
        name: scanName.trim() || `Scan ${sanitizedTarget}`,
        target: sanitizedTarget,
        profile,
        authorizedConfirmed,
      });
      setActiveScan(scan);
    } catch (err) {
      if (err instanceof ApiError) {
        setErrorMsg(err.detail);
      } else {
        setErrorMsg('Backend API is unreachable. Start FastAPI on 127.0.0.1:8000 or use Nmap XML import.');
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleCancelScan = async () => {
    if (!activeScan) return;
    try {
      const updated = await apiClient.cancelScan(activeScan.id);
      setActiveScan(updated);
    } catch (err) {
      if (err instanceof ApiError) setErrorMsg(err.detail);
    }
  };

  const handleImportXml = async (contentToImport: string) => {
    setErrorMsg(null);
    if (!contentToImport.trim()) {
      setErrorMsg('Paste Nmap XML output or upload a .xml file generated with nmap -oX.');
      return;
    }
    setIsImportingXml(true);
    try {
      const res = await apiClient.importNmapXml(
        contentToImport,
        xmlImportName.trim() || 'Imported Nmap XML Scan',
      );
      setActiveScan(res.scan);
      addLiveScanResult(res);
      setMode('live');
      setScanResultDetails({
        hosts: res.assets.length,
        findings: res.findings.length,
        topFindings: res.findings.slice(0, 5).map((f) => ({
          id: f.id,
          title: f.title,
          severity: f.severity,
          assetIp: f.assetIp,
        })),
      });
    } catch (err) {
      if (err instanceof ApiError) {
        setErrorMsg(err.detail);
      } else {
        setErrorMsg('Backend API is unreachable. Start FastAPI on 127.0.0.1:8000 to parse and store Nmap XML.');
      }
    } finally {
      setIsImportingXml(false);
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setXmlInput(reader.result);
      }
    };
    reader.readAsText(file);
  };

  const handleExportScanJson = () => {
    if (!activeScan) return;
    const blob = new Blob([JSON.stringify(activeScan, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${activeScan.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F1F5F9]">
            Authorized Network Scanner
          </h1>
          <p className="text-xs text-[#94A3B8]">
            Execute allowlist-enforced Nmap scans or import genuine <code className="font-mono-tech text-[#14B8A6]">-oX</code> XML scan output.
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <span
            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 ${
              systemStatus.nmapAvailable
                ? 'border-[#22C55E]/30 bg-[#22C55E]/10 text-[#22C55E]'
                : 'border-[#EAB308]/30 bg-[#EAB308]/10 text-[#EAB308]'
            }`}
          >
            <Terminal className="h-3.5 w-3.5" />
            {systemStatus.nmapAvailable
              ? `Nmap Ready (${systemStatus.nmapVersion ?? 'installed'})`
              : 'Nmap Binary Not Detected'}
          </span>
        </div>
      </div>

      {/* Nmap Setup Notice when missing */}
      {!systemStatus.nmapAvailable && (
        <div className="flex items-start gap-3 rounded-lg border border-[#EAB308]/30 bg-[#EAB308]/8 p-3.5 text-xs">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#EAB308]" />
          <div className="space-y-1">
            <div className="font-semibold text-[#F1F5F9]">
              Nmap is not currently available on the backend host
            </div>
            <p className="text-[#94A3B8]">
              {systemStatus.backendReachable
                ? 'Install Nmap for Windows (https://nmap.org/download.html) with Npcap and ensure nmap.exe is on PATH, or set NMAP_BINARY_PATH in .env.'
                : 'Start the FastAPI backend (uvicorn app.main:app --host 127.0.0.1 --port 8000) to enable live scanning and XML parsing. SentinelX AI never fakes live scan results when Nmap is absent.'}
            </p>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Left: Scan Configuration Form */}
        <form
          onSubmit={handleLaunchScan}
          className="space-y-4 rounded-lg border border-[#202C3C] bg-[#101722] p-5 lg:col-span-7"
        >
          <div className="flex items-center justify-between border-b border-[#202C3C] pb-3">
            <div className="flex items-center gap-2">
              <Radar className="h-4 w-4 text-[#14B8A6]" />
              <h2 className="text-sm font-semibold text-[#F1F5F9]">
                Scan Configuration &amp; Scope Guard
              </h2>
            </div>
            <span className="text-[11px] text-[#94A3B8]">
              No shell interpolation · Strict allowlist
            </span>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-[#94A3B8]">
                Assessment Label
              </label>
              <input
                type="text"
                value={scanName}
                onChange={(e) => setScanName(e.target.value)}
                maxLength={80}
                className="w-full rounded-md border border-[#202C3C] bg-[#0B101A] px-3 py-2 text-xs text-[#F1F5F9] focus:border-[#14B8A6] focus:outline-none"
                placeholder="e.g., Lab Subnet Audit"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-[#94A3B8]">
                Authorized Target (IP / Hostname / CIDR)
              </label>
              <input
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                className="font-mono-tech w-full rounded-md border border-[#202C3C] bg-[#0B101A] px-3 py-2 text-xs text-[#F1F5F9] focus:border-[#14B8A6] focus:outline-none"
                placeholder="192.168.56.0/24"
              />
            </div>
          </div>

          {/* Allowlist quick picks */}
          <div>
            <div className="mb-1.5 flex items-center justify-between text-[11px] text-[#94A3B8]">
              <span>Configured Lab Allowlist</span>
              <span className="font-mono-tech">Enforced by backend</span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {systemStatus.authorizedTargets.map((allowed) => (
                <button
                  key={allowed}
                  type="button"
                  onClick={() => setTarget(allowed)}
                  className={`font-mono-tech rounded border px-2 py-1 text-[11px] transition-colors ${
                    sanitizedTarget === allowed
                      ? 'border-[#14B8A6]/40 bg-[#14B8A6]/15 text-[#14B8A6]'
                      : 'border-[#202C3C] bg-[#151E2B] text-[#94A3B8] hover:text-[#F1F5F9]'
                  }`}
                >
                  {allowed}
                </button>
              ))}
            </div>
          </div>

          {/* Predefined Safe Scan Profiles */}
          <div>
            <label className="mb-2 block text-xs font-medium text-[#94A3B8]">
              Predefined Safe Scan Profile
            </label>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              {SCAN_PROFILES.map((p) => {
                const selected = p.id === profile;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => setProfile(p.id)}
                    className={`rounded-md border p-3 text-left transition-colors ${
                      selected
                        ? 'border-[#14B8A6] bg-[#14B8A6]/10'
                        : 'border-[#202C3C] bg-[#0B101A] hover:border-[#2E3E54]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-[#F1F5F9]">
                        {p.label}
                      </span>
                      <span className="font-mono-tech text-[10px] text-[#14B8A6]">
                        {p.estSeconds}
                      </span>
                    </div>
                    <div className="font-mono-tech mt-1 text-[11px] text-[#3B82F6]">
                      {p.flags}
                    </div>
                    <p className="mt-1 text-[11px] leading-snug text-[#94A3B8]">
                      {p.description}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Sanitized Command Preview */}
          <div className="rounded-md border border-[#202C3C] bg-[#080C14] p-3">
            <div className="mb-1 flex items-center justify-between text-[11px] text-[#94A3B8]">
              <span>Controlled Subprocess Argument Preview</span>
              <span className="flex items-center gap-1 text-[#22C55E]">
                <ShieldCheck className="h-3.5 w-3.5" />
                Shell=False
              </span>
            </div>
            <code className="font-mono-tech block overflow-x-auto text-xs text-[#14B8A6]">
              {commandPreview}
            </code>
          </div>

          {/* Authorization Checkbox */}
          <label className="flex cursor-pointer items-start gap-2.5 rounded-md border border-[#202C3C] bg-[#0B101A] p-3 text-xs">
            <input
              type="checkbox"
              checked={authorizedConfirmed}
              onChange={(e) => setAuthorizedConfirmed(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-[#202C3C] bg-[#101722] accent-[#14B8A6]"
            />
            <span className="text-[#94A3B8]">
              I confirm that <strong className="text-[#F1F5F9]">{sanitizedTarget || 'this target'}</strong> is an authorized lab asset and I have permission to enumerate ports and services.
            </span>
          </label>

          {errorMsg && (
            <div className="flex items-start gap-2 rounded-md border border-[#EF4444]/35 bg-[#EF4444]/10 p-3 text-xs text-[#FCA5A5]">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
              <span>{errorMsg}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <div className="flex items-center gap-1.5 text-[11px] text-[#94A3B8]">
              <Info className="h-3.5 w-3.5" />
              <span>Timeout: 180s · Max concurrent scans: 2</span>
            </div>

            <div className="flex items-center gap-2">
              {activeScan && (activeScan.status === 'running' || activeScan.status === 'queued') && (
                <button
                  type="button"
                  onClick={handleCancelScan}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#EF4444]/40 bg-[#EF4444]/15 px-3 py-2 text-xs font-medium text-[#FCA5A5] hover:bg-[#EF4444]/25"
                >
                  <Square className="h-3.5 w-3.5" />
                  Cancel Scan
                </button>
              )}

              <button
                type="submit"
                disabled={isSubmitting || !systemStatus.backendReachable || !systemStatus.nmapAvailable}
                className="inline-flex items-center gap-2 rounded-md bg-[#14B8A6] px-4 py-2 text-xs font-semibold text-[#080C14] transition-colors hover:bg-[#2DD4BF] disabled:cursor-not-allowed disabled:opacity-45"
              >
                {isSubmitting ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Play className="h-3.5 w-3.5" />
                )}
                Execute Authorized Scan
              </button>
            </div>
          </div>
        </form>

        {/* Right: Execution Telemetry & Nmap XML Import */}
        <div className="space-y-4 lg:col-span-5">
          {/* Live Execution Status */}
          <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-5">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-[#F1F5F9]">
                Execution Status &amp; Results
              </h2>
              {activeScan && (
                <button
                  type="button"
                  onClick={handleExportScanJson}
                  className="inline-flex items-center gap-1 rounded border border-[#202C3C] bg-[#151E2B] px-2 py-1 text-[11px] text-[#F1F5F9] hover:border-[#2E3E54]"
                >
                  <Download className="h-3 w-3" />
                  JSON
                </button>
              )}
            </div>

            {!activeScan ? (
              <div className="rounded-md border border-dashed border-[#202C3C] bg-[#0B101A] p-5 text-center text-xs text-[#94A3B8]">
                No live scan executed in this session yet. Configure a target on the left or import an Nmap XML file below.
              </div>
            ) : (
              <div className="space-y-3">
                <div className="flex items-center justify-between rounded-md border border-[#202C3C] bg-[#0B101A] px-3 py-2.5 text-xs">
                  <div>
                    <div className="font-medium text-[#F1F5F9]">{activeScan.name}</div>
                    <div className="font-mono-tech text-[11px] text-[#94A3B8]">
                      {activeScan.id} · {activeScan.target}
                    </div>
                  </div>
                  <span
                    className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                      activeScan.status === 'completed'
                        ? 'bg-[#22C55E]/15 text-[#22C55E]'
                        : activeScan.status === 'failed' || activeScan.status === 'cancelled'
                          ? 'bg-[#EF4444]/15 text-[#EF4444]'
                          : 'bg-[#3B82F6]/15 text-[#60A5FA]'
                    }`}
                  >
                    {activeScan.status}
                  </span>
                </div>

                <div className="grid grid-cols-3 gap-2 text-center">
                  <div className="rounded border border-[#202C3C] bg-[#0B101A] p-2">
                    <div className="font-mono-tech text-base font-semibold text-[#F1F5F9]">
                      {activeScan.hostsUp}
                    </div>
                    <div className="text-[10px] uppercase text-[#94A3B8]">Hosts Up</div>
                  </div>
                  <div className="rounded border border-[#202C3C] bg-[#0B101A] p-2">
                    <div className="font-mono-tech text-base font-semibold text-[#F1F5F9]">
                      {activeScan.openPortsTotal}
                    </div>
                    <div className="text-[10px] uppercase text-[#94A3B8]">Open Ports</div>
                  </div>
                  <div className="rounded border border-[#202C3C] bg-[#0B101A] p-2">
                    <div className="font-mono-tech text-base font-semibold text-[#14B8A6]">
                      {formatDuration(activeScan.durationSeconds)}
                    </div>
                    <div className="text-[10px] uppercase text-[#94A3B8]">Duration</div>
                  </div>
                </div>

                {scanResultDetails && (
                  <div className="space-y-2 border-t border-[#202C3C] pt-3">
                    <div className="flex items-center gap-1.5 text-xs font-medium text-[#22C55E]">
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Switched to Live mode · {scanResultDetails.findings} findings generated
                    </div>
                    {scanResultDetails.topFindings.map((tf) => (
                      <div
                        key={tf.id}
                        className="flex items-center justify-between gap-2 rounded border border-[#202C3C] bg-[#0B101A] px-2.5 py-1.5 text-[11px]"
                      >
                        <span className="truncate text-[#F1F5F9]">
                          <span className="font-mono-tech text-[#94A3B8]">{tf.assetIp}</span> — {tf.title}
                        </span>
                        <SeverityBadge severity={tf.severity} compact />
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Import Nmap XML (-oX) */}
          <div className="rounded-lg border border-[#202C3C] bg-[#101722] p-5">
            <div className="mb-2 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <FileUp className="h-4 w-4 text-[#3B82F6]" />
                <h2 className="text-sm font-semibold text-[#F1F5F9]">
                  Import Nmap XML (<code className="font-mono-tech text-[#14B8A6]">-oX</code>)
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setXmlInput(SAMPLE_NMAP_XML)}
                className="text-[11px] font-medium text-[#3B82F6] hover:underline"
              >
                Insert Sample XML
              </button>
            </div>
            <p className="mb-3 text-[11px] text-[#94A3B8]">
              Upload or paste XML produced by <code className="font-mono-tech">nmap -sV -oX scan.xml 192.168.56.0/24</code> to parse hosts, services, and deterministic risk findings.
            </p>

            <div className="space-y-2.5">
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  value={xmlImportName}
                  onChange={(e) => setXmlImportName(e.target.value)}
                  className="flex-1 rounded-md border border-[#202C3C] bg-[#0B101A] px-2.5 py-1.5 text-xs text-[#F1F5F9] focus:border-[#14B8A6] focus:outline-none"
                  placeholder="Imported scan name"
                />
                <label className="cursor-pointer rounded-md border border-[#202C3C] bg-[#151E2B] px-2.5 py-1.5 text-xs font-medium text-[#F1F5F9] hover:border-[#2E3E54]">
                  Choose .xml
                  <input
                    type="file"
                    accept=".xml,text/xml"
                    onChange={handleFileUpload}
                    className="hidden"
                  />
                </label>
              </div>

              <textarea
                rows={5}
                value={xmlInput}
                onChange={(e) => setXmlInput(e.target.value)}
                placeholder="<?xml version='1.0'?> <nmaprun>...</nmaprun>"
                className="font-mono-tech w-full rounded-md border border-[#202C3C] bg-[#080C14] p-2.5 text-[11px] text-[#F1F5F9] placeholder-[#94A3B8]/60 focus:border-[#14B8A6] focus:outline-none"
              />

              <button
                type="button"
                disabled={isImportingXml || !systemStatus.backendReachable}
                onClick={() => handleImportXml(xmlInput)}
                className="inline-flex w-full items-center justify-center gap-2 rounded-md border border-[#3B82F6]/40 bg-[#3B82F6]/15 px-3 py-2 text-xs font-semibold text-[#93C5FD] transition-colors hover:bg-[#3B82F6]/25 disabled:cursor-not-allowed disabled:opacity-45"
              >
                {isImportingXml && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Parse &amp; Ingest Nmap XML
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
