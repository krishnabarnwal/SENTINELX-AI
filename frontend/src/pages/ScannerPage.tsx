import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Download,
  FileUp,
  Info,
  Layers,
  Loader2,
  Play,
  Radar,
  ShieldCheck,
  Square,
  Terminal,
  Zap,
} from 'lucide-react';
import { apiClient, ApiError } from '@/api/client';
import { useAppStore } from '@/store/useAppStore';
import type { ScanProfileId, ScanRecord } from '@/types/security';
import { formatDuration } from '@/lib/metrics';
import { SeverityBadge } from '@/components/ui/Badges';
import { IS_PUBLIC_DEMO } from '@/config/publicDemo';

interface ProfileOption {
  id: ScanProfileId;
  label: string;
  flags: string;
  depth: string;
  description: string;
  estSeconds: string;
  icon: React.FC<{ className?: string }>;
}

const SCAN_PROFILES: ProfileOption[] = [
  {
    id: 'quick_discovery',
    label: 'Quick Host Discovery',
    flags: '-sn',
    depth: 'Host Liveness',
    description: 'ICMP/ARP/TCP ping sweep to identify live lab hosts without port scanning.',
    estSeconds: '5–20s',
    icon: Zap,
  },
  {
    id: 'port_audit_top1000',
    label: 'Top 1000 Port Audit',
    flags: '-sT --top-ports 1000',
    depth: 'Port Surface',
    description: 'TCP connect scan across the 1000 most common ports without service probes.',
    estSeconds: '15–45s',
    icon: Layers,
  },
  {
    id: 'standard_service',
    label: 'Standard Service Enumeration',
    flags: '-sV --top-ports 1000',
    depth: 'Service Banners',
    description: 'Identifies open ports and probes active service banners and versions.',
    estSeconds: '30–120s',
    icon: Activity,
  },
  {
    id: 'deep_version_os',
    label: 'Deep Service & OS Detection',
    flags: '-sV -O --top-ports 1000',
    depth: 'Full Fingerprint',
    description: 'Performs service version enumeration and TCP/IP stack OS fingerprinting.',
    estSeconds: '60–180s',
    icon: Cpu,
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

  const [activeTab, setActiveTab] = useState<'live' | 'xml'>('live');
  const [scanName, setScanName] = useState('Authorized Lab Subnet Scan');
  const [target, setTarget] = useState('127.0.0.1');
  const [profile, setProfile] = useState<ScanProfileId>('standard_service');
  const [authorizedConfirmed, setAuthorizedConfirmed] = useState(false);

  const [activeScan, setActiveScan] = useState<ScanRecord | null>(null);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [scanResultDetails, setScanResultDetails] = useState<{
    hosts: number;
    findings: number;
    topFindings: Array<{ id: string; title: string; severity: 'critical' | 'high' | 'medium' | 'low' | 'info'; assetIp: string }>;
  } | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const [xmlInput, setXmlInput] = useState('');
  const [xmlImportName, setXmlImportName] = useState('Imported Nmap XML Scan');
  const [xmlFileName, setXmlFileName] = useState<string | null>(null);
  const [isImportingXml, setIsImportingXml] = useState(false);

  useEffect(() => {
    if (IS_PUBLIC_DEMO) return;
    apiClient
      .getHealth()
      .then((h) => setSystemStatus(apiClient.toSystemStatus(h, systemStatus.environment)))
      .catch(() => setSystemStatus({ backendReachable: false }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Track elapsed wall time while scan runs (never fabricating Nmap %)
  useEffect(() => {
    if (!activeScan || (activeScan.status !== 'running' && activeScan.status !== 'queued')) {
      setElapsedSec(0);
      return;
    }
    const startMs = new Date(activeScan.startedAt).getTime();
    const tick = () => setElapsedSec(Math.max(0, Math.floor((Date.now() - startMs) / 1000)));
    tick();
    const t = window.setInterval(tick, 1000);
    return () => window.clearInterval(t);
  }, [activeScan]);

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
        if (err instanceof ApiError) setErrorMsg(err.detail);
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
    setXmlFileName(file.name);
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

  const isRunning = activeScan?.status === 'running' || activeScan?.status === 'queued';

  return (
    <div className="space-y-6">
      {/* Public Demo notice — replaces live scanning UI */}
      {IS_PUBLIC_DEMO && (
        <div className="rounded-xl border border-[#14B8A6]/30 bg-[#14B8A6]/8 p-6 text-center space-y-3">
          <div className="flex justify-center">
            <Radar className="h-10 w-10 text-[#14B8A6] opacity-60" />
          </div>
          <h2 className="text-lg font-semibold text-[#F1F5F9]">Live Scanning — Local Installation Required</h2>
          <p className="mx-auto max-w-xl text-sm text-[#A8B5C7]">
            This is a public demo. Live Nmap scanning requires a local installation with the FastAPI backend,
            Nmap 7+, and Npcap running on your machine. All other modules display authentic simulated
            network intelligence data.
          </p>
          <div className="pt-2 flex justify-center gap-3 flex-wrap text-xs text-[#75869B]">
            <span className="rounded-lg border border-[#253244] bg-[#111A27] px-3 py-1.5">Nmap 7+ required</span>
            <span className="rounded-lg border border-[#253244] bg-[#111A27] px-3 py-1.5">FastAPI backend required</span>
            <span className="rounded-lg border border-[#253244] bg-[#111A27] px-3 py-1.5">Windows / Linux / macOS</span>
          </div>
          <p className="text-xs text-[#75869B]">
            See the{' '}
            <a
              href="https://github.com/Krishnamurari7/SentinelX-AI"
              target="_blank"
              rel="noopener noreferrer"
              className="text-[#14B8A6] underline underline-offset-2 hover:text-[#2DD4BF]"
            >
              GitHub README
            </a>{' '}
            for local setup instructions.
          </p>
        </div>
      )}

      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-[26px] font-semibold tracking-tight text-[#F1F5F9] sm:text-[28px]">
            Authorized Network Scanner
          </h1>
          <p className="mt-1 text-sm text-[#A8B5C7]">
            Guided allowlist-enforced Nmap discovery and service enumeration, or <code className="font-mono-tech text-[#14B8A6]">-oX</code> XML ingestion.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div
            className="flex items-center rounded-lg border border-[#253244] bg-[#111A27] p-0.5 text-xs"
            role="tablist"
            aria-label="Scanner input mode"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'live'}
              onClick={() => setActiveTab('live')}
              className={`rounded-md px-3 py-1.5 font-medium transition-colors ${
                activeTab === 'live'
                  ? 'bg-[#14B8A6]/15 text-[#14B8A6]'
                  : 'text-[#A8B5C7] hover:text-[#F1F5F9]'
              }`}
            >
              Live Nmap Scan
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'xml'}
              onClick={() => setActiveTab('xml')}
              className={`rounded-md px-3 py-1.5 font-medium transition-colors ${
                activeTab === 'xml'
                  ? 'bg-[#60A5FA]/15 text-[#60A5FA]'
                  : 'text-[#A8B5C7] hover:text-[#F1F5F9]'
              }`}
            >
              Import XML (-oX)
            </button>
          </div>

          <span
            className={`inline-flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium ${
              systemStatus.nmapAvailable
                ? 'border-[#22C55E]/30 bg-[#22C55E]/10 text-[#22C55E]'
                : 'border-[#EAB308]/30 bg-[#EAB308]/10 text-[#EAB308]'
            }`}
          >
            <Terminal className="h-3.5 w-3.5" />
            {systemStatus.nmapAvailable
              ? `Nmap Ready (${systemStatus.nmapVersion ?? 'installed'})`
              : 'Nmap Not Detected'}
          </span>
        </div>
      </div>

      {/* Nmap Setup Notice when missing */}
      {!systemStatus.nmapAvailable && (
        <div className="flex items-start gap-3 rounded-xl border border-[#EAB308]/30 bg-[#EAB308]/8 p-4 text-[13px]">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#EAB308]" />
          <div className="space-y-1">
            <div className="font-semibold text-[#F1F5F9]">
              Nmap is not currently available on the backend host
            </div>
            <p className="text-[#A8B5C7]">
              {systemStatus.backendReachable
                ? 'Install Nmap for Windows with Npcap and ensure nmap.exe is on PATH, or set NMAP_BINARY_PATH in .env.'
                : 'Start the FastAPI backend (uvicorn app.main:app --host 127.0.0.1 --port 8000) to enable live scanning and XML parsing.'}
            </p>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Left: Guided Workflow or XML Import */}
        <div className="lg:col-span-7">
          {activeTab === 'live' ? (
            <form
              onSubmit={handleLaunchScan}
              className="space-y-5 rounded-xl border border-[#253244] bg-[#111A27] p-6"
            >
              {/* Step 1: Scope */}
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#14B8A6]/15 font-mono-tech text-xs font-bold text-[#14B8A6]">
                      1
                    </span>
                    <h2 className="text-base font-semibold text-[#F1F5F9]">
                      Define Authorized Scope
                    </h2>
                  </div>
                  <span className="text-xs text-[#75869B]">Allowlist enforced server-side</span>
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-[#A8B5C7]">
                      Assessment Label
                    </label>
                    <input
                      type="text"
                      value={scanName}
                      onChange={(e) => setScanName(e.target.value)}
                      maxLength={80}
                      className="w-full rounded-lg border border-[#253244] bg-[#0C121D] px-3.5 py-2.5 text-[13px] text-[#F1F5F9] focus:border-[#14B8A6] focus:outline-none"
                      placeholder="e.g., Lab Subnet Audit"
                    />
                  </div>

                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-[#A8B5C7]">
                      Target (IP / Hostname / CIDR)
                    </label>
                    <input
                      type="text"
                      value={target}
                      onChange={(e) => setTarget(e.target.value)}
                      className="font-mono-tech w-full rounded-lg border border-[#253244] bg-[#0C121D] px-3.5 py-2.5 text-[13px] text-[#F1F5F9] focus:border-[#14B8A6] focus:outline-none"
                      placeholder="192.168.56.0/24"
                    />
                  </div>
                </div>

                <div>
                  <div className="mb-1.5 text-xs text-[#75869B]">
                    Authorized Lab Targets:
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {systemStatus.authorizedTargets.map((allowed) => (
                      <button
                        key={allowed}
                        type="button"
                        onClick={() => setTarget(allowed)}
                        className={`font-mono-tech rounded-lg border px-2.5 py-1 text-xs transition-colors ${
                          sanitizedTarget === allowed
                            ? 'border-[#14B8A6]/50 bg-[#14B8A6]/15 text-[#14B8A6]'
                            : 'border-[#253244] bg-[#0C121D] text-[#A8B5C7] hover:text-[#F1F5F9]'
                        }`}
                      >
                        {allowed}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Step 2: Profile */}
              <div className="space-y-3 border-t border-[#1B293A] pt-5">
                <div className="flex items-center gap-2">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#14B8A6]/15 font-mono-tech text-xs font-bold text-[#14B8A6]">
                    2
                  </span>
                  <h2 className="text-base font-semibold text-[#F1F5F9]">
                    Select Scan Profile
                  </h2>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {SCAN_PROFILES.map((p) => {
                    const selected = p.id === profile;
                    const Icon = p.icon;
                    return (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => setProfile(p.id)}
                        aria-pressed={selected}
                        className={`rounded-xl border p-3.5 text-left transition-colors ${
                          selected
                            ? 'border-[#14B8A6] bg-[#14B8A6]/10'
                            : 'border-[#253244] bg-[#0C121D] hover:border-[#33465E]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <Icon
                              className={`h-4 w-4 ${
                                selected ? 'text-[#14B8A6]' : 'text-[#75869B]'
                              }`}
                            />
                            <span className="text-[13px] font-semibold text-[#F1F5F9]">
                              {p.label}
                            </span>
                          </div>
                          <span className="font-mono-tech text-[11px] text-[#14B8A6]">
                            ~{p.estSeconds}
                          </span>
                        </div>
                        <div className="mt-2 flex items-center gap-2">
                          <span className="font-mono-tech rounded bg-[#162130] px-1.5 py-0.5 text-[11px] text-[#60A5FA]">
                            {p.flags}
                          </span>
                          <span className="text-[11px] text-[#75869B]">{p.depth}</span>
                        </div>
                        <p className="mt-1.5 text-xs leading-snug text-[#A8B5C7]">
                          {p.description}
                        </p>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Step 3: Review & Authorize */}
              <div className="space-y-3 border-t border-[#1B293A] pt-5">
                <div className="flex items-center gap-2">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#14B8A6]/15 font-mono-tech text-xs font-bold text-[#14B8A6]">
                    3
                  </span>
                  <h2 className="text-base font-semibold text-[#F1F5F9]">
                    Review &amp; Confirm Authorization
                  </h2>
                </div>

                <div className="rounded-xl border border-[#253244] bg-[#080D16] p-3.5">
                  <div className="mb-1.5 flex items-center justify-between text-xs text-[#A8B5C7]">
                    <span>Controlled Subprocess Argument Preview</span>
                    <span className="flex items-center gap-1 text-[#22C55E]">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      shell=False
                    </span>
                  </div>
                  <code className="font-mono-tech block overflow-x-auto text-[13px] text-[#2DD4BF]">
                    {commandPreview}
                  </code>
                </div>

                <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-[#253244] bg-[#0C121D] p-3.5 text-[13px]">
                  <input
                    type="checkbox"
                    checked={authorizedConfirmed}
                    onChange={(e) => setAuthorizedConfirmed(e.target.checked)}
                    className="mt-0.5 h-4 w-4 rounded border-[#253244] bg-[#111A27] accent-[#14B8A6]"
                  />
                  <span className="text-[#A8B5C7]">
                    I confirm that{' '}
                    <strong className="font-mono-tech text-[#F1F5F9]">
                      {sanitizedTarget || 'this target'}
                    </strong>{' '}
                    is an authorized lab asset and I have explicit permission to enumerate ports and services.
                  </span>
                </label>

                {errorMsg && (
                  <div className="flex items-start gap-2.5 rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/10 p-3.5 text-[13px] text-[#FCA5A5]">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
                    <span>{errorMsg}</span>
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                  <div className="flex items-center gap-1.5 text-xs text-[#75869B]">
                    <Info className="h-3.5 w-3.5" />
                    <span>Timeout: 180s · Max concurrent scans: 2</span>
                  </div>

                  <div className="flex items-center gap-2.5">
                    {isRunning && (
                      <button
                        type="button"
                        onClick={handleCancelScan}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/15 px-3.5 py-2.5 text-[13px] font-medium text-[#FCA5A5] hover:bg-[#EF4444]/25"
                      >
                        <Square className="h-3.5 w-3.5" />
                        Cancel Scan
                      </button>
                    )}

                    <button
                      type="submit"
                      disabled={isSubmitting || isRunning || !systemStatus.backendReachable || !systemStatus.nmapAvailable}
                      className="inline-flex items-center gap-2 rounded-lg bg-[#14B8A6] px-5 py-2.5 text-[13px] font-semibold text-[#080D16] transition-colors hover:bg-[#2DD4BF] disabled:cursor-not-allowed disabled:opacity-45"
                    >
                      {isSubmitting || isRunning ? (
                        <Loader2 className="h-4 w-4 animate-spin" />
                      ) : (
                        <Play className="h-4 w-4" />
                      )}
                      {isRunning ? 'Scan Running...' : 'Execute Authorized Scan'}
                    </button>
                  </div>
                </div>
              </div>
            </form>
          ) : (
            /* XML Import Tab */
            <div className="space-y-4 rounded-xl border border-[#253244] bg-[#111A27] p-6">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1B293A] pb-3.5">
                <div className="flex items-center gap-2.5">
                  <FileUp className="h-5 w-5 text-[#60A5FA]" />
                  <div>
                    <h2 className="text-base font-semibold text-[#F1F5F9]">
                      Import Nmap XML (<code className="font-mono-tech text-[#14B8A6]">-oX</code>)
                    </h2>
                    <p className="text-xs text-[#A8B5C7]">
                      Upload or paste XML generated with <code className="font-mono-tech">nmap -sV -oX scan.xml &lt;target&gt;</code>
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setXmlInput(SAMPLE_NMAP_XML);
                    setXmlFileName('sample-nmap-lab.xml');
                  }}
                  className="rounded-lg border border-[#253244] bg-[#162130] px-3 py-1.5 text-xs font-medium text-[#60A5FA] hover:border-[#60A5FA]/40"
                >
                  Insert Sample XML
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <input
                  type="text"
                  value={xmlImportName}
                  onChange={(e) => setXmlImportName(e.target.value)}
                  className="min-w-[200px] flex-1 rounded-lg border border-[#253244] bg-[#0C121D] px-3.5 py-2 text-[13px] text-[#F1F5F9] focus:border-[#14B8A6] focus:outline-none"
                  placeholder="Imported scan name"
                />
                <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-[#253244] bg-[#162130] px-3.5 py-2 text-xs font-medium text-[#F1F5F9] hover:border-[#33465E]">
                  <FileUp className="h-3.5 w-3.5 text-[#60A5FA]" />
                  {xmlFileName ? xmlFileName : 'Choose .xml file'}
                  <input
                    type="file"
                    accept=".xml,text/xml"
                    onChange={handleFileUpload}
                    className="hidden"
                  />
                </label>
              </div>

              <textarea
                rows={10}
                value={xmlInput}
                onChange={(e) => setXmlInput(e.target.value)}
                placeholder="<?xml version='1.0'?>&#10;<nmaprun>...</nmaprun>"
                className="font-mono-tech w-full rounded-xl border border-[#253244] bg-[#080D16] p-3.5 text-xs leading-relaxed text-[#F1F5F9] placeholder-[#75869B] focus:border-[#14B8A6] focus:outline-none"
              />

              {errorMsg && (
                <div className="flex items-start gap-2.5 rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/10 p-3.5 text-[13px] text-[#FCA5A5]">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#EF4444]" />
                  <span>{errorMsg}</span>
                </div>
              )}

              <button
                type="button"
                disabled={isImportingXml || !systemStatus.backendReachable}
                onClick={() => handleImportXml(xmlInput)}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-[#60A5FA] px-4 py-2.5 text-[13px] font-semibold text-[#080D16] transition-colors hover:bg-[#93C5FD] disabled:cursor-not-allowed disabled:opacity-45"
              >
                {isImportingXml && <Loader2 className="h-4 w-4 animate-spin" />}
                Parse &amp; Ingest Nmap XML
              </button>
            </div>
          )}
        </div>

        {/* Right: Execution Telemetry & Results */}
        <div className="space-y-4 lg:col-span-5">
          <div className="rounded-xl border border-[#253244] bg-[#111A27] p-5">
            <div className="mb-4 flex items-center justify-between border-b border-[#1B293A] pb-3">
              <div className="flex items-center gap-2">
                <Radar className="h-4 w-4 text-[#14B8A6]" />
                <h2 className="text-base font-semibold text-[#F1F5F9]">
                  Execution Status &amp; Results
                </h2>
              </div>
              {activeScan && (
                <button
                  type="button"
                  onClick={handleExportScanJson}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#253244] bg-[#162130] px-2.5 py-1 text-xs font-medium text-[#F1F5F9] hover:border-[#33465E]"
                >
                  <Download className="h-3.5 w-3.5" />
                  JSON
                </button>
              )}
            </div>

            {!activeScan ? (
              <div className="rounded-xl border border-dashed border-[#253244] bg-[#0C121D] p-8 text-center text-[13px] text-[#A8B5C7]">
                No live scan executed in this session yet. Configure a target or import an Nmap XML file to inspect telemetry here.
              </div>
            ) : (
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-2 rounded-xl border border-[#1B293A] bg-[#0C121D] px-4 py-3">
                  <div className="min-w-0">
                    <div className="truncate text-[13px] font-semibold text-[#F1F5F9]">
                      {activeScan.name}
                    </div>
                    <div className="mt-0.5 truncate font-mono-tech text-xs text-[#A8B5C7]">
                      {activeScan.id} · {activeScan.target}
                    </div>
                  </div>
                  <span
                    className={`rounded-md px-2.5 py-1 text-[11px] font-semibold uppercase ${
                      activeScan.status === 'completed'
                        ? 'bg-[#22C55E]/15 text-[#22C55E]'
                        : activeScan.status === 'failed' || activeScan.status === 'cancelled'
                          ? 'bg-[#EF4444]/15 text-[#EF4444]'
                          : 'bg-[#60A5FA]/15 text-[#60A5FA]'
                    }`}
                  >
                    {activeScan.status}
                  </span>
                </div>

                {isRunning && (
                  <div className="flex items-center justify-between rounded-xl border border-[#60A5FA]/30 bg-[#60A5FA]/10 px-4 py-3 text-xs text-[#93C5FD]">
                    <span className="flex items-center gap-2 font-medium">
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Executing Nmap subprocess...
                    </span>
                    <span className="flex items-center gap-1 font-mono-tech">
                      <Clock className="h-3.5 w-3.5" />
                      {elapsedSec}s elapsed
                    </span>
                  </div>
                )}

                <div className="grid grid-cols-3 gap-2.5 text-center">
                  <div className="rounded-xl border border-[#1B293A] bg-[#0C121D] p-3">
                    <div className="font-mono-tech text-xl font-bold text-[#F1F5F9] tabular-nums">
                      {activeScan.hostsUp}
                    </div>
                    <div className="mt-0.5 text-[11px] font-medium text-[#75869B]">
                      Hosts Up
                    </div>
                  </div>
                  <div className="rounded-xl border border-[#1B293A] bg-[#0C121D] p-3">
                    <div className="font-mono-tech text-xl font-bold text-[#F1F5F9] tabular-nums">
                      {activeScan.openPortsTotal}
                    </div>
                    <div className="mt-0.5 text-[11px] font-medium text-[#75869B]">
                      Open Ports
                    </div>
                  </div>
                  <div className="rounded-xl border border-[#1B293A] bg-[#0C121D] p-3">
                    <div className="font-mono-tech text-xl font-bold text-[#14B8A6] tabular-nums">
                      {isRunning ? `${elapsedSec}s` : formatDuration(activeScan.durationSeconds)}
                    </div>
                    <div className="mt-0.5 text-[11px] font-medium text-[#75869B]">
                      Duration
                    </div>
                  </div>
                </div>

                {scanResultDetails && (
                  <div className="space-y-2.5 border-t border-[#1B293A] pt-4">
                    <div className="flex items-center gap-2 text-xs font-medium text-[#22C55E]">
                      <CheckCircle2 className="h-4 w-4" />
                      Switched to Live mode · {scanResultDetails.findings} findings generated
                    </div>
                    {scanResultDetails.topFindings.map((tf) => (
                      <div
                        key={tf.id}
                        className="flex items-center justify-between gap-2 rounded-lg border border-[#1B293A] bg-[#0C121D] px-3 py-2 text-xs"
                      >
                        <span className="truncate text-[#F1F5F9]">
                          <span className="font-mono-tech text-[#A8B5C7]">{tf.assetIp}</span> — {tf.title}
                        </span>
                        <SeverityBadge severity={tf.severity} compact />
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
