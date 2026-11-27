# SentinelX AI

**Discover. Analyze. Prioritize. Protect.**

> An AI-powered network scanning, service enumeration, vulnerability assessment, and security intelligence platform for authorized lab environments.

---

## Quick Start

### Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.11+ | Backend runtime |
| Node.js | 20+ | Frontend build toolchain |
| Nmap | 7.9+ | [nmap.org/download](https://nmap.org/download.html) — install with Npcap on Windows |
| MongoDB | 6+ | Local instance on `localhost:27017` |
| Gemini API Key | — | Optional — [aistudio.google.com](https://aistudio.google.com) free tier |

### 1. Configure Environment

```bash
# Copy the example config
cp .env.example .env
```

Edit `.env`:
```env
GEMINI_API_KEY=your_key_here    # Required for AI analyst (omit for deterministic fallback)
NVD_API_KEY=                    # Optional — higher NVD rate limits
NMAP_BINARY_PATH=nmap           # Or full path: C:\Program Files (x86)\Nmap\nmap.exe
AUTHORIZED_TARGETS=127.0.0.1,localhost,192.168.56.0/24
```

### 2. Backend Setup

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### 3. Frontend Setup

```powershell
cd frontend
npm install
npm run dev
```

Open: **http://localhost:5173**

---

## Component Status (Verified)

| Component | Status | Notes |
|---|---|---|
| Nmap Detection | ✅ Working | Nmap 7.993 detected via PATH |
| Backend API | ✅ Working | FastAPI on 127.0.0.1:8000 |
| MongoDB Persistence | ✅ Working | sentinelx_ai database |
| Gemini AI Analyst | ✅ Working | gemini-2.5-flash, with deterministic fallback |
| NVD Advisory Provider | ✅ Working | Live NVD API v2 with 24h cache |
| XML Import Pipeline | ✅ Working | XXE-protected, size-limited |
| Security Controls | ✅ Working | Allowlist, injection prevention, public IP rejection |
| Frontend TypeScript | ✅ 0 errors | Strict mode |
| Production Build | ✅ Passes | Code-split chunks |
| Backend Tests | ✅ 64/64 | Full test suite |
| Frontend Tests | ✅ 2/2 | Metrics unit tests |

---

## Application Pages

| Route | Page | Description |
|---|---|---|
| `/` | Security Command Center | Dashboard with posture score, KPIs, charts, remediation list |
| `/scanner` | Authorized Scanner | Launch Nmap scans or import XML output |
| `/assets` | Asset Inventory | Paginated table with service drawer |
| `/topology` | Network Topology | React Flow interactive graph |
| `/vulnerabilities` | Findings | Master-detail finding view with status management |
| `/analyst` | AI Analyst | Gemini-powered or deterministic security Q&A |
| `/history` | Scan History | Comparison and baseline diff |
| `/reports` | Reports | JSON, CSV, print-to-PDF |
| `/settings` | Settings | System diagnostics, allowlist editor |

---

## Security Architecture

- **No shell=True subprocess execution** — all Nmap arguments are explicitly constructed
- **Allowlist enforced server-side** — frontend cannot bypass backend authorization
- **Public IP rejection** — only RFC1918/loopback targets accepted
- **CIDR ceiling** — maximum /22 (1024 hosts) per scan
- **XML XXE protection** — entity declarations rejected before parsing
- **Request body limit** — 10 MB maximum
- **Prompt injection resistance** — scan banners treated as untrusted display data
- **No CVE fabrication** — only real NVD data; NullAdvisoryProvider when offline
- **Backend binds to 127.0.0.1** — not exposed to public networks

---

## Running Tests

```powershell
# Backend (64 tests)
cd backend
.\.venv\Scripts\python.exe -m pytest tests/ -v

# Frontend (2 tests)
cd frontend
npx vitest run
```

---

## Docker (Optional)

```bash
docker compose up
```

---

## Academic Requirement Mapping

> "Use Nmap on an authorized lab network to identify hosts, open ports, and services. Assess the results, prioritize risks, and recommend remediation."

| Requirement | Implemented Feature |
|---|---|
| Nmap scanning | Scanner page — 4 predefined safe profiles with allowlist enforcement |
| Host identification | Asset inventory populated from Nmap XML |
| Open port enumeration | Service records per asset with port/protocol/banner |
| Service identification | `-sV` service version probe integrated |
| Risk assessment | Deterministic findings engine with 11 rules (RULE-* identifiers) |
| Risk prioritization | Severity-ordered findings with remediation priority numbering |
| Remediation recommendations | Per-finding remediation text, evidence-grounded |
| AI-enhanced analysis | Gemini analyst with structured telemetry context |
| Reporting | JSON export, CSV export, print-to-PDF |

See [`docs/academic-demo-guide.md`](docs/academic-demo-guide.md) for the full demonstration walkthrough.
