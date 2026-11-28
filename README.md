# SentinelX AI
[![Live Demo](https://img.shields.io/badge/Live_Demo-SentinelX_AI-14B8A6?style=for-the-badge&logo=vercel)](https://sentinelx-ai-beige.vercel.app)

**Discover. Analyze. Prioritize. Protect.**

> An AI-powered network scanning, service enumeration, vulnerability assessment, and security intelligence platform for authorized lab environments.

## Application Showcase

### Security Command Center

![SentinelX AI Dashboard](docs/screenshots/01-dashboard.jpg)

### Platform Modules

| Authorized Network Scanner | Asset Inventory |
|---|---|
| ![Network Scanner](docs/screenshots/02-scanner.jpg) | ![Asset Inventory](docs/screenshots/03-inventory.jpg) |

| Interactive Network Topology | Vulnerability Intelligence |
|---|---|
| ![Network Topology](docs/screenshots/04-topology.jpg) | ![Vulnerabilities](docs/screenshots/05-vulnerabilities.jpg) |

| AI Security Analyst | Scan History |
|---|---|
| ![AI Analyst](docs/screenshots/06-ai-analyst.jpg) | ![Scan History](docs/screenshots/07-history.jpg) |

| Security Assessment Reports | Platform Settings |
|---|---|
| ![Reports](docs/screenshots/08-reports.jpg) | ![Settings](docs/screenshots/10-settings.jpg) |

### Public Demo Edition

![Public Demo](docs/screenshots/09-public-demo.jpg)

The public edition uses simulated network telemetry and deterministic local analysis. Live scanning, private backend access, and external AI requests are disabled.

Real Nmap scanning and Gemini-powered analysis are available through the private local installation for authorized lab environments only.

[![Backend Tests](https://img.shields.io/badge/backend%20tests-72%20passing-22C55E?style=flat-square)](backend/tests/)
[![Frontend Tests](https://img.shields.io/badge/frontend%20tests-29%20passing-22C55E?style=flat-square)](frontend/src/__tests__/)
[![TypeScript](https://img.shields.io/badge/TypeScript-strict%20mode-3B82F6?style=flat-square)](frontend/tsconfig.json)

---

## Two Editions

| | **Public Demo** | **Local Edition** |
|---|---|---|
| **Deployment** | Vercel (frontend-only) | Your machine |
| **Backend** | Not required | FastAPI + MongoDB |
| **Scanning** | Simulated demo dataset | Real Nmap + Npcap |
| **AI Analyst** | Deterministic local | Gemini API |
| **Data** | Synthetic network data | Live scan results |

ðŸ”— **[Live Public Demo â†’](https://sentinelx-ai.vercel.app)** *(uses `VITE_PUBLIC_DEMO=true`)*

---

## Architecture

```mermaid
flowchart LR
    subgraph Frontend ["Frontend (React / Vite / Tailwind)"]
        UI["9 Pages\nDashboard Â· Scanner Â· Assets\nTopology Â· Findings Â· Analyst\nHistory Â· Reports Â· Settings"]
        Store["Zustand Store\nDemo & Live datasets"]
        Demo["Demo Dataset\n12 assets Â· 16 findings"]
    end

    subgraph Backend ["Backend (FastAPI / Python)"]
        API["REST API\n/api/v1/*"]
        Scanner["Scanner Service\nNmap subprocess"]
        Findings["Findings Engine\n11 detection rules"]
        AI["AI Analyst\nGemini 3.1 Flash Lite"]
        NVD["NVD Advisory\nCVE enrichment"]
        DB["MongoDB\n+ JSON fallback"]
    end

    UI --> Store
    Store -->|live mode| API
    API --> Scanner --> Findings --> DB
    API --> AI --> NVD
    Store -->|demo mode| Demo
```

---

## Quick Start â€” Local Installation

### Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.11+ | Backend runtime |
| Node.js | 18+ | Frontend build toolchain |
| Nmap | 7.9+ | [nmap.org/download](https://nmap.org/download.html) â€” install with Npcap on Windows |
| MongoDB | 6+ | Local instance on `localhost:27017` (optional â€” JSON fallback available) |
| Gemini API Key | â€” | Optional â€” [aistudio.google.com](https://aistudio.google.com) free tier |

### 1. Configure Environment

```powershell
cd backend
cp .env.example .env
```

Edit `backend/.env`:
```env
GEMINI_API_KEY=your_key_here    # Required for AI analyst (omit for deterministic fallback)
NVD_API_KEY=                    # Optional â€” higher NVD rate limits
NMAP_BINARY_PATH=nmap           # Or full path: C:\Program Files (x86)\Nmap\nmap.exe
AUTHORIZED_TARGETS=127.0.0.1,localhost,192.168.56.0/24
MONGODB_URL=mongodb://localhost:27017
MONGODB_DB_NAME=sentinelx_ai
```

### 2. Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

### 3. Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open: **http://localhost:5173**

---

## Vercel Public Demo Deployment

See [`docs/deployment.md`](docs/deployment.md) for the full deployment guide.

**Key settings:**

| Vercel Setting | Value |
|---|---|
| Root Directory | `frontend` |
| Build Command | `npm run build` |
| Output Directory | `dist` |
| `VITE_PUBLIC_DEMO` | `true` |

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

## Tech Stack

**Frontend:** React 19 Â· TypeScript Â· Vite Â· Tailwind CSS Â· Zustand Â· Recharts Â· React Flow Â· Vitest

**Backend:** Python 3.11 Â· FastAPI Â· Uvicorn Â· Motor (async MongoDB) Â· python-nmap Â· Google Generative AI SDK Â· pytest

**AI:** Gemini 3.1 Flash Lite (via `GEMINI_API_KEY`) with deterministic local fallback

**Data:** MongoDB 6+ with automatic JSON file fallback Â· NVD CVE API v2

---

## Security Architecture

- **No `shell=True` subprocess execution** â€” Nmap arguments are explicitly constructed as a list
- **Allowlist enforced server-side** â€” frontend cannot bypass backend authorization
- **Public IP rejection** â€” only RFC1918/loopback targets accepted
- **CIDR ceiling** â€” maximum /22 (1024 hosts) per scan
- **XML XXE protection** â€” entity declarations rejected before parsing
- **Prompt injection resistance** â€” scan banners treated as untrusted display data
- **No CVE fabrication** â€” only real NVD data; NullAdvisoryProvider when offline
- **Backend binds to 127.0.0.1** â€” not exposed to public networks
- **Test isolation** â€” all pytest tests use a dedicated `sentinelx_ai_test` database

---

## Running Tests

```powershell
# Backend (72 tests)
cd backend
.\.venv\Scripts\python.exe -m pytest -q

# Frontend (29 tests)
cd frontend
npx vitest run
```

---

## Screenshots

> Place screenshots in `docs/screenshots/` â€” see [`docs/screenshots/README.md`](docs/screenshots/README.md).

---

## Academic Requirement Mapping

> "Use Nmap on an authorized lab network to identify hosts, open ports, and services. Assess the results, prioritize risks, and recommend remediation."

| Requirement | Implemented Feature |
|---|---|
| Nmap scanning | Scanner page â€” 4 predefined safe profiles with allowlist enforcement |
| Host identification | Asset inventory populated from Nmap XML |
| Open port enumeration | Service records per asset with port/protocol/banner |
| Service identification | `-sV` service version probe integrated |
| Risk assessment | Deterministic findings engine with 11 rules (RULE-* identifiers) |
| Risk prioritization | Severity-ordered findings with remediation priority numbering |
| Remediation recommendations | Per-finding remediation text, evidence-grounded |
| AI-enhanced analysis | Gemini analyst with structured telemetry context |
| Reporting | JSON export, CSV export, print-to-PDF |

See [`docs/academic-demo-guide.md`](docs/academic-demo-guide.md) for the full demonstration walkthrough.

---

## Release Notes

See [`docs/release-checklist.md`](docs/release-checklist.md) before making this repository public.
