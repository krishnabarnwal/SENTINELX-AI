# SentinelX AI — Academic Demonstration Guide

**Assignment:** "Use Nmap on an authorized lab network to identify hosts, open ports, and services. Assess the results, prioritize risks, and recommend remediation."

---

## Prerequisites

Before starting the demonstration, verify these components are ready:

```powershell
# 1. Nmap installed and on PATH
nmap --version
# Expected: Nmap version 7.x (https://nmap.org)

# 2. MongoDB running
mongosh --eval "db.adminCommand('ping')"
# Expected: { ok: 1 }

# 3. Backend reachable
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health
# Expected: status=ok, nmapAvailable=true
```

---

## Step-by-Step Demonstration

### Step 1 — Start Both Services

**Terminal 1 — Backend:**
```powershell
cd "d:\MIni Projects\SentinelX AI\backend"
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — Frontend:**
```powershell
cd "d:\MIni Projects\SentinelX AI\frontend"
npm run dev
```

Open **http://localhost:5173** in your browser.

---

### Step 2 — Explore Demo Mode (No Scan Required)

The platform loads in **Demo Mode** by default, showing a seeded dataset of 12 lab assets, 16 findings, and 4 scans.

This satisfies the "demonstrate risk assessment" requirement without needing live network access.

**What to show:**
- Overview dashboard → Security Posture Score, severity distribution, top-risk assets
- Vulnerabilities page → evidence-based findings table with classification badges
- AI Analyst page → ask "Generate an executive security summary"

> **Note:** The posture score tooltip (hover over "Security Posture Score ⓘ") explains the calculation methodology.

---

### Step 3 — Import Real Nmap XML (Recommended for Academic Submission)

The safest demonstration method for lab environments is to run Nmap separately and import the XML output.

**Run Nmap on your authorized lab network:**
```bash
# On your lab machine (Linux/Windows with Nmap)
nmap -sV --top-ports 1000 -T3 -oX lab_scan.xml 192.168.56.0/24

# Or scan localhost only
nmap -sV --top-ports 1000 -T3 -oX localhost_scan.xml 127.0.0.1
```

**Import via UI:**
1. Go to **Scanner** page
2. Click **Choose .xml** in the Import Nmap XML section
3. Select your `lab_scan.xml` file
4. Click **Parse & Ingest Nmap XML**
5. The platform switches to **Live mode** automatically

**What you'll see:**
- Discovered hosts with IP, hostname, OS fingerprint
- Open ports with service banners (SSH, HTTP, MySQL, etc.)
- Automatically generated findings with severity, evidence, and remediation

---

### Step 4 — Live Nmap Scan (If Authorized)

If your lab environment allows it:

1. Go to **Scanner** page
2. The platform shows configured authorized targets (127.0.0.1, localhost, 192.168.56.0/24)
3. Select a target from the allowlist chips or type a lab IP
4. Choose a scan profile:
   - **Quick Host Discovery** — ICMP ping sweep
   - **Standard Service Enumeration** — `-sV` port + banner scan *(recommended)*
   - **Deep Service & OS Detection** — `-sV -O` with OS fingerprinting
5. Check the authorization confirmation checkbox
6. Click **Execute Authorized Scan**
7. Watch the live progress and poll results every 1.5 seconds
8. Results appear in the Scanner page and populate all dashboards

> **Security Note:** The backend enforces the allowlist server-side. Attempting to scan `8.8.8.8` or any public IP will be rejected with a 403/400 error regardless of frontend state.

---

### Step 5 — Analyze Results

After a scan completes:

**Assets page** → inventory of discovered hosts, click any row to see services and findings in a slide-over drawer.

**Vulnerabilities page** → all evidence-based findings sorted by severity:
- `confirmed_observation` — directly observed (open port, known service)
- `configuration_risk` — misconfiguration risk (Telnet, unencrypted Docker API, Redis without auth)
- `potential_vulnerability` — NVD advisory match (requires independent verification)

**AI Analyst page** → ask specific questions:
- "What are the most important security risks in my lab?"
- "Which services should I review first?"
- "Generate an executive security summary."
- "What changed since the previous scan?"

The AI analyst uses Gemini 2.5 Flash with your scan telemetry as context, or falls back to a deterministic rule engine if the API is unavailable.

---

### Step 6 — Generate a Report

Go to **Reports** page:
- **Print Report / Save PDF** → professional assessment report with findings table, severity distribution, methodology notes
- **Export JSON** → machine-readable full scan bundle
- **Export CSV** → findings table for spreadsheet analysis

---

## Findings Engine — Rule Reference

| Rule ID | Trigger | Severity | Classification |
|---|---|---|---|
| RULE-EOL-OS | CentOS 7 / Ubuntu 18.04 / Windows Server 2008 OS fingerprint | High | confirmed_observation |
| RULE-TELNET-OPEN | Port 23 or service=telnet | High | configuration_risk |
| RULE-DOCKER-PLAINTEXT | Port 2375 or service=docker | Critical | configuration_risk |
| RULE-REDIS-EXPOSED | Port 6379 or service=redis | Critical | configuration_risk |
| RULE-FTP-OPEN | Port 21 or service=ftp | Medium | configuration_risk |
| RULE-DB-EXPOSED | Port 3306/5432/27017 | Medium | configuration_risk |
| RULE-VNC-EXPOSED | Port 5900 or service=vnc | High | configuration_risk |
| RULE-SMB-EXPOSED | Port 445 or service=microsoft-ds | Medium | confirmed_observation |
| RULE-RDP-EXPOSED | Port 3389 or service=ms-wbt-server | Medium | configuration_risk |
| RULE-HTTP-CLEAR | Port 80/8080/8000 with http service | Low | confirmed_observation |
| RULE-SSH-INFO | Port 22 or service=ssh | Info | confirmed_observation |
| RULE-NVD-* | NVD API v2 keyword/CPE match | Variable (from CVSS) | potential_vulnerability |

---

## Posture Score Methodology

The Security Posture Score is a deterministic metric calculated as:

```
Score = max(12, min(99, 100 - Σ penalties))

Penalties per open/acknowledged finding:
  Critical: -8.5 pts
  High:     -3.2 pts
  Medium:   -0.9 pts
  Low:      -0.25 pts

(Informational findings carry no penalty)
```

**Limitations:** This is an exposure-based metric derived from port and service evidence. It is not a certified security assessment, penetration test result, or compliance audit. Version-matched advisory findings require independent patch verification before being treated as exploitable vulnerabilities.

---

## Troubleshooting

| Problem | Solution |
|---|---|
| "Nmap Binary Not Detected" | Add `C:\Program Files (x86)\Nmap` to PATH, or set `NMAP_BINARY_PATH=C:\Program Files (x86)\Nmap\nmap.exe` in `.env` |
| Backend offline | Run `uvicorn app.main:app --host 127.0.0.1 --port 8000` in backend directory with venv activated |
| MongoDB not connected | Start MongoDB service: `net start MongoDB` or `mongod` |
| Gemini API error | Check `GEMINI_API_KEY` in `.env`; deterministic fallback activates automatically |
| "Target outside allowlist" | Add your lab subnet to `AUTHORIZED_TARGETS` in `.env` or via Settings → Allowlist |
| Scan stuck at "running" | Check backend logs; scan timeout is 180 seconds |
| Port scan fails (Windows) | Run as Administrator (Nmap requires elevated privileges for raw sockets on Windows) |

---

## Running Tests

```powershell
# All 64 backend tests
cd backend
.\.venv\Scripts\python.exe -m pytest tests/ -v

# Frontend tests
cd frontend
npx vitest run

# TypeScript strict check
npx tsc --noEmit
```
