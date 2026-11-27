# SentinelX AI — System Architecture

## 1. High-Level Overview

SentinelX AI uses a modular client–server architecture designed for localhost-first security operations in authorized academic or lab environments:

```
┌────────────────────────────────────────┐
│        React + TypeScript SPA          │
│  (Vite, Tailwind, Recharts, ReactFlow) │
│   - Demo Data Mode (Immediate Use)     │
│   - Live Lab Mode (FastAPI REST Sync)  │
└───────────────────┬────────────────────┘
                    │ HTTP/JSON (127.0.0.1:8000)
┌───────────────────▼────────────────────┐
│           FastAPI Backend              │
│  - Security Controls & Allowlist Guard │
│  - Controlled Nmap Subprocess Runner   │
│  - Nmap -oX XML Parser (ElementTree)   │
│  - Deterministic Findings Engine       │
│  - Gemini AI Analyst + Local Fallback  │
└─────────┬────────────────────┬─────────┘
          │                    │
┌─────────▼─────────┐  ┌───────▼──────────┐
│  Nmap Binary      │  │ Persistence      │
│  (shell=False)    │  │ MongoDB or       │
│  -oX stdout XML   │  │ JSON Fallback    │
└───────────────────┘  └──────────────────┘
```

## 2. Security Controls

- **Allowlist Enforcement:** Every live scan request passes through `validate_and_authorize_target`, which validates IPv4/CIDR/hostname format, blocks shell metacharacters (`; & | $ < > !`), rejects public internet IP ranges, enforces a `/22` CIDR ceiling, and checks `AUTHORIZED_TARGETS`.
- **Safe Subprocess Execution:** `build_nmap_argv` constructs an explicit argument list passed to `asyncio.create_subprocess_exec(*argv)` (`shell=False`) with timeout and concurrent scan limits.
- **Evidence Integrity:** Findings distinguish `confirmed_observation`, `configuration_risk`, `potential_vulnerability`, `verified_vulnerability`, and `insufficient_evidence`. Neither the findings engine nor the AI analyst fabricates CVEs or CVSS scores.
- **Sanitized AI Context:** `ai_analyst.py` strips raw XML/credentials and forwards only structured asset/finding summaries to Google Gemini, with automatic fallback to a deterministic rule-based analyst when `GEMINI_API_KEY` is absent.
