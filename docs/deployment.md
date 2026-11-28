# SentinelX AI — Deployment Guide

## Public Demo Deployment (Vercel)

The public demo is a **frontend-only** static SPA deployment. No backend is required.
All network scanning is simulated from the built-in demo dataset.

### Prerequisites

- Node.js 18+
- A [Vercel](https://vercel.com) account
- This repository forked or cloned

### Environment Variables (Vercel Dashboard)

| Variable | Value | Purpose |
|---|---|---|
| `VITE_PUBLIC_DEMO` | `true` | Activates public demo mode: forces Demo data, disables live backend calls, shows demo banner |

> [!IMPORTANT]
> Do **not** set `VITE_GEMINI_API_KEY` or any real credentials in Vercel environment variables for the public demo. The frontend never calls the backend in demo mode.

### Build Configuration (Vercel)

| Setting | Value |
|---|---|
| **Framework Preset** | Vite |
| **Root Directory** | `frontend` |
| **Build Command** | `npm run build` |
| **Output Directory** | `dist` |
| **Install Command** | `npm install` |

Vercel SPA routing is configured via [`frontend/vercel.json`](../frontend/vercel.json) — all routes rewrite to `index.html`.

### Deploy Steps

1. Push this repository to GitHub.
2. Import the repo in Vercel → select **frontend** as the root directory.
3. Add `VITE_PUBLIC_DEMO = true` in **Settings → Environment Variables**.
4. Click **Deploy**.

---

## Local Full-Stack Installation

### Requirements

| Component | Version |
|---|---|
| Python | 3.11+ |
| Node.js | 18+ |
| MongoDB | 6.0+ (optional — JSON fallback available) |
| Nmap | 7.90+ |
| Npcap | 1.80+ (Windows only) |

### Backend Setup

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Create .env from template
cp .env.example .env
# Edit .env — set GEMINI_API_KEY, MONGODB_URL, AUTHORIZED_TARGETS
```

### Backend Environment Variables

```env
GEMINI_API_KEY=your_key_here
MONGODB_URL=mongodb://localhost:27017
MONGODB_DB_NAME=sentinelx_ai
AUTHORIZED_TARGETS=127.0.0.1,localhost,192.168.56.0/24
NMAP_BINARY_PATH=nmap
LOG_LEVEL=INFO
```

### Start Backend

```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```

### Frontend Setup

```powershell
cd frontend
npm install
# Normal build (no VITE_PUBLIC_DEMO set → live mode available)
npm run build
# Or dev server:
npm run dev
```

### Frontend opens at

`http://localhost:5173` (dev) or serve `dist/` with any static host.

---

## Security Notes

- **Never commit `.env` files** — `.gitignore` excludes them.
- **Rotate your Gemini API key** before making the repository public if it was ever hardcoded (see release checklist).
- The backend enforces an `AUTHORIZED_TARGETS` allowlist — scanning arbitrary internet hosts is rejected server-side.
- The public demo build (`VITE_PUBLIC_DEMO=true`) makes **zero network requests** to any backend.
