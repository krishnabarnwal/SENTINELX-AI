# SentinelX AI — v1.0 Release Checklist

Complete every item before pushing to a public GitHub repository or deploying the public demo.

## ⚠️ Pre-Release Security Actions

- [ ] **Rotate Gemini API key** — `git log -S "AIza"` found a potential key in commit `1af053f` (file: `backend/app/services/ai_analyst.py`). The current HEAD is clean (reads from env). Rotate the key in [Google AI Studio](https://aistudio.google.com) regardless.
- [ ] Optionally rewrite git history with `git filter-repo` or BFG Repo Cleaner to purge the old commit if the repo will be fully public. **Back up the repo first.**
- [ ] Confirm `backend/.env` is NOT tracked (`git status` should not show it).
- [ ] Confirm `backend/data/live_store.json` is NOT tracked.
- [ ] Confirm `frontend/.env.local` is NOT tracked.

## Code Quality Gates

- [ ] `npx tsc --noEmit` → zero errors
- [ ] `npx vitest run` → 29+ tests pass
- [ ] `python -m pytest -q` → 72+ tests pass
- [ ] `npm audit --omit=dev` → zero critical/high vulnerabilities (production deps only)

## Builds

- [ ] Normal build: `npm run build` succeeds, `dist/` is generated
- [ ] Public demo build: `$env:VITE_PUBLIC_DEMO="true"; npm run build` succeeds

## Repository Hygiene

- [ ] `.gitignore` excludes: `*.env`, `.env*`, `live_store.json`, `node_modules/`, `dist/`, `__pycache__/`, `.venv/`, `.vercel`
- [ ] `README.md` updated with current test counts, correct model name, demo link
- [ ] `docs/screenshots/` contains screenshots of all 9 pages (see `docs/screenshots/README.md`)
- [ ] `backend/scripts/README.md` documents migration and cleanup scripts
- [ ] No real IP addresses, hostnames, or internal infrastructure details in demo data

## GitHub Release

- [ ] Create tag: `git tag v1.0.0`
- [ ] Write release notes describing features, tech stack, known limitations
- [ ] Attach `frontend/dist/` as a release artifact (optional)

## Vercel Demo Deployment

- [ ] `VITE_PUBLIC_DEMO=true` set in Vercel environment variables
- [ ] Root directory set to `frontend`
- [ ] Deployment succeeds and all 9 pages are accessible
- [ ] Verify no backend calls are made (browser DevTools → Network tab → no requests to `localhost:8000`)
- [ ] Verify Demo/Live mode switcher is hidden in the deployed build
- [ ] Verify Scanner page shows the local-installation-required notice
