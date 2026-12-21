# CYBERSEV-AI — Local Runtime & Standalone Startup Guide

## 1. Prerequisites & Environment

- **Python Environment:** `.venv` (`Python 3.11.9` with `scikit-learn==1.7.2`, `numpy==2.2.6`, `scipy==1.15.3`, `joblib==1.5.2`)
- **Node.js & Next.js:** `Next.js 16.5.1` (`output: "standalone"`)
- **Local Configuration File:** `.env` (gitignored; automatically loaded on backend startup unless `CYBERSEV_SKIP_STARTUP_INIT=1`)

> **Token Note:** Switching from an ephemeral process secret to the persistent `.env` `JWT_SECRET_KEY` (or changing `JWT_SECRET_KEY` and restarting the backend) invalidates previously issued browser/dev JWT tokens. Sign in again at `http://localhost:3000/login` after such a restart.

---

## 2. Production-Mode Local Startup (Standalone Next.js + FastAPI)

### Start Backend (`127.0.0.1:8000`)
From the repository root:
```powershell
.venv/Scripts/python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

### Build & Start Standalone Frontend (`localhost:3000`)
From `frontend/`:
```powershell
npm run build
npm run start
```
- `npm run start` invokes `node scripts/start-standalone.mjs`, which:
  1. Copies `.next/static` into `.next/standalone/.next/static` and `public/` into `.next/standalone/public`.
  2. Launches `node .next/standalone/server.js` with `PORT=3000`, `HOSTNAME=0.0.0.0`, and `BACKEND_INTERNAL_URL=http://127.0.0.1:8000`.
- All browser requests go same-origin to `/api/v1/*`, handled at runtime by `frontend/src/app/api/v1/[...path]/route.ts`, forwarding dynamically to `BACKEND_INTERNAL_URL`.

---

## 3. Development-Mode Startup (With Hot Reload)

### Backend with Reload (`127.0.0.1:8000`)
From the repository root:
```powershell
.venv/Scripts/python.exe -m uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

### Frontend Dev Server (`localhost:3000`)
From `frontend/`:
```powershell
npm run dev
```

---

## 4. Database Safety & Testing Commands

- Never delete `data/cybersev.db-wal` or `data/cybersev.db-shm` while SQLite is running.
- Run isolated backend tests without touching `data/cybersev.db`:
```powershell
.venv/Scripts/python.exe -m pytest tests/ --ignore=tests/test_research_validation.py -v --tb=short
```
- Verify frozen ML model compatibility (zero `InconsistentVersionWarning`):
```powershell
.venv/Scripts/python.exe scripts/run_offline_inference.py
```
- Verify health & readiness endpoints:
  - Backend direct: `http://127.0.0.1:8000/api/v1/health` and `http://127.0.0.1:8000/api/v1/ready`
  - Proxied via standalone frontend: `http://localhost:3000/api/v1/health` and `http://localhost:3000/api/v1/ready`
