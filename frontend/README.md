# CyberShield Pro — Phase 10 frontend

React + TypeScript + Vite, Tailwind CSS, Axios, TanStack Query, React Router, Lucide and Recharts.

## Run locally (Windows PowerShell)
Extract the archive so that this directory is C:\CyberShield\frontend.
Keep any existing frontend in a separate backup directory; do not overwrite the backend.
Use a supported Node.js LTS release (Node 22 or newer recommended).

Terminal 1 (only if the backend is not already running):
```powershell
Set-Location C:\CyberShield
.\venv\Scripts\Activate.ps1
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Terminal 2:
```powershell
Set-Location C:\CyberShield\frontend
node --version
npm.cmd ci
npm.cmd run build
npm.cmd run dev
```

Open http://127.0.0.1:5173 and sign in with an existing CyberShield account.
The Vite proxy sends /api requests to http://127.0.0.1:8000. No database migration or backend replacement is required. No registration or account elevation is necessary if you have an existing account.

## Checks
- Login and dashboard load.
- Existing records are visible in the relevant modules, subject to backend authorization.
- An authorized operator can submit appropriate forms; viewer accounts are read-only.
- Logout returns to the login screen.
- The build command runs the TypeScript check and a production build.

The frontend was built successfully and browser-smoke-tested against an illustrative mock API. Verify the actual local backend contract and permissions before marking the integration complete. No mock server/data is shipped in this archive.

## Security and limitations
JWT is held in memory, not localStorage; refreshing the page requires signing in again. API authorization is always the responsibility of the backend. The default dev server listens on loopback and is intended for local development. Only assess explicitly authorized assets; the scanner UI uses the existing backend restrictions. This package does not install extra scanners, change the database, or add cloud infrastructure. API fields or routes may need adjustments if your local backend differs from the phase handoff. Do not put secrets in Vite environment files; frontend configuration is public.
