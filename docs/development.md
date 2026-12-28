# Development and verification

[Project home](../README.md) · [Source map](architecture.md) · [Security](security.md)

## Backend

Use Python 3.13 for parity with the container. From the repository root on Windows, run

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python -m pip install -r backend/requirements-dev.txt
Set-Location backend
..\.venv\Scripts\python -m pytest -q
Set-Location ..
```

On Linux or macOS, use `python3 -m venv .venv` and replace the Windows interpreter path with `.venv/bin/python`. Backend tests use isolated SQLite fixtures. The Compose application uses PostgreSQL and pgvector.

## Frontend

Use Node.js 24. Start a disposable demo with the [launcher](../README.md#quick-start) and run these commands from the repository root.

```powershell
Set-Location frontend
npm ci
npx tsc --noEmit
npx playwright install chromium
npm test
```

The browser suite uses the generated role keys and expects the application on ports 3000 and 8000. The admin workflow writes synthetic records and simulates approval. Keep it separate from live investigations. For a separate demo, use a fresh project directory with a distinct name and fresh credentials after stopping any stack on those ports.

Live integration tests require data that a clean checkout does not include. With the local model, live Wazuh profile and matching retained lab cases, run the following from `frontend` in PowerShell.

```powershell
$env:TRIAGELOOM_LIVE_REVIEW = "1"
npm test -- tests/behavior.spec.ts tests/copilot.spec.ts tests/assurance.spec.ts
```

The Wazuh and signal tests additionally use `WAZUH_RULE` to identify a known escalated rule. Inspect the test prerequisites before enabling them. Browser captures are written under ignored test output directories.

## Releasing source

The [CI workflow](../.github/workflows/ci.yml) checks the backend and builds the demo for browser tests. Tags beginning with `v` also produce a tracked-source archive. No deployment runs automatically.

Before publishing, inspect `git status --short`, `git diff --cached` and `git ls-files`. Keep role keys, SIEM exports, local captures, database files and model weights private. Use `git archive --format=zip --prefix=TriageLoom/ -o TriageLoom.zip HEAD` for a source-only release. A ZIP omits Git history. Push the Git branch to preserve commit attribution.
