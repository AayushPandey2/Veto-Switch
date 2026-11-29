# Veto-Switch platform

This branch contains the operator platform for the team’s Toggle Wars project: a React dashboard, authenticated FastAPI service, Flask test application, SQLite evidence store, and Flagsmith adapter.

The platform receives normalized findings, prepares reviewable proposals, requires an operator decision before each state change, and checks the resulting flag state and application behavior. Agent, remediation, and security modules are maintained in their separate project lanes; this checkout exposes the integration endpoint for normalized findings.

## Run the stack

Docker Desktop with Compose v2 is required for the complete stack. From the repository root in PowerShell:

    if (!(Test-Path .env)) { Copy-Item .env.example .env }
    docker compose up --build

Open:

- Dashboard: http://127.0.0.1:3000
- API reference: http://127.0.0.1:8000/docs
- Test application: http://127.0.0.1:5000

The ports bind to 127.0.0.1. Change the operator passphrase in the private, ignored .env file before connecting. The default adapter uses local flag state.

To work on the dashboard alone, install the locked frontend packages and start Vite:

    Set-Location platform/frontend
    npm ci
    npm run dev

The frontend proxies /api to 127.0.0.1:8000. Keep the API running while using dashboard actions.

## Connect a Flagsmith test environment

Create these four flags in a dedicated development environment:

| Flag | Purpose |
| --- | --- |
| search_v1 | Controlled vulnerable search case |
| search_v2 | Safe parameterized search variant |
| files_v1 | Controlled traversal case |
| files_v2 | Safe synthetic file reader |

In the private .env file, set KILLSWITCH_FLAG_ADAPTER=flagsmith and configure:

- KILLSWITCH_PLATFORM_FLAGSMITH_ENVIRONMENT_KEY
- KILLSWITCH_PLATFORM_FLAGSMITH_SERVER_ENVIRONMENT_KEY
- KILLSWITCH_PLATFORM_FLAGSMITH_MANAGEMENT_TOKEN
- KILLSWITCH_PLATFORM_FLAGSMITH_API_URL, if using a non-default API endpoint

Credentials stay on the server. Do not place them in frontend files, screenshots, chat, or commits. Keep the vulnerable-route gates disabled except during an explicitly controlled test.

The normal /search and /files routes use their safe implementation or a safe fallback. The controlled vulnerable examples require both KILLSWITCH_DEMO_MODE=true and KILLSWITCH_ALLOW_VULNERABLE_ROUTES=true, plus the corresponding flag. The file case reads from a fixed in-memory fixture; it does not read arbitrary disk paths.

## Review flow

1. Connect with the operator passphrase from .env.
2. Select a finding or create a controlled test finding. Integrations can submit normalized findings to POST /findings.
3. Analyze it. The service records a before-change observation and creates a time-limited proposal bound to the current flag state and environment.
4. Review the exact proposal and approve or reject it. Applying it is a separate request. Containment turns off the mapped vulnerable flag; enabling the safe variant remains a separate change.
5. Run verification. The service checks Flagsmith readback and calls the test application. Unknown or failed observations do not count as contained.
6. Review the fixed patch checks, route/flag coverage, event history, test telemetry, and evidence report. Patch checks do not deploy code.
7. A staged rollout or rollback creates its own proposal and requires a separate operator approval.

The platform maps SQL injection to /search and path traversal to /files. Other finding categories remain available for review but do not trigger an automatic flag change. External CVE feeds are not connected in this checkout.

## API endpoints

- GET /health — adapter status and whether local reset is available
- GET /flags and GET /flags/coverage — observed flag state and route mapping
- POST /incidents and POST /findings — controlled or normalized finding intake
- POST /incidents/{id}/analyze — evidence and containment proposal
- POST /proposals/{id}/decision and POST /proposals/{id}/apply — separate approval and apply steps
- POST /incidents/{id}/verify — post-change checks
- POST /incidents/{id}/patch and POST /incidents/{id}/patch/test — reviewable diff and fixed tests
- POST /incidents/{id}/rollout — staged release proposal
- POST /release-proposals/{id}/decision and POST /release-proposals/{id}/apply — separately approved stage
- GET /incidents/{id}/report — authenticated evidence export
- GET /telemetry and POST /telemetry/generate — bounded synthetic request records

State-changing requests require X-Operator-Passphrase. Approval and apply are separate. The local operator passphrase is not production authentication.

## Checks

Run the frontend build from platform/frontend:

    npm run build

Run the Python test suites from the repository root:

    $env:PYTHONPATH = "$PWD\platform"
    & .\.venv\Scripts\python.exe -m pytest platform\demo_app\tests platform\backend\tests -q

The end-to-end smoke script changes test state and leaves evidence records. Use it only when you intend to do that:

    & .\.venv\Scripts\python.exe platform\scripts\smoke.py

The script refuses live Flagsmith mutations unless an explicit real-change option and separate approval phrases are supplied. Review its output and the resulting records before cleanup.

## Team

- [Aayush Pandey (@aayushpandey)](https://github.com/aayushpandey) — agent foundation, investigation, and orchestration.
- [Pulkit Singh (@pulkitsinghdev)](https://github.com/pulkitsinghdev) — platform API, Flagsmith adapter, approvals, and dashboard.
- [Dhruv Dumra (@dhruvdumra)](https://github.com/dhruvdumra) — controlled security checks, target allowlist, and evidence.
- [Debashis Das (@valenbloodhunter)](https://github.com/valenbloodhunter) — flag coverage, staged rollout, rollback, and incident reports.

## Boundaries

The included identities, findings, and request samples are synthetic. This platform is a controlled test system, not a production security service. Flag creation is manual; missing or unreadable flags remain unknown. Keep the API and test routes on loopback and use a dedicated Flagsmith test environment.
