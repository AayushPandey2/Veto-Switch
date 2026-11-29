# Veto-Switch

## Security response through Flagsmith

Veto-Switch connects a security finding to a scoped feature-flag change. The platform records evidence, requires an operator to approve the exact proposal, applies the change, and checks the flag state and application response.

This checkout is the platform lane: a React dashboard, authenticated FastAPI service, Flask test application, SQLite evidence store, and Flagsmith adapter. The agent, remediation, and security lanes are maintained in their respective project branches; this platform accepts normalized findings through its API.

## Start the full stack

Docker Desktop with Compose v2 is required for the all-in-one stack. From the repository root in PowerShell:

    if (!(Test-Path .env)) { Copy-Item .env.example .env }
    docker compose up --build

Open the dashboard at http://127.0.0.1:3000, the API at http://127.0.0.1:8000/docs, and the test application at http://127.0.0.1:5000. Host ports bind to loopback.

Set a private operator passphrase in .env before connecting. The default Flagsmith adapter is local; configure a dedicated Flagsmith test environment before selecting the live adapter. Never commit the Management API token.

Stop Compose with Ctrl+C or run docker compose down. The named data volume remains.

## Frontend-only work

The dashboard uses Node.js, npm, React, and Vite. From platform/frontend:

    npm ci
    npm run dev

The Vite server proxies /api to 127.0.0.1:8000, so the API must also be running to use the platform.

For the Toggle Wars Flagsmith hackathon, the team targets the AI Agents and Feature Flags track. Agent and security lanes provide findings; this branch provides the operator approval and Flagsmith workflow.

## Project scope

- Supported controlled findings: SQL injection on /search and path traversal on /files.
- An operator reviews and approves each containment, rollout, or rollback proposal.
- Verification checks Flagsmith readback and the test application response.
- Test identities, requests, and findings are synthetic. No customer traffic or production service is connected.
- Other finding types can be recorded, but they do not receive an automatic flag action.
- Patch checks run fixed tests; the patch view does not deploy application code.

See [platform/README.md](platform/README.md) for Flagsmith setup, API workflow, and checks.
