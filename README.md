<div align="center">

# vetoSwitch

### Contain the flaw. Keep the service on.

A security response platform that helps teams isolate vulnerable features, verify containment and safely restore functionality — without unnecessarily shutting down the entire application.

[![Foundation CI](https://github.com/AayushPandey2/Veto-Switch/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AayushPandey2/Veto-Switch/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)
![React](https://img.shields.io/badge/Frontend-React-61DAFB)
![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688)
![Flagsmith](https://img.shields.io/badge/Feature%20flags-Flagsmith-6837F1)
![Docker](https://img.shields.io/badge/Runtime-Docker-2496ED)

[Demo](#live-demonstration) · [What it does](#what-is-vetoswitch) · [Quick start](#quick-start) · [How to use](#how-to-use-vetoswitch) · [Testing](#testing)

</div>

## Live demonstration

<!-- Drag and drop the MP4 into the GitHub README editor on the blank line below, replacing this placeholder comment with the generated GitHub attachment URL. Keep the URL on a line by itself, outside HTML blocks. -->

<div align="center">

[![Watch the full demo on YouTube](https://img.shields.io/badge/Watch%20the%20demo-YouTube-FF0000?style=for-the-badge&logo=youtube&logoColor=white)](https://youtu.be/HLY0acfpRL8)

*See vetoSwitch in action: review a finding, scope the change, approve it and verify the result.*

</div>

## What is vetoSwitch?

Imagine an online application with a search feature, a file viewer and several other services. A security issue is discovered in search. Shutting down the whole application would affect users who are not even using search.

vetoSwitch demonstrates a more targeted approach. It identifies the affected feature, prepares a change to disable its vulnerable version, asks a human to approve the change and checks whether the application is still functioning safely.

Once a safe implementation is ready, the operator can gradually enable it for a small group of test users, expand the rollout and reverse the change if necessary.

**The goal is to contain the security issue, not shut down everything.**

vetoSwitch combines a working operator dashboard with AI investigation, security testing and remediation modules. The current dashboard is a controlled local demonstration using synthetic data, not a production security service.

## What can it do?

| Feature | What it means |
| --- | --- |
| Incident management | Create and review security findings in one workspace. |
| Feature flag containment | Disable the affected feature rather than the entire service. |
| Human approval | Review the exact proposed change before it is applied. |
| Verification | Check whether the flag changed and the application behaves safely. |
| Patch checks | Inspect a safe code alternative and run built-in security and functionality tests. |
| Progressive rollout | Introduce a safe version to selected test users in stages. |
| Rollback | Restore the previous targeting state through a separately approved action. |
| Flag coverage | Inspect routes, their feature flags and known or unknown flag states. |
| Telemetry | Review synthetic requests, application variants and responses. |
| Evidence reports | Export incident history and decisions as JSON or Markdown. |

## How it works

A **feature flag** is a software switch. It can control whether a feature or a particular implementation is enabled. vetoSwitch uses these switches as a containment mechanism.

The normal workflow is:

1. **Review:** receive or create a security finding.
2. **Analyze:** identify the affected feature and prepare a containment proposal.
3. **Approve:** let a human review the exact change.
4. **Apply:** disable the vulnerable feature using the approved proposal.
5. **Verify:** check both the flag state and the application's response.
6. **Recover:** test the safe version, roll it out gradually and roll back if needed.
7. **Report:** keep a record of the evidence, decisions and outcomes.

Approval and application are separate actions. A successful flag update alone is not enough to prove that a vulnerability has been contained.

## Architecture

The project has three main services that run together using Docker Compose:

| Service | Technology | Purpose |
| --- | --- | --- |
| Frontend | React, Vite, nginx | Dashboard where the operator reviews incidents and approves changes. |
| Backend | FastAPI, Python | Handles findings, proposals, approvals, flag operations and verification. |
| Demo application | Flask, Python | A controlled synthetic application used to demonstrate containment. |

SQLite stores local incidents, approval records, flag overrides and audit events. The backend uses either a local feature flag adapter or the real Flagsmith API. The frontend communicates with the backend through the `/api` proxy.

The repository also contains AI and security modules for investigation, flag mapping, blast-radius analysis, patch engineering, isolated verification, rollout planning and evidence reporting. Some of these are independently testable rather than fully connected to the dashboard. See [current status](#current-status-and-limitations).

## Quick start

### Requirements

- Git
- Docker Engine or Docker Desktop
- Docker Compose v2
- Python 3.11 or newer if you want to run the development tests outside Docker (CI uses Python 3.12)

You do not need a Gemini or Flagsmith account to try the local demo.

### 1. Download the project

```bash
git clone https://github.com/AayushPandey2/Veto-Switch.git vetoSwitch
cd vetoSwitch
```

### 2. Create your configuration

On Linux or macOS:

```bash
cp -n .env.example .env
```

On Windows PowerShell:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

The `.env` file contains private settings. The default configuration uses local feature flags and disables vulnerable demonstration routes. Do not commit this file.

### 3. Start the application

Make sure Docker is running. On Arch Linux, if necessary, run `sudo systemctl start docker`.

```bash
docker compose up -d --build
docker compose ps
```

The frontend, backend and demo application should report healthy once initialization finishes.

### 4. Open the dashboard

| Page | URL |
| --- | --- |
| Dashboard | [http://localhost:3000/dashboard](http://localhost:3000/dashboard) |
| Home page | [http://localhost:3000](http://localhost:3000) |
| API documentation | [http://localhost:8000/docs](http://localhost:8000/docs) |
| Backend health | [http://localhost:8000/health](http://localhost:8000/health) |
| Demo application health | [http://localhost:5000/health](http://localhost:5000/health) |

### 5. Connect to the workspace

Enter the value of `VETOSWITCH_OPERATOR_PASSPHRASE` from your private `.env` file into the **Operator passphrase** field, then click **Connect API**.

The default local demo passphrase is `local-demo-passphrase`. Change it for your own setup. This is an application login passphrase, not a Gemini or Flagsmith API key.

## How to use vetoSwitch

### Prepare a controlled demonstration (optional)

The default setup is safe: vulnerable flags are off. To observe a real before-and-after containment result, use a fresh, isolated local test project with the included synthetic data.

Stop the ordinary stack first to free the ports:

```bash
docker compose down
```

On Linux or macOS, start an isolated test stack:

```bash
env VETOSWITCH_DEMO_MODE=true \
VETOSWITCH_ALLOW_VULNERABLE_ROUTES=true \
VETOSWITCH_FLAG_ADAPTER=local \
VETOSWITCH_FLAG_SEARCH_V1=true \
VETOSWITCH_FLAG_SEARCH_V2=false \
VETOSWITCH_FLAG_FILES_V1=true \
VETOSWITCH_FLAG_FILES_V2=false \
docker compose -p veto-testing up -d --build
```

This uses a separate Compose project and database volume. For PowerShell, set the equivalent `$env:VARIABLE = 'value'` settings in your test terminal before running Compose, and remove them when finished.

> [!WARNING]
> Use these settings only for the included local synthetic demo. Never expose the demo ports to the public internet or use real customer data. A previously used test database may retain flag overrides; check the initial flag states in the dashboard before testing. Resetting test data clears records and explicitly sets all flags off, so it does not recreate the initial vulnerable baseline.

### Step 1 — Check the feature flags

Open **Flag coverage** in the sidebar. In a fresh controlled test stack, the starting states should be:

| Feature flag | Meaning | Initial state |
| --- | --- | --- |
| `search_v1` | Controlled vulnerable search | ON |
| `search_v2` | Safe search implementation | OFF |
| `files_v1` | Controlled vulnerable file feature | ON |
| `files_v2` | Safe file implementation | OFF |

The normal search and file routes have safe fallback behavior. In the ordinary, non-test setup all four flags start off.

### Step 2 — Create a finding

Go to **Incidents**, select **Search injection** or **File path traversal**, add a short evidence summary and click **Add test finding**.

A new incident should appear in the queue with an incident ID. Creating a finding does not change any feature flags.

### Step 3 — Analyze the finding

Select the incident and click **Analyze finding**.

The backend prepares a proposal that identifies the affected route, the vulnerable flag, the current flag state, the target environment and the exact proposed change. Review the before-change observation, proposal hash and 15-minute expiry.

### Step 4 — Approve and apply

Click **Approve exact change** after reviewing the proposal. The flag must not change simply because the proposal has been approved.

Click **Apply approved change** to execute it. For the search scenario, `search_v1` should turn off. The file flags should remain unchanged, and the safe search flag remains separately controlled.

### Step 5 — Verify containment

Click **Run verification**.

The system checks the flag readback and the running demo application. It also checks that the unaffected status route still works. A successful result should be marked **Verified**. If the result is failed or unknown, do not treat the issue as contained.

### Step 6 — Review and test the safe patch

Click **View patch option** to inspect the safe implementation, then click **Run patch tests**.

The dashboard runs fixed synthetic security and functionality checks. These checks must pass before a rollout can be prepared. This feature does not deploy new code; the safe implementation is already included in the demo.

### Step 7 — Roll out the safe version

Choose **5%** and click **Prepare stage**. Review the selected test identities, then click **Approve exact stage** and **Apply stage**.

There are 20 seeded test identities in the demo:

| Rollout stage | Targeted identities |
| --- | ---: |
| 5% | 1 |
| 25% | 5 |
| 50% | 10 |
| 100% | 20 |

Review the readback and actual application evaluation before increasing the percentage. Every stage needs its own approval.

### Step 8 — Test rollback

Select the latest recoverable rollout and click **Propose rollback**. Review, approve and apply the separate rollback proposal.

The previous identity targeting should be restored without re-enabling the original vulnerable feature.

### Step 9 — Review telemetry and export reports

Open **Telemetry**, enter a request count such as `20` and click **Send test requests**. The dashboard should display synthetic request observations and response information.

Return to the incident and use **Export evidence report** to save the JSON or Markdown report. The report records the incident, proposal, decisions, verification and recovery history.

## API configuration

### Local mode (default)

```dotenv
VETOSWITCH_FLAG_ADAPTER=local
```

The application uses FastAPI and a local SQLite-backed feature flag adapter. No external API credentials are required.

### Real Flagsmith (optional)

Create a dedicated development environment in [Flagsmith](https://www.flagsmith.com/) containing the four feature flags listed above. Configure the following variables in your private `.env` file:

```dotenv
VETOSWITCH_FLAG_ADAPTER=flagsmith
VETOSWITCH_PLATFORM_FLAGSMITH_ENVIRONMENT_KEY=
VETOSWITCH_PLATFORM_FLAGSMITH_SERVER_ENVIRONMENT_KEY=
VETOSWITCH_PLATFORM_FLAGSMITH_MANAGEMENT_TOKEN=
```

Fill in the appropriate credentials for that test environment, then recreate the containers using `docker compose up -d --build`. Keep management credentials on the server; never paste them into the browser or commit them.

Check `http://localhost:8000/health`: `local_sqlite_demo` means local mode and `flagsmith_management_api` means the real adapter is selected. Selecting the real adapter does not by itself establish that credentials, flag mappings or permissions are correct.

### Gemini (AI development)

The repository includes a Gemini provider and an offline fixture provider for the AI foundation. The default is `offline_fixture`. Live Gemini use requires an explicitly configured model and API key; see the [LLM integration guide](docs/llm_integration.md).

The current dashboard's **Analyze finding** operation uses deterministic local mapping and is not a live Gemini investigation. Configuring a Gemini key alone does not connect the complete AI workflow to the dashboard.

## Testing

To set up a local Python environment on Linux or macOS:

```bash
python -m venv .venv
.venv/bin/python -m pip install -e ".[dev,platform]"
.venv/bin/python -m pip install -r platform/requirements.txt
```

On Windows, use `.venv\Scripts\python.exe` instead of `.venv/bin/python`.

| What to test | Command (from repository root) |
| --- | --- |
| Core and cross-branch tests | `.venv/bin/python -m pytest -q` |
| Platform tests | `.venv/bin/python -m pytest platform/backend/tests platform/demo_app/tests -q` |
| Cross-branch integration | `.venv/bin/python -m pytest tests/integration/test_cross_branch_integration.py -v` |
| Security tests | `.venv/bin/python -m pytest security/tests -q -m "not network"` |

The standalone security suite may require additional dependencies or a running Docker daemon for particular tests. See its [README](security/README.md) for details.

For a complete local platform smoke test, start the controlled test stack and run:

```bash
.venv/bin/python platform/scripts/smoke.py
```

The smoke test creates an incident, applies local containment, verifies the result, runs patch checks, rolls out to a test cohort, performs rollback and exports evidence. It changes test state; use an isolated environment. It refuses real Flagsmith mode by default.

To check the frontend production build independently:

```bash
cd platform/frontend
npm ci
npm run build
```

The [Foundation CI workflow](https://github.com/AayushPandey2/Veto-Switch/actions) runs Python linting, type checks, simulations, evaluations and tests. A passing CI run does not establish live Flagsmith or full Docker runtime readiness.

## Updating and stopping the project

To update an ordinary running checkout with a clean working tree:

```bash
git switch main
git pull --ff-only origin main
docker compose up -d --build
```

To stop it:

```bash
docker compose down
```

For the isolated testing stack, use `docker compose -p veto-testing down` instead. When returning to normal mode, make sure the vulnerable demo settings in your environment are disabled before starting the ordinary stack again.

Avoid `docker compose down -v` unless you intentionally want to delete the selected project's stored data.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| Dashboard says disconnected | Run `docker compose ps`, open the backend health URL and check the operator passphrase. |
| Container fails to start | Run `docker compose logs --tail=100 backend demo-app frontend`. |
| Flag state is unknown | Check the selected adapter, feature names, environment and permissions. |
| Verification fails | Inspect the incident's verification evidence. Do not continue to rollout until it passes. |
| Python cannot import FastAPI | Install `.[dev,platform]` in the active virtual environment. |
| Frontend dependency error | Run `npm ci` in `platform/frontend` before rebuilding. |

For an isolated test stack, add `-p veto-testing` to the Compose commands.

## Repository structure

```text
vetoSwitch/
├── agent_core/      # AI investigation, orchestration and flag intelligence
├── remediation/     # Patch, verification, rollout, rollback and reporting
├── security/        # Controlled scanner, verifier and patch-testing tools
├── shared/          # Common data models, settings and interfaces
├── platform/
│   ├── frontend/    # React dashboard
│   ├── backend/     # FastAPI control plane
│   ├── demo_app/    # Synthetic Flask application
│   └── scripts/     # Platform smoke test
├── config/          # Policies and route/feature mappings
├── tests/           # Core and integration tests
├── docs/            # Detailed technical documentation
├── docker-compose.yml
└── .env.example
```

## Current status and limitations

| Component | Current status |
| --- | --- |
| Dashboard and local backend | Implemented |
| Approval, containment and verification workflow | Implemented for the controlled demo |
| Rollout, rollback and evidence reports | Implemented for synthetic identities |
| Static flag coverage audit | Integrated into the backend when its AI modules are available |
| Real Flagsmith adapter | Implemented; live testing requires dedicated credentials |
| AI investigator and Gemini provider | Implemented as core modules; complete dashboard integration remains pending |
| Standalone security service | Implemented; automatic finding delivery into the dashboard is not established |
| AI-generated patches and deployment | Core patch engineering modules exist; the dashboard uses fixed patch checks and does not deploy code |
| Production operation | Not established; stronger authentication and independent security validation are required |

The project is designed around human approval, least-disruptive containment, evidence-based verification and server-side credentials. Unknown outcomes must remain unknown, rather than being reported as successful.

## Further documentation

- [Platform guide](platform/README.md)
- [Security subsystem](security/README.md)
- [AI investigator](docs/investigator.md)
- [LLM integration](docs/llm_integration.md)
- [Flag coverage](docs/flag_coverage.md)
- [Cross-branch integration](docs/cross_branch_integration.md)
- [Development guide](docs/development_guide.md)

## Team

| Contributor | Area |
| --- | --- |
| [Aayush Pandey](https://github.com/AayushPandey2) | AI agent foundation, investigation and orchestration |
| [Pulkit Singh](https://github.com/pulkitsinghdev) | Platform API, Flagsmith adapter, approvals and dashboard |
| [Dhruv Dumra](https://github.com/dhruvdumra) | Security checks, target allowlist and evidence |
| [Debashis Das](https://github.com/valenbloodhunter) | Flag coverage, rollout, rollback and incident reports |

[View all contributors](https://github.com/AayushPandey2/Veto-Switch/graphs/contributors)

---

<div align="center">

**vetoSwitch — Review. Approve. Verify.**

Built for the Toggle Wars hackathon, exploring AI agents and feature flags for safer incident response.

</div>
