<div align="center">

# Veto-Switch

**Contain the flaw. Keep the service on.**

An AI-assisted, evidence-driven security incident containment, remediation and recovery platform built around feature flags, human approval and verifiable outcomes.

[![Foundation CI](https://github.com/AayushPandey2/Veto-Switch/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AayushPandey2/Veto-Switch/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)
![React](https://img.shields.io/badge/Frontend-React-61DAFB)
![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688)
![Flagsmith](https://img.shields.io/badge/Feature_flags-Flagsmith-6837F1)
![Docker](https://img.shields.io/badge/Runtime-Docker-2496ED)

**[Quick start](#quick-start) · [How to use](#how-to-use-veto-switch) · [Architecture](#architecture) · [Testing](#testing) · [Current limitations](#current-limitations)**

</div>

---

## What is Veto-Switch?

Veto-Switch (also referred to as **Killswitch X** in the internal code and documentation) is a security response control plane that helps operators deal with a vulnerable feature without unnecessarily shutting down an entire application.

Imagine a website with a search feature, a file viewer and several other services. A security test discovers a problem in the search feature. Taking the entire website offline would affect everyone, even people who never use search. Veto-Switch demonstrates a more targeted response: identify the affected feature, propose disabling its vulnerable version, let a human approve the change, verify that the application is safe, and gradually restore the safe version.

The repository combines a working local operator dashboard with a broader AI, security and remediation foundation. The dashboard currently runs a controlled demonstration using synthetic data; the complete AI-driven production workflow remains an integration goal.

> [!IMPORTANT]
> Veto-Switch is currently a controlled development and hackathon demonstration, not a production security service. Use the included synthetic targets only. A local demo result must not be interpreted as proof that a real application is secure.

## Table of contents

- [Why Veto-Switch?](#why-veto-switch)
- [Key features](#key-features)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Repository structure](#repository-structure)
- [Quick start](#quick-start)
- [How to use Veto-Switch](#how-to-use-veto-switch)
- [API and credential configuration](#api-and-credential-configuration)
- [Using the AI foundation](#using-the-ai-foundation)
- [Using the security service](#using-the-security-service)
- [API reference](#api-reference)
- [Testing](#testing)
- [Development and maintenance](#development-and-maintenance)
- [Troubleshooting](#troubleshooting)
- [Security principles](#security-principles)
- [Current limitations](#current-limitations)
- [Documentation](#documentation)
- [Team and contributions](#team-and-contributions)

## Why Veto-Switch?

Traditional incident response often leaves a team choosing between continuing to run vulnerable code, rushing an emergency patch, or taking an entire service offline. Veto-Switch explores a fourth option: **small, reversible, evidence-backed changes to the affected feature**.

| Problem | Veto-Switch approach |
| --- | --- |
| A vulnerability affects one part of an application | Map the finding to a specific route and feature flag. |
| Disabling the whole application causes unnecessary disruption | Contain the mapped feature while leaving unrelated routes available where possible. |
| An automated recommendation might be wrong | Require an operator to review and approve the exact change. |
| A successful flag write does not prove a vulnerability is contained | Check flag readback and application behaviour separately. |
| A fix may cause a regression | Run security and functionality checks before gradual release. |
| Recovery can fail | Prepare a separate, approved rollback to a known prior state. |
| Incident decisions are hard to reconstruct | Store approvals, receipts, observations and audit events in an evidence report. |

### A few useful terms

- **Feature flag:** a software switch that controls which feature or implementation is available.
- **Finding:** a record of a possible or reproduced security issue.
- **Incident:** the tracked case created from a finding.
- **Containment:** limiting the immediate impact of a vulnerability, without claiming that its root cause is permanently fixed.
- **Proposal:** a reviewable description of the exact change to make, including the target environment, expected state and an expiry time.
- **Patch:** a proposed code correction. A patch passing tests is not the same as deploying it.
- **Rollout:** enabling a safe implementation for a limited group of identities before expanding its use.
- **Rollback:** restoring a previous approved state when a rollout needs to be reversed.
- **Evidence:** observations, decisions and records used to support a claim about an incident.

## Key features

### Operator platform — available in the local dashboard

- React operator workspace with incident queue, flag coverage, telemetry, light/dark themes and a project guide.
- Authenticated FastAPI control plane and persistent SQLite records.
- Controlled search and file-viewer security scenarios using synthetic data.
- Separate analysis, human approval and apply operations, with proposal hashes and expiry checks.
- Local feature flag adapter and optional real Flagsmith Management API adapter.
- Post-change verification using actual observations of the running demo app.
- Read-only static source coverage auditing through the AI core when available in the backend.
- Fixed safe patch previews and built-in security/functionality checks.
- Independently approved 5%, 25%, 50% and 100% identity-based rollout stages and rollback proposals.
- Incident timeline, synthetic traffic telemetry, JSON and Markdown evidence exports.

### AI and security foundation — implemented as modules

The following capabilities exist in the repository and have offline demonstrations and/or tests. Not all of them are invoked by the operator dashboard today.

| Subsystem | Responsibility |
| --- | --- |
| Incident orchestrator | Deterministic state machine, transition guards, event replay, idempotency and bounded retries. |
| AI investigator | Evidence-grounded reasoning, structured responses, bounded context, uncertainty and deterministic fallback. |
| LLM gateway | Provider-independent interface, offline fixtures and configurable Gemini REST provider. |
| Flag mapper | Deterministic mapping from findings to routes, components and feature flags. |
| Coverage auditor | Static AST-based route discovery, flag guard analysis and review-only recommendations. |
| Blast radius engine | Dependency graph analysis, counterfactual simulation and containment trade-offs. |
| Security service | Allowlisted test execution, finding normalization, advisory matching, verification and evidence artifacts. |
| Patch engineer | Target-scoped patch generation, diff validation, static safety checks and review output. |
| Patch verification | Isolated execution interfaces, revision identity checks and evidence reconciliation. |
| Recovery intelligence | Cohort planning, guardrail evaluation, verified safe-state history and rollback proposals. |
| Evidence intelligence | Artifact hashing, consistency checks, secret redaction and deterministic report export. |

## Architecture

### 1. Current runnable Docker architecture

The three services in the default Compose stack are the React/nginx frontend, FastAPI backend and Flask synthetic target. The backend and demo application share a persistent SQLite volume. The default flag adapter is local; the optional Flagsmith adapter performs real flag reads and approved changes in a dedicated test environment.

```mermaid
flowchart TD
    USER[Human operator] --> UI[React dashboard - localhost:3000]
    UI -->|Same-origin /api requests| NGINX[nginx reverse proxy]
    NGINX --> API[FastAPI backend - localhost:8000]
    API --> AUTH[Operator authentication and proposal checks]
    AUTH --> FLOW[Incident, approval and recovery workflow]
    FLOW -->|Read-only static audit| AUDIT[agent_core flag coverage auditor]
    FLOW -->|HTTP observations and verification| DEMO[Flask synthetic app - localhost:5000]
    FLOW -->|Persist incidents and receipts| DB[(SQLite demo-data volume)]
    DEMO -->|Persist synthetic telemetry| DB
    FLOW --> MODE{Flag adapter}
    MODE -->|Default local mode| DB
    MODE -->|Optional live test mode| FS[Flagsmith Management API]
    DEMO -->|Local flag evaluation| DB
    DEMO -.->|Optional server-side SDK evaluation| FS
    FLOW --> REPORT[Evidence exports and incident events]
    REPORT --> UI
```

### 2. Broader system design and integration boundaries

Solid connections below represent implemented module relationships or current runtime wiring. Dashed connections represent intended or incomplete dashboard/service integration. The AI modules are designed to propose and reason, not to own privileged feature mutations.

```mermaid
flowchart LR
    subgraph SEC[Security lane]
        SCAN[Scanner and advisory matcher]
        VERIFY[Controlled verifier]
        SANDBOX[Isolated patch runner]
        SCAN --> VERIFY
    end
    subgraph AI[Read-only AI and orchestration foundation]
        DTO[Shared contracts and security DTO adapter]
        FSM[Incident orchestrator]
        INV[AI investigator]
        LLM[Offline fixture or Gemini gateway]
        MAP[Deterministic flag mapper]
        COV[Static coverage auditor]
        GRAPH[Blast radius and containment strategist]
        FSM --> INV
        INV --> LLM
        FSM --> MAP
        FSM --> COV
        MAP --> GRAPH
        COV --> GRAPH
        DTO --> FSM
    end
    subgraph REC[Remediation and recovery foundation]
        PATCH[Patch engineer]
        TEST[Patch verification]
        STAGE[Rollout intelligence]
        ROLL[Rollback intelligence]
        EVIDENCE[Evidence reporter]
        PATCH --> TEST --> STAGE --> ROLL
        TEST --> EVIDENCE
        ROLL --> EVIDENCE
    end
    subgraph CTRL[Privileged operator control plane]
        INTAKE[FastAPI finding intake]
        REVIEW[React operator review]
        APPROVAL[Explicit approval and hash checks]
        APPLY[Privileged flag adapter]
        INTAKE --> REVIEW --> APPROVAL --> APPLY
    end
    VERIFY --> DTO
    VERIFY -.->|Live finding delivery not established| INTAKE
    INTAKE -->|Coverage endpoint| COV
    FSM --> PATCH
    TEST -->|Security runner interface| SANDBOX
    GRAPH -.->|Full AI proposal handoff pending| REVIEW
    STAGE -.->|Full recovery engine handoff pending| REVIEW
    APPLY --> FLAGS[Local adapter or Flagsmith]
    FLAGS --> TARGET[Authorized synthetic target]
```

The default Docker stack does not launch a separate security service or Gemini-powered orchestrator. Merging their source code into `main` makes the modules available, but does not automatically connect their complete workflows.

### 3. Containment and verification sequence

```mermaid
sequenceDiagram
    actor Operator
    participant UI as Dashboard
    participant API as FastAPI backend
    participant Flags as Feature flag adapter
    participant App as Synthetic target
    participant Store as SQLite and audit events
    Operator->>UI: Create or select finding
    UI->>API: Submit finding and request analysis
    API->>App: Observe before-change behaviour
    API->>Flags: Read current flag states
    API->>Store: Persist proposal and expiry
    API-->>UI: Exact change and proposal hash
    Operator->>UI: Approve exact change
    UI->>API: Record decision with hash
    API->>Store: Persist approval only
    Operator->>UI: Apply approved change
    UI->>API: Apply using same proposal hash
    API->>API: Check approval, expiry and expected state
    API->>Flags: Disable mapped vulnerable flag
    Flags-->>API: Readback result
    API->>Store: Store operation receipt
    Operator->>UI: Run verification
    UI->>API: Verify incident
    API->>App: Check post-change and unrelated route
    App-->>API: Observed behaviour and flag evaluation
    API->>Store: Record verification result
    API-->>UI: Verified, failed or unknown
```

### 4. Simplified incident lifecycle

This illustrates the operator workflow, not the complete internal canonical state machine.

```mermaid
flowchart TD
    A[Finding recorded] --> B[Analyze finding]
    B --> C{Operator decision}
    C -->|Reject| R[Rejected - no flag change]
    C -->|Approve| D[Approved proposal]
    D --> E[Apply approved containment]
    E --> F{Verification outcome}
    F -->|Failed or unknown| U[Not verified - investigate or retry]
    F -->|Passed| G[Containment verified]
    G --> H[View patch and run tests]
    H --> I{Patch tests passed?}
    I -->|No| J[Stop recovery and review]
    I -->|Yes| K[Prepare and approve staged rollout]
    K --> L{Stage verification}
    L -->|Passed| M[Review next stage or finish]
    L -->|Failed| N[Review rollback proposal]
    M -->|More stages| K
    N --> O[Approve and apply rollback]
    O --> P[Verify restored state]
    M --> Q[Export evidence]
    P --> Q
    U --> Q
```

## Technology stack

| Layer | Technologies |
| --- | --- |
| Frontend | React, Vite, JavaScript, CSS, styled-components |
| HTTP proxy | nginx |
| Control plane | Python, FastAPI, Uvicorn, HTTPX |
| Synthetic target | Flask |
| Feature management | Flagsmith Management API, Flagsmith SDK, local SQLite adapter |
| Persistence | SQLite and local evidence artifacts |
| AI | Provider-independent LLM gateway, Gemini REST adapter, offline fixture provider |
| Core contracts | Pydantic v2, Pydantic Settings, typed interfaces and enums |
| Analysis | Python AST, deterministic graph and policy analysis |
| Packaging and runtime | pip or uv, npm, Docker, Docker Compose |
| Quality | pytest, pytest-asyncio, Ruff, Mypy, GitHub Actions |

## Repository structure

```text
Veto-Switch/
├── agent_core/            # Incident orchestration, AI, mapping, coverage and containment
│   ├── llm/               # LLM providers, gateway and token budgets
│   ├── intelligence/      # Evidence grounding, context and uncertainty
│   ├── coverage/          # Read-only static source auditing
│   ├── graph_intelligence/ # Dependency graph and counterfactual analysis
│   ├── adapters/          # Security DTO normalization and fixture adapters
│   ├── demos/             # Offline subsystem demonstrations
│   └── evaluations/       # Evaluation datasets, metrics and regression runners
├── remediation/           # Patch generation, verification, rollout, rollback and reporting
├── security/              # Controlled scanner, verifier, sandbox, service and fixtures
├── shared/                # Canonical schemas, protocols, configuration and validation
├── platform/
│   ├── backend/           # FastAPI operator API, database and flag management
│   ├── demo_app/          # Flask synthetic application
│   ├── frontend/          # React dashboard, marketing site and nginx
│   ├── scripts/           # End-to-end smoke test
│   ├── Dockerfile         # Python service image
│   └── requirements.txt   # Platform dependencies
├── config/                # Mapping, graph and containment/recovery policies
├── scripts/               # Foundation validation utilities
├── tests/                 # Unit, contract and cross-branch tests
├── docs/                  # Detailed architecture and engineering specifications
├── .github/workflows/     # Foundation CI
├── .env.example           # Safe configuration template (no real credentials)
├── docker-compose.yml     # Three-service local application
└── pyproject.toml         # Python dependencies and test/lint configuration
```

## Quick start

### Prerequisites

- Git.
- Docker Engine or Docker Desktop, with Docker Compose v2.
- Python 3.11+ (3.12 used in Foundation CI) and `uv` or `pip` if running tests outside Docker.
- Node.js 22 and npm if developing or building the frontend outside Docker.

For Arch Linux, install Docker and its Compose plugin if necessary, and start the daemon:

```bash
sudo pacman -S docker docker-compose
sudo systemctl start docker
```

Use your existing authorized Docker access. If commands fail with a socket permission error, consult your system's Docker configuration; Docker group membership grants root-equivalent privileges.

### Step 1 — Clone the project

```bash
git clone https://github.com/AayushPandey2/Veto-Switch.git
cd Veto-Switch
```

Already cloned? From a clean working tree on `main`, use `git pull --ff-only origin main` instead.

### Step 2 — Prepare the private configuration

Linux/macOS:

```bash
[ -f .env ] || cp .env.example .env
```

Windows PowerShell:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

Edit `.env` if needed. For a safe first launch, ensure the following settings are selected:

```dotenv
KILLSWITCH_DEMO_ENV=local
KILLSWITCH_FLAG_ADAPTER=local
KILLSWITCH_DEMO_MODE=false
KILLSWITCH_ALLOW_VULNERABLE_ROUTES=false
KILLSWITCH_FLAG_SEARCH_V1=false
KILLSWITCH_FLAG_SEARCH_V2=false
KILLSWITCH_FLAG_FILES_V1=false
KILLSWITCH_FLAG_FILES_V2=false
KILLSWITCH_OPERATOR_PASSPHRASE=local-demo-passphrase
```

The example passphrase is a public local-demo default. Change it in your private `.env` as appropriate. Do not commit `.env`, and do not replace a previously configured file unnecessarily.

**No external API keys are required for this mode.**

### Step 3 — Start the application

```bash
docker compose config --quiet
docker compose up -d --build
docker compose ps
```

The first build downloads dependencies and builds the frontend. The three services should report healthy once startup finishes.

| Service | Open in your browser |
| --- | --- |
| Project home | <http://localhost:3000/> |
| Operator dashboard | <http://localhost:3000/dashboard> |
| Platform guide | <http://localhost:3000/guide> |
| FastAPI documentation | <http://localhost:8000/docs> |
| Flask demo target | <http://localhost:5000/> |
| Backend health | <http://localhost:8000/health> |

### Step 4 — Log in

Open the dashboard, enter the `KILLSWITCH_OPERATOR_PASSPHRASE` value from `.env` and click **Connect API**.

The default local-demo value is `local-demo-passphrase`. This is an operator password, not a Gemini or Flagsmith API key.

### Step 5 — Check that services are connected

```bash
curl -f http://localhost:8000/health
curl -f http://localhost:5000/health
curl -f http://localhost:3000/api/health
```

The backend health response should report `status: healthy` and `flag_adapter: local_sqlite_demo` for the default mode.

## How to use Veto-Switch

### Prepare a controlled containment demonstration

A normal first launch starts with the vulnerable demonstration features disabled. If you want to see a genuine before-and-after transition, use a fresh, separate local test database with the built-in synthetic scenario enabled. Never expose this mode to a public network or attach it to real data.

From the repository root on Linux/macOS:

```bash
# Stop the normal stack to free its loopback ports (keeps its database).
docker compose down

# Use a separate Compose project and its own persistent volume.
env KILLSWITCH_DEMO_MODE=true \
    KILLSWITCH_ALLOW_VULNERABLE_ROUTES=true \
    KILLSWITCH_FLAG_ADAPTER=local \
    KILLSWITCH_FLAG_SEARCH_V1=true \
    KILLSWITCH_FLAG_SEARCH_V2=false \
    KILLSWITCH_FLAG_FILES_V1=true \
    KILLSWITCH_FLAG_FILES_V2=false \
    docker compose -p veto-testing up -d --build

docker compose -p veto-testing ps
```

The named test volume persists across restarts. If you have already used `veto-testing`, previous flag overrides may take precedence over environment defaults. For a new baseline, use a different unused Compose project name consistently. **Reset test data** is destructive to that project's incident history and forces the local flags off; it is not a way to restore the initial enabled-vulnerability baseline.

### Walkthrough: contain a synthetic search finding

#### 1. Connect to the workspace

Open `/dashboard`, enter the operator passphrase and click **Connect API**. Try a wrong passphrase first if testing authentication. A wrong passphrase should be rejected; the correct one should load the incident queue, flag coverage and telemetry.

#### 2. Inspect flag coverage

Click **Flag coverage**. In the fresh controlled demo the expected starting states are:

| Feature flag | Meaning | Initial state |
| --- | --- | --- |
| `search_v1` | Synthetic vulnerable search implementation | Enabled |
| `search_v2` | Safe search implementation | Disabled |
| `files_v1` | Synthetic vulnerable file-viewer implementation | Enabled |
| `files_v2` | Safe file-viewer implementation | Disabled |

The `/search` and `/files` routes have their respective flag pairs; `/status` is an unrelated service route. Known flag states demonstrate that flag information is accessible. They do not alone prove containment or complete security coverage.

#### 3. Create a finding

Go to **Incidents**. In **New finding**, select **Search injection**. Add an evidence summary, for example: `Controlled synthetic security test identified unexpected search results.` Click **Add test finding**.

A new incident and unique ID should appear. The finding is recorded against `/search`. Creating the finding does not change a flag.

#### 4. Analyze the finding

Select the incident and click **Analyze finding**. Review the before-change observation and proposal. For the search scenario, expect a proposal to disable `search_v1`, with its target environment, expected flag states, proposal hash and 15-minute expiry.

The dashboard analysis currently uses deterministic scenario mapping and built-in observations, rather than a live Gemini investigation. The flag should remain enabled until an approved action is applied.

#### 5. Approve or reject the exact change

Click **Approve exact change** after checking the proposal. The status becomes approved. Approval by itself must not change the flag.

If testing rejection, use a separate incident and click **Reject**. No change should be applied. Do not continue with a rejected or expired proposal.

#### 6. Apply containment

Click **Apply approved change**. Only the affected vulnerable flag should be disabled. The safe flag is not automatically enabled: the target uses a safe fallback until a separately approved rollout.

| Flag | Before | After search containment |
| --- | --- | --- |
| `search_v1` | ON | OFF |
| `search_v2` | OFF | OFF |
| `files_v1` | ON | ON |
| `files_v2` | OFF | OFF |

Check the operation receipt and flag-state readback. An accepted write is not yet proof of containment.

#### 7. Verify the result

Click **Run verification**. The backend checks that the vulnerable flag is disabled, the controlled behaviour is blocked, the safe fallback works and the unrelated service remains available. The incident should become **Verified** only if the required checks pass.

You can independently check the unrelated route:

```bash
curl -f http://localhost:5000/status
```

A failed, unavailable or unknown observation is not successful containment. Inspect the recorded evidence before retrying.

#### 8. Review and test the safe patch

Click **View patch option**, inspect the displayed diff, then click **Run patch tests**. The built-in checks should pass before a rollout can be prepared.

The platform currently displays a predefined safe code option and executes fixed checks. It does not deploy that diff to the application or claim that Gemini generated it. The separate remediation and sandbox modules provide the broader patch-engineering foundation.

#### 9. Gradually roll out the safe version

Choose **5%** and click **Prepare stage**. Review the selected identities and proposal hash. Click **Approve exact stage**, then **Apply stage**.

The demo uses 20 synthetic identities, not real customers:

| Stage | Expected total targeted identities |
| --- | ---: |
| 5% | 1 / 20 |
| 25% | 5 / 20 |
| 50% | 10 / 20 |
| 100% | 20 / 20 |

Verify each stage before preparing the next. The backend reads back identity overrides and checks the actual app for the seeded identities. A guardrail failure or unknown result must not be presented as a verified release.

```mermaid
flowchart LR
    S[Contained - safe fallback] --> A[5% - 1 identity]
    A --> B[25% - 5 identities]
    B --> C[50% - 10 identities]
    C --> D[100% - 20 identities]
    A -.-> R[Review separately approved rollback]
    B -.-> R
    C -.-> R
    D -.-> R
```

#### 10. Test rollback

Find the latest recoverable rollout and click **Propose rollback**. Review the separate proposal, approve it, and apply it. Verify the resulting flag states and application observations.

For example, rolling back the initial 5% stage restores the prior identity overrides. It must not re-enable the original vulnerable feature. Rollback is not automatically applied by the dashboard.

#### 11. Generate telemetry

Open **Telemetry**, enter `20` in the Requests field and click **Send test requests**. Inspect the synthetic identities, route, variant, outcome and request counts. Requests are bounded to 1–500 and do not represent production traffic.

#### 12. Export evidence

Return to the incident. Use the JSON and Markdown **Export evidence report** actions. Review the incident, proposal, approval, receipt, verification, rollout/rollback information and recorded events as available. Confirm that private credentials are not included.

#### 13. Test the other scenario

Repeat the flow using **File path traversal**. Its containment should disable `files_v1` instead of `search_v1`, leaving unrelated flags unchanged. Only use the application's built-in local synthetic tests.

### Finish the demonstration

```bash
docker compose -p veto-testing down
# Restore the normal stack with a safe private .env configuration.
docker compose up -d
```

The isolated test volume is retained for later review. Do not use `down -v` unless you explicitly intend to delete that project's saved database.

## API and credential configuration

### Which API am I using?

| Credential or API | Default local mode | Purpose |
| --- | --- | --- |
| Operator passphrase | Required | Authenticate requests to the FastAPI dashboard backend. |
| FastAPI and Flask | Used | Handle incidents, approvals, observations and local target behaviour. |
| Local flag adapter | Used | Simulate feature state and identity changes through SQLite. |
| Flagsmith environment / SDK keys | Not required | Select and evaluate flags in a real test environment. |
| Flagsmith Management API token | Not required | Perform approved changes in real Flagsmith mode. |
| Gemini API key | Not required | Enable the separate LLM gateway's live Gemini provider. |
| Security service token | Not required | Authorize standalone security-service patch submission and tests. |

Check the running mode without exposing credentials:

```bash
curl -fsS http://localhost:8000/health | python -m json.tool
```

- `local_sqlite_demo`: local feature flag simulation.
- `flagsmith_management_api`: real Flagsmith adapter selected; health alone does not establish that external credentials or all flags are valid.

### Optional: connect a real Flagsmith test environment

The repository implements a Flagsmith Management API adapter and server-side SDK evaluation. To test them, use a dedicated development environment in [Flagsmith](https://www.flagsmith.com/) that is not connected to production traffic.

1. Create a test project/environment and the four exact feature names: `search_v1`, `search_v2`, `files_v1`, `files_v2`.
2. Keep safe-variant defaults and vulnerable examples consistent with the controlled test plan. Never enable vulnerable features in production.
3. Obtain the environment identifier/key, server-side environment SDK key and an appropriately scoped Management API token. See the repository's [platform guide](platform/README.md) for details.
4. Set the following values in your private `.env` (replace placeholders with your own test credentials):

```dotenv
KILLSWITCH_FLAG_ADAPTER=flagsmith
KILLSWITCH_PLATFORM_FLAGSMITH_ENVIRONMENT_KEY=<test-environment-key>
KILLSWITCH_PLATFORM_FLAGSMITH_SERVER_ENVIRONMENT_KEY=<server-sdk-key>
KILLSWITCH_PLATFORM_FLAGSMITH_MANAGEMENT_TOKEN=<test-management-token>
KILLSWITCH_PLATFORM_FLAGSMITH_API_URL=https://api.flagsmith.com/api/v1
```

5. Stop any isolated local test stack that occupies the same ports. Recreate the normal containers with `docker compose up -d --force-recreate` and verify the selected adapter via `/health`.
6. In the dashboard, check **Flag coverage**. Proceed only when the expected flags and target environment are correct. Review every proposed change before approval; confirm both Management API readback and running application behaviour.

Flag creation is manual. Missing or ambiguous flags remain unknown. If SDK evaluation lags behind a flag write, the system must not claim verified containment until the application observations agree. Local reset is disabled in real Flagsmith mode.

See [Flagsmith Management API documentation](https://docs.flagsmith.com/integrating-with-flagsmith/flagsmith-api-overview/management-api) and [authentication](https://docs.flagsmith.com/integrating-with-flagsmith/flagsmith-api-overview/management-api/authentication).

## Using the AI foundation

### Run without any API key

The AI gateway defaults to `offline_fixture`. This mode provides deterministic synthetic outputs for development, tests and demonstrations; it is not a live LLM.

From the repository root, prepare the Python environment (Linux/macOS):

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e '.[dev,platform]'

.venv/bin/python -m agent_core.simulations
.venv/bin/python -m agent_core.demos
.venv/bin/python -m agent_core.evaluations.regression
```

### Configure Gemini for the separate AI gateway

The Gemini REST provider is implemented in `agent_core/llm/providers/gemini.py`. Obtain a suitable API key and explicitly choose a model available to your account. Use these settings for AI-gateway workflows configured to call that provider:

```dotenv
KILLSWITCH_LLM_PROVIDER=gemini
KILLSWITCH_LLM_MODEL=<supported-model-id>
KILLSWITCH_LLM_API_KEY=<your-private-key>
KILLSWITCH_LLM_TIMEOUT_SECONDS=30.0
KILLSWITCH_LLM_MAX_RETRIES=2
KILLSWITCH_LLM_MAX_INPUT_TOKENS=6000
KILLSWITCH_LLM_MAX_OUTPUT_TOKENS=1500
KILLSWITCH_LLM_FALLBACK_ENABLED=true
KILLSWITCH_LLM_ALLOW_FAILOVER=false
```

Ensure the process invoking the AI gateway loads these private settings. Merely setting them does **not** make the dashboard's **Analyze finding** button call Gemini; the default Compose workflow is not wired to forward these LLM settings or invoke the full investigator. The offline evaluation commands are also not proof of live Gemini connectivity.

See [LLM integration](docs/llm_integration.md), [AI architecture](docs/ai_architecture.md) and [Investigator](docs/investigator.md) for the provider interface, evidence grounding and integration design.

## Using the security service

The `security/` package includes a separate controlled validation service, CLI, test fixtures and a stand-in target. It is not a fourth service in the default Docker Compose stack.

After installing the Python project and platform extras, a developer can start the standalone API locally:

```bash
.venv/bin/python -m uvicorn security.service:app --host 127.0.0.1 --port 8100
```

Its interactive API documentation is available at <http://127.0.0.1:8100/docs>. The service requires owned, allowlisted synthetic targets. For patch submission and patch tests, configure a private non-placeholder `KSX_SECURITY_SERVICE_TOKEN`; the service refuses these operations without valid authentication. The default sandbox runner requires Docker. Do not substitute unisolated execution for untrusted code.

See [Security service documentation](security/README.md) and [security contract](security/CONTRACT.md) for configuration and supported test interfaces. Some commands in the standalone lane documentation reflect its original branch setup; use the root `pyproject.toml` environment instructions on the integrated branch.

## API reference

Open <http://localhost:8000/docs> for the authoritative running OpenAPI schema. Protected endpoints use the `X-Operator-Passphrase` request header. The following is a practical overview, not a substitute for the schema.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/health` | Public local service health and selected adapter. |
| GET | `/flags` | Observed feature flag states. |
| GET | `/flags/coverage` | Route mapping, flag gaps and optional static coverage audit. |
| POST | `/incidents` | Create a controlled test incident. |
| POST | `/findings` | Submit a normalized finding from an integration. |
| GET | `/incidents` | List persisted incidents. |
| GET | `/incidents/{id}` | Incident details. |
| POST | `/incidents/{id}/analyze` | Observe baseline and prepare containment proposal. |
| POST | `/proposals/{id}/decision` | Approve or reject exact containment proposal. |
| POST | `/proposals/{id}/apply` | Apply an approved containment change. |
| POST | `/incidents/{id}/verify` | Verify containment against application observations. |
| POST | `/incidents/{id}/patch` | Retrieve a fixed safe patch option. |
| POST | `/incidents/{id}/patch/test` | Execute built-in patch checks. |
| POST | `/incidents/{id}/rollout` | Prepare a rollout stage. |
| POST | `/release-proposals/{id}/decision` | Approve or reject exact recovery action. |
| POST | `/release-proposals/{id}/apply` | Apply approved rollout or rollback. |
| POST | `/incidents/{id}/rollouts/{release_id}/rollback` | Prepare a rollback proposal. |
| GET | `/incidents/{id}/events` | Persisted audit timeline. |
| GET | `/incidents/{id}/events/stream` | Server-sent events for the incident. |
| GET | `/telemetry` | Synthetic request observations. |
| POST | `/telemetry/generate` | Generate bounded test requests. |
| GET | `/incidents/{id}/report` | Authenticated evidence report. |
| POST | `/demo/reset` | Destructive reset, local adapter only. |

The normalized finding contract accepts a unique `finding_id`, category, route, severity, status, evidence IDs, evidence summary and reporter. Repeated finding IDs return the original incident. Suspected findings cannot be analyzed until reproduced; unsupported categories can be stored but do not automatically map to a flag action.

## Testing

### 1. Install test dependencies

From the repository root:

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e '.[dev,platform]'
```

If `.venv` already exists, skip its creation. Alternatively use `python -m venv .venv` and `.venv/bin/python -m pip install -e '.[dev,platform]'` on Linux/macOS. Windows uses `.venv\Scripts\python.exe`.

Both extras are required because the cross-branch tests import FastAPI and Flask. Installing only `.[dev]` is insufficient.

### 2. Run tests and quality checks

```bash
# Default core, remediation and integration test collection
.venv/bin/python -m pytest -q

# Focused cross-branch contract and coverage checks
.venv/bin/python -m pytest tests/integration/test_cross_branch_integration.py -v

# Platform-specific tests (not in the default testpaths)
.venv/bin/python -m pytest platform/backend/tests platform/demo_app/tests -q

# Security-specific tests, excluding live/network and Docker-marked tests
.venv/bin/python -m pytest security/tests -q -m 'not network and not docker and not live'

# Foundation quality checks
.venv/bin/python scripts/validate_fixtures.py
.venv/bin/ruff check .
.venv/bin/mypy shared agent_core remediation
```

Run the Docker sandbox tests separately in an authorized, isolated environment if needed. Do not treat skipped tests as passing coverage of external services.

### 3. Build the frontend

```bash
cd platform/frontend
npm ci
npm run build
cd ../..
```

### 4. Run the end-to-end local smoke test

Use a fresh controlled test stack as described above. The script reads `KILLSWITCH_OPERATOR_PASSPHRASE` from the private environment or `.env`.

```bash
.venv/bin/python platform/scripts/smoke.py
```

It submits a finding, analyzes it, records approval, applies containment, verifies the result, loads and tests the fixed patch, applies a staged rollout, approves and verifies rollback, and retrieves an evidence report.

Expected success message begins with `Smoke check complete:`. The script changes local state and intentionally leaves records. It refuses real Flagsmith mutations by default; do not use its live override option for routine local testing.

### 5. Verify Docker integration

If running the normal Compose project:

```bash
docker compose ps
docker compose exec backend python -c 'from agent_core.flag_auditor import audit_flag_coverage; print("Coverage auditor import OK")'
```

For the isolated test project, add `-p veto-testing` after `docker compose`. An import confirms module availability, not that every AI workflow is invoked. Inspect the authenticated `/flags/coverage` response in Swagger for its `static_coverage` field to validate the connected endpoint.

### 6. Manual acceptance checklist

- [ ] All three services are healthy, and the frontend `/api/health` proxy works.
- [ ] Invalid authentication is rejected, valid authentication connects.
- [ ] Flag states and route mappings are visible.
- [ ] A synthetic finding creates a persisted incident.
- [ ] Analysis and approval do not mutate flags.
- [ ] Apply changes only the mapped vulnerable flag.
- [ ] Readback and post-change verification pass; unrelated route stays available.
- [ ] Fixed patch security/functionality checks pass.
- [ ] Staged release and separately approved rollback are verified.
- [ ] Both supported incident scenarios work.
- [ ] Telemetry, timeline and JSON/Markdown reports are available.
- [ ] Reports do not expose credentials.
- [ ] Frontend build, core tests, platform tests, security tests and smoke test pass.

### Continuous integration

The [Foundation CI workflow](.github/workflows/ci.yml) checks linting, typing, fixture validation, offline simulations, several subsystem evaluations and the default pytest suite. It installs `.[dev,platform]`. The CI badge reflects the actual workflow status rather than a fixed claim of success.

Foundation CI alone does not establish live Flagsmith connectivity, live Gemini reasoning, the separate security-service deployment, full frontend testing or Docker end-to-end runtime correctness.

## Development and maintenance

### Update a running application

From a clean working tree on `main`:

```bash
git pull --ff-only origin main
docker compose up -d --build --force-recreate
docker compose ps
```

The named SQLite volume persists across container recreation. If using an isolated project, consistently pass its `-p` name to Compose and preserve its intended configuration.

### View logs or stop services

```bash
docker compose logs --tail=100 backend demo-app frontend
docker compose logs -f
# Ctrl+C exits log following without stopping detached services.
docker compose down
```

### Frontend development outside Docker

```bash
cd platform/frontend
npm ci
npm run dev
```

The frontend uses relative `/api` URLs. In Docker, nginx proxies these to the backend. At the inspected revision, `vite.config.js` does not define a dev-server proxy; for standalone Vite development, run the backend on `127.0.0.1:8000` and add an appropriate `/api` proxy in your development configuration. For example, the following is a suggested development-only configuration, not a claim that it is already in the repository:

```js
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
    },
  },
});
```

### Contributing changes

Create a feature branch from current `main`, make focused changes, run the relevant tests and open a pull request. Preserve original contributor commits where possible. Avoid force-pushing shared branches, and never commit credentials or generated demo databases.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Dashboard shows disconnected | Check `docker compose ps`, `/health` and the frontend `/api/health` proxy. |
| Operator authentication fails | Use the configured operator passphrase, not an API token. Recreate the backend if `.env` changed. |
| Port already in use | Stop the existing Compose project occupying ports 3000, 5000 or 8000. |
| `ModuleNotFoundError: fastapi` | Install both Python extras: `uv pip install --python .venv/bin/python -e '.[dev,platform]'`. |
| Vite cannot resolve `styled-components` | Run `npm ci` in `platform/frontend` using the current committed package manifest and lockfile. |
| Flags show unknown | Check adapter selection, environment, flag names and credentials. Do not treat unknown as off. |
| Initial vulnerable flag is already off | A persisted local SQLite override may be active; use a fresh isolated Compose project for the demonstration. |
| Proposal expired or stale | Review the error and prepare a fresh incident/proposal as appropriate; do not bypass approval checks. |
| Verification failed after apply | Inspect the readback and actual app observations; avoid claiming containment until verified. |
| Prepare stage disabled | Confirm containment is verified and the latest patch tests passed. |
| No Gemini output in dashboard | The dashboard's current analysis is deterministic; configure and test the separate AI gateway, then integrate it. |
| CI fails during collection | Ensure the workflow installs the `platform` extra as well as `dev`. |

## Security principles

- **Human authorization:** approval and execution are separate; proposed mutations are bound to exact proposal hashes, expiry and expected state.
- **Least privilege:** privileged Flagsmith credentials belong on the control plane, not in browser code or model prompts.
- **Evidence before claims:** successful writes, valid patches and plausible AI output are insufficient on their own.
- **Fail closed:** unknown, stale or failed observations must not become a verified success.
- **Controlled testing:** targets, data and identities are synthetic and authorized; ports bind to loopback in the included stack.
- **Reversibility:** staged rollout and separately approved rollback reduce the scope of recovery changes.
- **Auditability:** preserve incident events, receipts and reports; the separate evidence engine provides integrity and redaction capabilities.

> Never commit `.env`, tokens, private keys or real customer information. The local demo passphrase is not production authentication. Do not expose the vulnerable demonstration routes or standalone test services to the public internet.

## Current limitations

| Capability | Current status |
| --- | --- |
| Local dashboard, finding intake and operator-controlled containment | Implemented in the runnable platform. |
| Local verification, fixed patch checks, staged rollout and rollback | Implemented in the runnable platform; validate with the smoke test. |
| Static source coverage audit | Connected to the backend coverage endpoint when core imports and source snapshot are available; the dashboard does not explicitly present all static audit fields. |
| Live Flagsmith | Adapter implemented; credentials, dedicated test environment and independent live validation required. |
| Gemini AI investigation | Provider and investigator implemented; not automatically invoked by the dashboard. |
| Automatic scanner-to-platform delivery | Standalone service and normalized finding contract exist; full automatic connection not established. |
| AI-generated patch deployment | Patch-generation and sandbox modules exist; dashboard uses fixed safe patch previews and does not deploy patches. |
| Full AI recovery engines and canonical orchestration | Module implementations and offline tests exist; full dashboard lifecycle integration is not established. |
| Real telemetry and production authentication | Not implemented as production services; the dashboard uses synthetic data and a local operator passphrase. |
| Production security guarantees | Not established. The project is a controlled prototype. |

## Roadmap

1. Connect authenticated security findings to the normalized platform intake.
2. Integrate the evidence-grounded investigator and blast radius analysis into the operator workflow without granting AI mutation privileges.
3. Display the full static coverage audit and evidence provenance in the dashboard.
4. Connect generated patch candidates to isolated revision-bound verification and a separately approved deployment process.
5. Wire canonical recovery intelligence into the existing staged rollout and rollback controls.
6. Expand CI with frontend builds, explicit platform/security test jobs and Docker integration checks.
7. Validate live Flagsmith and Gemini in dedicated test environments before any production design work.
8. Define production authentication, secret management, authorization and licensing before public deployment.

These are proposed next integration priorities, not claims of completed work.

## Documentation

| Topic | Reference |
| --- | --- |
| Platform setup and operator workflow | [platform/README.md](platform/README.md) |
| System architecture | [docs/architecture.md](docs/architecture.md) |
| Current implementation and integration | [Implementation status](docs/implementation_status.md), [Cross-branch integration](docs/cross_branch_integration.md) |
| Shared contracts and security | [Data contracts](docs/data_contracts.md), [Security model](docs/security_model.md), [Security service](security/README.md) |
| Orchestration and approval | [State machine](docs/state_machine.md), [Orchestration](docs/orchestration.md), [Approval lifecycle](docs/approval_lifecycle.md) |
| AI reasoning and providers | [AI architecture](docs/ai_architecture.md), [LLM integration](docs/llm_integration.md), [Investigator](docs/investigator.md), [Evidence grounding](docs/evidence_grounding.md) |
| Containment analysis | [Flag mapping](docs/flag_mapping.md), [Flag coverage](docs/flag_coverage.md), [Blast radius intelligence](docs/blast_radius_intelligence.md) |
| Remediation | [Patch engineer](docs/patch_engineer.md), [Patch verification](docs/patch_verification.md) |
| Recovery and reporting | [Progressive rollout](docs/progressive_rollout.md), [Rollback intelligence](docs/rollback_intelligence.md), [Evidence reporting](docs/evidence_reporting.md) |
| Development | [Development guide](docs/development_guide.md) |

## Team and contributions

Veto-Switch was developed collaboratively for the Toggle Wars Flagsmith hackathon, targeting the AI Agents and Feature Flags track. The following roles are recorded in the repository's platform documentation.

| Contributor | Contribution |
| --- | --- |
| Aayush Pandey | Agent foundation, investigation and orchestration. |
| [Pulkit Singh](https://github.com/pulkitsinghdev) | Platform API, Flagsmith adapter, approvals and dashboard. |
| [Dhruv Dumra](https://github.com/dhruvdumra) | Controlled security checks, target allowlist and evidence. |
| [Debashis Das](https://github.com/valenbloodhunter) | Flag coverage, staged rollout, rollback and incident reports. |

[View repository contributors](https://github.com/AayushPandey2/Veto-Switch/graphs/contributors).

## License

No `LICENSE` file was present at the reviewed repository revision. The team should choose and add a license before representing the source as open source or granting redistribution rights. Third-party dependencies retain their respective licenses.

---

<div align="center">

**Veto-Switch — Review. Approve. Verify.**

Keep the response targeted, the operator in control and the evidence clear.

</div>
