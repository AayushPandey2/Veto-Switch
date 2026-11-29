# Killswitch X (Veto-Switch)

**AI-assisted, evidence-driven cybersecurity incident containment, remediation, and recovery platform.**

Killswitch X bridges the gap between vulnerability detection and safe production recovery. When an authorized security testing system reports an active vulnerability, Killswitch X investigates its root cause and blast radius, maps affected code paths to feature flags, proposes least-disruptive containment requiring explicit human approval, verifies candidate patches in isolated environments, plans progressive canary rollouts with automated rollback intelligence, and exports tamper-evident incident evidence bundles.

---

## Why Killswitch X

Traditional incident response forces teams to choose between slow, manual hotfixes or blunt, service-wide shutdowns. Killswitch X provides a deterministic, fail-closed control plane that:

- **Contains without unnecessary downtime:** Isolates vulnerable routes or features via Flagsmith feature flags rather than taking entire services offline.
- **Keeps humans in the loop:** AI and deterministic engines analyze and propose actions, while privileged mutations (flag toggles, rollouts, rollbacks) require explicit human approval and cryptographic proposal verification.
- **Separates untrusted AI reasoning from privileged execution:** The AI and orchestration layers operate strictly read-only (`AIServiceSettings`), while the platform control plane (`PlatformPrivilegedSettings`) owns credentials and executes approved state changes.
- **Requires verifiable evidence at every gate:** State transitions are enforced by deterministic finite-state machine guards, SHA-256 artifact hashing, claim-to-evidence grounding, and isolated security regression verification.

---

## Core Capabilities

- **Deterministic Incident Orchestration (`agent_core/`):** Finite-state machine with fail-closed transition guards, optimistic concurrency, idempotency, bounded retries, and deterministic event replay.
- **Evidence-Grounded AI Investigation (`agent_core/investigator.py`, `agent_core/llm/`, `agent_core/intelligence/`):** Provider-independent `LLMGateway` (supporting offline fixtures and Gemini REST), bounded read-only tool execution, claim-level evidence grounding, contradiction detection, and deterministic fallback when LLMs are unavailable.
- **Feature Flag Mapping & Coverage Auditing (`agent_core/flag_mapper.py`, `agent_core/flag_auditor.py`):** Deterministic 6-tier vulnerability-to-flag resolution, AST-based static route discovery, guard dominance analysis, and alternate entry-point bypass detection.
- **Blast Radius & Containment Strategy (`agent_core/blast_radius.py`, `agent_core/containment_strategist.py`):** Directed multigraph dependency analysis, counterfactual simulation, and least-disruptive containment proposals gated on explicit operator approval.
- **AI Patch Generation & Isolated Verification (`remediation/patch_agent.py`, `remediation/patch_tests.py`):** Target-scoped unified diff generation with AST safety/minimality checks, followed by isolated sandbox verification and 5-point revision identity gates.
- **Progressive Rollout & Rollback Intelligence (`remediation/rollout_agent.py`, `remediation/rollback.py`):** Staged 5% → 25% → 50% → 100% canary recovery with Wilson confidence interval guardrails, `VerifiedSafeState` checkpointing, and deterministic rollback strategies.
- **Tamper-Evident Evidence Reporting (`remediation/evidence.py`):** SHA-256 artifact integrity verification, recursive secret redaction, lifecycle completeness checks, and deterministic Markdown/JSON audit bundle exports.
- **Security & Platform Control Plane (`security/`, `platform/`):** Integrated security scanner, exploit verifier, and sandbox runner paired with a FastAPI backend, SQLite persistence, Flagsmith integration, Flask demo target, and React/Vite operator UI.

---

## Architecture & Repository Layout

```text
├── shared/          # Canonical Pydantic v2 contracts, StrEnums, protocols, settings, and redaction
├── agent_core/      # Incident FSM, orchestrator, AI investigator, flag mapper/auditor, blast radius & containment
├── remediation/     # Patch engineer, isolated verification, progressive rollout, rollback & evidence reporting
├── security/        # Security scanner, exploit verifier, sandbox runner, and stand-in target app
├── platform/        # FastAPI control plane (backend), Flask target (demo_app), and React/Vite UI (frontend)
├── config/          # Policy, routing, and registry configuration files
├── scripts/         # Fixture and contract validation utilities
├── tests/           # Unit, contract, and cross-lane integration test suites
└── docs/            # Architecture, state machine, security model, and subsystem specifications
```

---

## Technology Stack

- **Core & Contracts:** Python 3.11+ (verified on Python 3.12), Pydantic v2, Pydantic Settings, HTTPX
- **Platform & UI:** FastAPI, Uvicorn, SQLite, Flask, React + Vite, Flagsmith, Docker Compose
- **Quality & Verification:** Pytest, Pytest-Asyncio, Ruff, Mypy (`pydantic.mypy`)

---

## Getting Started

### Local Offline Verification

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e ".[dev,platform]"

.venv/bin/python scripts/validate_fixtures.py
.venv/bin/ruff check .
.venv/bin/mypy shared agent_core remediation
.venv/bin/pytest -v
```

### Simulation & Evaluation Suites

```bash
.venv/bin/python -m agent_core.simulations
.venv/bin/python -m agent_core.demos
.venv/bin/python -m agent_core.evaluations.regression
```

### Containerized Platform Stack

Copy `.env.example` to `.env` and start the local demo target (`:5000`), FastAPI control plane (`:8000`), and React operator UI (`:3000`):

```bash
cp .env.example .env
docker compose up --build
```

> [!NOTE]
> Live Flagsmith mutations and Docker container sandbox execution require valid Flagsmith credentials and an active Docker daemon. All core orchestration, investigation, patching, verification, rollout, rollback, and reporting workflows can be exercised offline using built-in fixtures.

---

## Documentation

- **Architecture & Security:** [System Architecture](docs/architecture.md) · [AI Architecture](docs/ai_architecture.md) · [Security Model](docs/security_model.md) · [AI Security Model](docs/ai_security_model.md) · [Cross-Branch Integration](docs/cross_branch_integration.md)
- **Orchestration & Contracts:** [State Machine](docs/state_machine.md) · [Orchestration](docs/orchestration.md) · [Data Contracts](docs/data_contracts.md) · [Integration Contracts](docs/integration_contracts.md) · [Approval Lifecycle](docs/approval_lifecycle.md)
- **AI & Intelligence:** [LLM Integration](docs/llm_integration.md) · [Investigator](docs/investigator.md) · [Context Engineering](docs/context_engineering.md) · [Prompt Engineering](docs/prompt_engineering.md) · [Evidence Grounding](docs/evidence_grounding.md) · [AI Evaluation](docs/ai_evaluation.md)
- **Containment & Remediation:** [Flag Mapping](docs/flag_mapping.md) · [Flag Coverage](docs/flag_coverage.md) · [Blast Radius Intelligence](docs/blast_radius_intelligence.md) · [Patch Engineer](docs/patch_engineer.md) · [Patch Verification](docs/patch_verification.md)
- **Recovery & Reporting:** [Progressive Rollout](docs/progressive_rollout.md) · [Rollback Intelligence](docs/rollback_intelligence.md) · [Evidence Reporting](docs/evidence_reporting.md)
- **Subsystems:** [Security Service](security/README.md) · [Platform Control Plane](platform/README.md) · [Development Guide](docs/development_guide.md)

## Frontend Development



Run the following commands from `platform/frontend`:



```bash

npm install

npm run dev

```



The Vite development server proxies `/api` to `127.0.0.1:8000`. Keep the backend running while developing the dashboard.



See [Platform Documentation](platform/README.md) for additional details.
