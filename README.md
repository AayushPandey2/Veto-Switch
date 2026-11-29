# Killswitch X (Veto-Switch)

> [!NOTE]
> **Status: All 12 phases implemented (Phases 01–12 integrated across `shared/`, `agent_core/`, `remediation/`, `security/`, and `platform/`).** Live Flagsmith mutations and Docker container sandbox execution remain gated behind external credentials and daemon availability.

**AI-assisted, evidence-driven cybersecurity incident containment, remediation, and recovery platform.**

Killswitch X receives vulnerability findings from authorized security testing systems, investigates impact and blast radius, maps vulnerable components to Flagsmith feature flags, audits flag coverage, proposes least-disruptive containment requiring explicit human approval, verifies containment via security regression tests, validates candidate code patches in isolated runners, plans progressive recovery rollouts and deterministic rollbacks, and exports complete incident evidence bundles.

## What Is Built

- **Phase 01 — Project Foundation & Shared Contracts (`shared/`, `config/`, `tests/`):** Strict Pydantic v2 schemas, centralized `StrEnum`s, service protocols (`FeatureStateReader` strictly read-only, `LLMProvider`, `PatchTestRunner`), trust-separated settings (`AIServiceSettings` vs `PlatformPrivilegedSettings`), secret redaction, SHA-256 artifact hashing, and fixture validation.
- **Phase 02 — Incident State Machine & Orchestration (`agent_core/`):** Deterministic finite-state machine, centralized transition & evidence registry, 20 fail-closed guards, `IncidentOrchestrator`, idempotency, optimistic concurrency, bounded retry policy, deterministic event replay, in-memory reference repository, and 8 synthetic simulations (`A–H`).
- **Phase 03 — AI Investigator & Provider-Independent LLM Infrastructure (`agent_core/`):** `LLMGateway`, `ProviderRegistry`, `FixtureLLMProvider` (`offline_fixture`), configurable `GeminiLLMProvider` (REST over `httpx`), model routing, token budgeting, versioned SHA-256-hashed `PromptRegistry`, strictly read-only bounded tool system, 10-stage `InvestigationContextBuilder`, claim-level evidence grounding & contradiction checks, qualitative uncertainty assessment, `DeterministicFallbackInvestigator`, `Investigator` + dashboard JSON serializer, orchestrator integration, 24-case synthetic evaluation suite, and offline demonstrations (`B–I`).
- **Phase 04 — Vulnerability-to-Feature-Flag Mapping (`agent_core/flag_mapper.py`, `agent_core/mapping/`, `agent_core/adapters/security_contract.py`):** Deterministic 6-tier flag mapping, registry SHA-256 validation, runtime feature state checks, 10 offline demos, and 12-case evaluator.
- **Phase 05 — Blast Radius Intelligence & Containment Strategist (`agent_core/blast_radius.py`, `agent_core/graph_intelligence/`, `agent_core/containment_strategist.py`, `agent_core/containment/`):** Directed multigraph blast radius analysis, deterministic containment proposal generation (`AWAITING_APPROVAL`), 7-case evaluator, and offline demos.
- **Phase 06 — Feature Flag Coverage Auditor (`agent_core/flag_auditor.py`, `agent_core/coverage/`):** Bounded read-only AST static route discovery, 3-valued `FeatureState` guard & control-flow dominance analysis, alternate entry-point bypass detection, registry/graph/manifest reconciliation, runtime corroboration, containment bypass feasibility gating, Demos A–N (`agent_core.demos.coverage_demos`), and 12-case evaluator (`agent_core.evaluations.coverage_evaluator`).
- **Phase 07 — Evidence-Grounded AI Patch Engineer (`remediation/patch_agent.py`, `remediation/patching/`, `remediation/prompts/`):** Target-scoped candidate patch generation (`stand_in` vs `platform_demo_app`), strict unified diff parsing, AST static safety & minimality checks, `ArtifactType.PATCH_DIFF` persistence, PR-ready review summaries, offline demos, and 5-case evaluator.
- **Phase 08 — Isolated Patch Verification (`remediation/patch_tests.py`, `remediation/verification/`, `remediation/adapters/`):** Isolated verification orchestrator (`SecurityServicePatchRunner` + offline `FixturePatchTestRunner`), mandatory test-plan completeness, 5-point revision identity checks, sandbox isolation & evidence integrity gates, Phase 09 `RecoveryHandoff` (`deployment_verified=False`, `rollout_authorized=False`), Demos A–J, and 15-case evaluator.
- **Phase 09 — Progressive Rollout Intelligence (`remediation/rollout_agent.py`, `remediation/policies.py`, `remediation/release/`):** 15-point recovery eligibility evaluation, 5/25/50/100 rollout planning, nested SHA-256 cohort assignment, immutable `StageActionProposal` with canonical `proposal_hash`, 11-guardrail stage evaluation with Wilson confidence intervals, `RollbackHandoffContext` for Phase 10, offline demos (`remediation.rollout_demos`), and 24-case evaluator.
- **Phase 10 — Rollback Intelligence (`remediation/rollback.py`, `remediation/recovery/`):** Deterministic `RollbackIntelligenceEngine`, 11-point `VerifiedSafeState` checkpointing & `SafeStateHistoryStore`, bounded Strategies A–E, legacy `search_v1` protection, typed boolean/targeting rollback actions, hardened rollback approval & safety guards, offline demos (`remediation.rollback_demos`), and 24-case evaluator.
- **Phase 11 — Incident Evidence Intelligence (`remediation/evidence.py`, `remediation/reporting/`):** Deterministic `IncidentEvidenceReporter`, SHA-256 artifact integrity classification, event-history & cross-record consistency validation, claim-to-evidence linking, lifecycle-aware completeness, recursive secret redaction, deterministic Markdown/JSON export & `verify_report_bundle`, offline demos (`remediation.evidence_demos`), and 12-case evaluator.
- **Phase 12 — Cross-Branch Integration (`security/`, `platform/`, `tests/integration/test_cross_branch_integration.py`):** Integrated Security lane (`security/` scanner, exploit verifier, sandbox runner, and stand-in app normalized via `agent_core/adapters/security_contract.py`) and Platform lane (`platform/demo_app` Flask app, `platform/backend` FastAPI control plane + SQLite + Flagsmith client, `platform/frontend` React/Vite UI, and `docker-compose.yml`), wiring `GET /flags/coverage` to Phase 06 static analysis without shadowing stdlib `platform`.

## Technology Stack

- **Language & Core:** Python 3.11+ (verified on Python 3.12), Pydantic v2, Pydantic Settings, HTTPX
- **Platform & UI:** FastAPI, Uvicorn, SQLite, Flask (`demo_app`), React + Vite (`platform/frontend`), Flagsmith (via trusted platform layer), Docker Compose
- **Quality & Testing:** Pytest, Pytest-Asyncio, Ruff, Mypy (`pydantic.mypy`)

## Quick Start & Verification (Offline)

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e ".[dev,platform]"

.venv/bin/python scripts/validate_fixtures.py
.venv/bin/ruff check .
.venv/bin/mypy shared agent_core remediation
.venv/bin/pytest -v
.venv/bin/python -m agent_core.simulations
.venv/bin/python -m agent_core.demos
.venv/bin/python -m agent_core.evaluations.regression
```

## Documentation

- [System Architecture](docs/architecture.md), [AI Architecture](docs/ai_architecture.md), & [Cross-Branch Integration](docs/cross_branch_integration.md)
- [Orchestration](docs/orchestration.md) & [State Machine](docs/state_machine.md)
- [LLM Integration](docs/llm_integration.md), [Context Engineering](docs/context_engineering.md), [Prompt Engineering](docs/prompt_engineering.md)
- [Evidence Grounding](docs/evidence_grounding.md), [AI Security Model](docs/ai_security_model.md), [AI Evaluation](docs/ai_evaluation.md)
- [Flag Mapping](docs/flag_mapping.md), [Blast Radius Intelligence](docs/blast_radius_intelligence.md), [Flag Coverage](docs/flag_coverage.md)
- [Integration Contracts](docs/integration_contracts.md), [Patch Engineer](docs/patch_engineer.md), [Patch Verification](docs/patch_verification.md)
- [Progressive Rollout](docs/progressive_rollout.md), [Rollback Intelligence](docs/rollback_intelligence.md), [Evidence Reporting](docs/evidence_reporting.md)
- [Implementation Status](docs/implementation_status.md), [Security Service](security/README.md), & [Platform Control Plane](platform/README.md)
