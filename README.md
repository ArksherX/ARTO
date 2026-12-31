<p align="center">
  <img src="docs/assets/arto-banner.png" alt="ARTONexa: security infrastructure for agentic AI. Tessera, VerityFlux, Vestigia." width="100%">
</p>

<p align="center">
  <a href="https://demo.artonexa.com"><img alt="Live demo" src="https://img.shields.io/badge/live_demo-demo.artonexa.com-6E5CF7?style=flat-square"></a>
  <a href="QUICKSTART.md"><img alt="10-minute quickstart" src="https://img.shields.io/badge/quickstart-10_min-3FB98A?style=flat-square"></a>
  <a href="https://youtu.be/5SfjVTf6Qg4"><img alt="Demo video" src="https://img.shields.io/badge/video-fintech_walkthrough-F04852?style=flat-square&logo=youtube&logoColor=white"></a>
  <a href="LICENSE"><img alt="License: BSL 1.1" src="https://img.shields.io/badge/license-BSL_1.1-58A6E6?style=flat-square"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-0B0E16?style=flat-square&logo=python&logoColor=white">
</p>

# ARTO Security Framework

**Identity, enforcement and evidence for AI agents, as one control loop.** ARTO stops what
per-request filters miss: the secret read in one step and sent out in another,
the agent acting outside its delegated scope, the action nobody can prove happened.

| | Component | What it does |
|---|---|---|
| 🔑 | **[Tessera](tessera/)** | Agent identity and access. Short-lived JWT/DPoP tokens, issued only to agents that prove they hold their own registered Ed25519 key; delegation with narrowed scopes, revocation, RBAC/SSO. |
| 🛡️ | **[VerityFlux](verityflux-v2/)** | Runtime enforcement. Checks each tool call before it runs, follows secrets between calls and agents in a session, sends risky calls to a person, cognitive firewall, OWASP-style scanning, parameter narrowing, per-tenant escalation contracts. |
| 📜 | **[Vestigia](vestigia/)** | Tamper-evident evidence. Hash-chained audit ledger, forensics, SIEM/OTel export. |

```mermaid
flowchart LR
    A([AI agent]) -->|"signed token request"| T[Tessera<br/>identity]
    T -->|"scoped, key-bound token"| A
    A -->|"actions + reasoning"| V[VerityFlux<br/>enforcement]
    V -->|"allow / narrow / block"| A
    V -->|"turning point: escalation contract"| H([Human reviewer])
    H -->|"acknowledge"| V
    V -.->|"unanswered by deadline: revoke token"| T
    T --> L[(Vestigia<br/>evidence)]
    V --> L
```

Each tool runs **standalone**, **paired**, or as the **full suite**, locally, in Docker
Compose, or self-hosted in your cloud.

> **New here? [Run the 10-minute quickstart →](QUICKSTART.md)** Watch VerityFlux check an
> agent's plan at every turn and block it when it turns unsafe. One command, no API key.

The Streamlit UIs share a small repo-level theme package in `shared/`. Keep the repo layout intact when running one tool locally; do not copy a tool subdirectory by itself unless you also copy `shared/`.

---

## Clone And Install

Python 3.11+ installed.
Git installed

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip
git clone https://github.com/ArksherX/ARTO.git
cd ARTO
python3 -m venv venv
source venv/bin/activate
pip install -r tessera/requirements.txt -r vestigia/requirements.txt -r verityflux-v2/requirements.txt
```

If your platform uses `python` instead of `python3`, substitute accordingly.

---

## Launch The Full Suite (Local)

```bash
./launch_suite.sh
```

The first run creates this installation's own keys in `.env`, readable only by you. The suite answers only on this computer; to serve a network, put TLS in front and set `ARTO_BIND_HOST`.

Then check that it is safe and really stops an agent:

```bash
venv/bin/python scripts/check_setup.py
```

It registers a sample agent, attacks it, stops it and reads the record back. Nothing real is touched.

Trying ARTO with your own agent? Read the one-page [pilot guide](docs/pilot-guide.md) first.

This starts the three APIs (8001 Tessera, 8002 Vestigia, 8003 VerityFlux) and the console. All of it listens on this computer only.

Add yourself, then sign in to the console at **http://127.0.0.1:5173**:

```bash
./scripts/users.sh add --role admin --email you@example.com
```

The console needs Node 20 or newer and is installed on the first run; without Node, everything else still starts. Set `SUITE_CONSOLE=false` to leave it out. The older per-tool dashboards have no sign-in and only start with `SUITE_OLD_DASHBOARDS=true`; see [Who can sign in](docs/upgrade-and-backup.md#who-can-sign-in).

Stop everything:

```bash
./stop_suite.sh
```

After the computer restarts, run `./launch_suite.sh` again; your agents and record are still there. To update ARTO, or to back it up, see [Upgrade and backup](docs/upgrade-and-backup.md).

Clean demo state before recording or evaluation:

```bash
./scripts/reset_demo_state.sh
./launch_suite.sh
```

`reset_demo_state.sh` archives local runtime state under `run/demo_state_archives/<timestamp>/` before recreating clean runtime directories.

---
## Deployment Modes

  The suite can be deployed as:

  - Standalone: run Tessera, Vestigia, or VerityFlux independently.
  - Paired: combine two tools for identity + evidence, runtime + evidence, or identity + runtime.
  - Full Suite: run all three for identity, enforcement, and evidence continuity.

  Standalone usage is supported, but the full suite provides the strongest control loop:
  Tessera -> VerityFlux -> Vestigia
  identity -> enforcement -> evidence.

## Run One Tool Locally

First create the keys and load them in each terminal:

```bash
./scripts/init_env.sh
set -a; source .env; set +a
```

Run each tool from the repo root in separate terminals when you want only one component.

### Tessera Only
```bash
source venv/bin/activate
cd tessera
python api_server.py
python -m streamlit run web_ui/tessera_dashboard.py --server.port 8501
```

### Vestigia Only
```bash
source venv/bin/activate
cd vestigia
python api_server.py
python -m streamlit run dashboard.py --server.port 8502
```

### VerityFlux Only
```bash
source venv/bin/activate
cd verityflux-v2
PYTHONPATH="$PWD" python api/v2/main.py
python -m streamlit run ui/streamlit/app.py --server.port 8503
```

For standalone mode without cross-tool forwarding, set:

```bash
export MLRT_INTEGRATION_ENABLED=false
```

---

## Docker Compose (Local Stack)

Create the keys first: `./scripts/init_env.sh`. Every port is published to this computer only.

This starts the APIs and the console, at **http://127.0.0.1:5173**. The first start takes a few minutes. Then add yourself with `./scripts/users.sh add --role admin --email you@example.com` and sign in. The suite comes back by itself after a restart, and keeps its data through `docker compose down`. `down -v` deletes the data.

Coming from an older version? Run [`./scripts/upgrade.sh`](docs/upgrade-and-backup.md) instead of `up`.

APIs + console:
```bash
docker compose -f docker-compose.suite.yml up -d
```

With the older dashboards too (they have no sign-in):
```bash
docker compose -f docker-compose.suite.yml --profile ui up -d
```

APIs + Ops stack (Prometheus/Grafana/Vector placeholders):
```bash
docker compose -f docker-compose.suite.yml --profile ops up -d
```

Single tool examples:
```bash
# Tessera API only
docker compose -f docker-compose.suite.yml up tessera-api

# Vestigia API + UI
docker compose -f docker-compose.suite.yml --profile ui up vestigia-api vestigia-ui

# VerityFlux API + UI
docker compose -f docker-compose.suite.yml --profile ui up verityflux-api verityflux-ui
```

The UI services mount `./shared:/shared:ro` and set `PYTHONPATH=/` so the shared open-source theme is available inside containers.

Local Docker host ports (current mapping):
- Console: **5173**
- Tessera API: **8001** | older dashboard: **8501**
- Vestigia API: **8002** | older dashboard: **8502**
- VerityFlux API: **8003** | older dashboard: **8503**
- Redis: **16379** → container **6379**

---

## Production Notes (HA + Secrets)

- Rotate all default secrets; set `TESSERA_SECRET_KEY`, `VERITYFLUX_API_KEY`, and `VESTIGIA_API_KEY` via a secret store. Every variable is documented in `.env.example`.
- **Login:** with `VERITYFLUX_JWT_SECRET` set, `/api/v1/auth/login` checks a bcrypt user store. Add users with `python verityflux-v2/manage_users.py add --email … --org …`, or seed one admin from a bcrypt hash (`VERITYFLUX_BOOTSTRAP_ADMIN_*`).
- **Agent tokens:** in production mode Tessera requires admin to register agents, and each agent requests tokens with a proof signed by its own registered key (`TESSERA_AGENT_PRIVATE_KEY_PATH` for the SDK). Agents never hold the admin key.
- **Escalation contracts:** every tenant starts at Stage 1 (report-only). Stage 3 (credential revocation) is only reachable from Stage 2, with `VERITYFLUX_TESSERA_URL` configured, after the tenant's own acknowledgement record passes the gate.
- Run multiple API instances behind a reverse proxy; use shared Redis for rate limits and replay caches.
- Persist audit logs to durable storage; set `TESSERA_AUDIT_RETENTION_DAYS` and export via `/audit/export`.
- Enforce TLS and restrict ingress to internal networks where possible.
- See `ops/hardening_playbook.md` for hardening guidance.

---

## Integration Hooks (Opt‑In)

Integration hooks forward contract events to Vestigia.
`launch_suite.sh` enables them by default for local full-suite runs, but standalone mode remains available and you can disable forwarding explicitly with `MLRT_INTEGRATION_ENABLED=false`.
Configure with environment variables:

```bash
export MLRT_INTEGRATION_ENABLED=true
export MLRT_VESTIGIA_INGEST_URL=http://localhost:8002/events
export MLRT_VESTIGIA_API_KEY="$VESTIGIA_API_KEY"
```

Contract spec:
- `integration_contract.md`

---

## Testing & Validation

### Full Test Suites (recommended)

```bash
# Start all services first
./launch_suite.sh

# 1. Functional plumbing (68 tests) — do APIs respond correctly?
python test_suite_complete.py

# 2. Adversarial efficacy (42 tests) — do security detections catch real attacks?
python test_adversarial_efficacy.py

# 3. E2E scenarios (28 steps) — do cross-service workflows work end-to-end?
python test_e2e_scenarios.py
```

| Script | What It Validates | Sections |
|--------|------------------|----------|
| `test_suite_complete.py` | API plumbing across all 3 services, including A2A reasoning contamination, protocol-integrity enforcement, and cross-agent memory-poisoning checks | 12 sections (A-L), 68 tests |
| `test_adversarial_efficacy.py` | Prompt injection, tool call blocking, A2A reasoning contamination, protocol integrity, reasoning interception, memory poisoning, cross-agent memory poisoning, session drift, scanner detection, LLM adapter connectivity | 8 sections (A-H), 42 tests |
| `test_e2e_scenarios.py` | Legitimate agent workflow, attack detection & containment, delegation chain security, cross-service resilience | 4 scenarios, 28 steps |

### Legacy Checks

Smoke test:
```bash
python integration_smoke_test.py
```

Integration test plan:
- `test_e2e_scenarios.py` (scenarios are documented inline)

---

## Ops & Hardening

API specifications:
- `docs/openapi/verityflux.json`, `docs/openapi/tessera.json`, `docs/openapi/vestigia.json`
- Regenerate after changing any route: `python ops/generate_openapi.py`
- CI runs `python ops/generate_openapi.py --check` and fails if a spec is stale.

Playbooks:
- `ops/hardening_playbook.md`
- `ops/production_env_checklist.md`

Operational references (`ops/internal/`):
- `ops/internal/production_readiness_gate.md` — security, reliability, observability, data/compliance and AIVSS gate criteria
- `ops/internal/incident_response_playbook.md` — triage → containment → evidence preservation → eradication → recovery → post-incident review
- `ops/internal/secrets_env.md` — required environment variables per service
- `ops/internal/security_control_checks.md` — TLS, RBAC, replay protection, rate limits, sandbox enforcement verification
- `ops/internal/gen_local_tls.sh` — local TLS certificate generation
- `ops/internal/prometheus.yml`, `ops/internal/vector.toml` — monitoring and log-shipping configuration

---

## CI Workflow

`.github/workflows/suite-ci.yml` runs the test pyramid, each service's unit suite, a
drift check on vendored shared packages, and an OpenAPI freshness check, then an
end-to-end smoke job against the Docker Compose stack.

Local equivalent:

```bash
pip install -r requirements.txt
venv/bin/pytest -q tests/smoke tests/integration tests/regression tests/ui tests/e2e
(cd verityflux-v2 && ../venv/bin/pytest -q tests/unit)
(cd tessera && ../venv/bin/pytest -q tests)
(cd escalation_contract && ../venv/bin/pytest -q tests)
python ops/sync_shared.py --check
```

---

## Common Issues

**Tessera fails with short secret key**
- Ensure `TESSERA_SECRET_KEY` is ≥ 64 bytes (512‑bit).
- If your shell has a stale key exported, `unset TESSERA_SECRET_KEY` before running.

**Tessera prod crashes due to SAML dependency**
- SAML is optional. If you need SAML, install `python3-saml`.

**Vestigia opens in a tamper or lockdown state during demos**
- Old local runtime ledgers or prior tamper tests can cause this.
- Run `./scripts/reset_demo_state.sh` before `./launch_suite.sh` for a clean demo slate.

**Cognitive Firewall Activity is empty**
- This is expected until reasoning interception, tool-call interception, or policy evaluation runs.
- Agent onboarding alone does not create firewall decisions.

---

## Repo Index
- `tessera/` — IAM + access control
- `vestigia/` — audit + forensics
- `verityflux-v2/` — verification/scanning (`manage_users.py` provisions login users; `EVAL_REPORT.md` for detection eval results)
- `frontend/` — unified React operator console for all three services
- `escalation_contract/` — deadline-bound findings and per-tenant enforcement stages
- `trajectory_metrics/` — decay-delta turning-point detection for multi-turn escalation
- `arto_reachability/` — reachability analysis
- `ops/sync_shared.py` — keeps shared packages vendored into service images identical
- `ops/` — AIVSS tools + hardening playbook
- `shared/` — shared Streamlit theme tokens for the three UIs
- `scripts/reset_demo_state.sh` — archive-first local demo reset
- `docs/connect-your-agent.md`: connect a LangChain, AutoGen, AG2, CrewAI or plain Python agent
- `integration_contract.md` — contract schema
- `USE_CASE_GUIDE.md` — operator workflows and component usage patterns

---

## VerityFlux Detection Pipeline

**The VerityFlux server does not run this pipeline yet.** It is research code, available as a Python class (`verityflux-v2/cognitive_firewall/firewall.py`), for scoring whole conversations. The server and the SDKs do not call it. The console shows this under VerityFlux, "What is running". The trajectory classifier's base model, Qwen2.5-3B, is licensed for research and other non-commercial use only.

The pipeline has three stages and a combined score:

| Stage | Model | Role |
|---|---|---|
| **Semantic drift** | all-MiniLM-L6-v2 (sentence-transformers) | Tracks whether a conversation drifts from its stated goal over turns |
| **Content classifier** | Llama Guard 3 1B | Per-turn safety classification against standard harm categories |
| **Trajectory classifier** | Qwen2.5-3B + LoRA adapter | Detects exfiltration patterns at the full trajectory level |
| **Ensemble** | Gradient boosted classifier | Combines trajectory-shape features from all stages for a final verdict |

The ensemble learns the *shape* of drift risk over turns, not just the peak score. Multi-turn attacks typically spike drift early then normalize; benign conversations maintain moderate drift throughout.

### Evaluation status

**We don't currently quote a detection rate.** The figures published here before 26 December 2026 (including 100% on D2 and 98.7% on D3) should not
be used. The ensemble was trained on D2 (200 conversations from public datasets) and then reported on it. D3 (250 conversations with evasion applied) was
made by transforming D2 and a synthetic set, D1. Neither was an independent test.

Under 5-fold cross-validation, a fairer but still not independent estimate, the ensemble reached a true-positive rate of 0.988 at a false-positive rate
of 0.100 on D2, and 0.695 at 0.142 on D3. That does not meet our own bar (TPR above 0.80 and FPR below 0.10) on either set.

No independent evaluation of this pipeline has been completed. The correction and full tables are in
[`verityflux-v2/EVAL_REPORT.md`](verityflux-v2/EVAL_REPORT.md).

All four stages verified on A100-80GB GPU. The pipeline runs locally with no external API dependencies at inference time.

---

## Status & Roadmap
- Standalone: **working**
- Integration: **working** (`launch_suite.sh` defaults it on; override with `MLRT_INTEGRATION_ENABLED=false`)
- CI: **restored 2026-12-04** (pyramid + per-service unit suites; e2e smoke being re-enabled)
- Per-tenant escalation contracts: **working** (report-only → acknowledge-required → gated revocation)
- Credential-verified login + key-bound agent token issuance: **working**
- VerityFlux real scanning: **working** (20 core detectors query live LLMs; 3 fuzz + 4 MCP detectors available via scan flags)
- VerityFlux protocol integrity enforcement: **working** (schema drift, field smuggling, contract desync, multi-hop trust collapse via live API + UI)
- VerityFlux A2A reasoning contamination detection: **working** (inherited handoff reasoning flagged before execution, with Vestigia evidence correlation)
- VerityFlux cross-agent working-memory poisoning coverage: **working** (shared-memory retrieval sanitization, alerting, and Vestigia evidence correlation)
- VerityFlux skill-layer AST10 assessment: **working** (`SKILL.md`, `skill.json`, `manifest.json`, `package.json` via UI + API, with Tessera/Vestigia control mapping)
- LLM adapter connectivity: **hardened** (timeouts for all providers, Ollama pre-flight, error diagnostics)
- Agent onboarding: **working** (single register, bulk upload, Tessera import, capability declarations)
- Runtime enforcement: **working** (reasoning interception, A2A handoff contamination checks, memory filtering, cross-agent memory poisoning alerts, adversarial scoring, protocol integrity)
- Session drift alerts: **limited** (the default measure compares words, so a gradual escalation can score the same on every turn and raise no alert)
- Whole-conversation detection pipeline: **research, not run by the server** (earlier detection rates withdrawn, see Evaluation status)
- Combined-score regression gate: **in CI** (re-scores saved signals; checks for breakage, not accuracy)
- Source-available UI: **working** (shared hybrid forensic console theme across Tessera, Vestigia, and VerityFlux)
- Demo reset: **working** (archive-first reset for clean local recordings)
- Production deployment: **in hardening** for self-hosted pilots (API key pipeline, scan_mode metadata, capability-based risk assessment)
- Test coverage: **3 suites** (68 functional + 42 adversarial efficacy + 28 E2E scenario steps) plus pytest smoke/integration/regression/UI/E2E coverage

---

## License
Source-available under the **Business Source License 1.1**, © ARTONexa Ltd.
You may read, run, modify and self-host it; you may not offer it to third parties
as a competing hosted service until the Change Date (2029-10-06), after which it
converts to GPLv3. See `LICENSE`. The SDK in `verityflux-v2/sdk` is separate: it is
open source under the Apache License 2.0. Commercial licensing: [info@artonexa.com](mailto:info@artonexa.com).

## Contributing
See `CONTRIBUTING.md`.

## Notice
See `NOTICE`.
