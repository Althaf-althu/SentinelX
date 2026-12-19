# SentinelX

**An evidence-backed, multi-tenant Security Operations Platform for MSSPs and SMEs.**

Security teams at smaller organizations and Managed Security Service Providers (MSSPs) usually get stuck between two bad options: enterprise SIEMs that are too expensive and heavy to run, or piles of raw alerts across tools that analysts have to stitch together by hand.

Meanwhile, slapping an LLM onto raw security logs creates its own risks—hallucinated findings, prompt injection hidden inside attacker-controlled logs, and unsafe automation.

**SentinelX** is built around a simple premise: **let deterministic systems do the collecting, detecting, and locking down, and let AI accelerate the investigation without ever inventing facts or running unchecked commands.**

---

## Core Ideas

1. **Evidence first, AI second.**
   Security events are validated, normalized into a common schema, and evaluated by deterministic detection and correlation rules before any LLM sees them. When an analyst asks for an AI investigation, the backend fetches only authorized incident evidence, treats log payloads as untrusted data, separates **facts** from **hypotheses**, and verifies that every cited evidence ID actually exists.
2. **Built for multi-customer security operations (MSSPs & SMEs).**
   Whether hosted as SaaS or self-hosted via Docker Compose, SentinelX uses a shared codebase with strict server-side tenant isolation—every user membership, event, alert, incident, and playbook execution is scoped and tested across tenant boundaries.
3. **Human-approved response, never autonomous guesswork.**
   Response playbooks use typed, allow-listed actions with dry-run support, explicit approval checks, and full audit logs. An LLM never gets direct database credentials, shell access, or free-form command execution.
4. **Integrate, don't reinvent.**
   SentinelX is not trying to replace Wazuh or build another proprietary endpoint agent. It integrates with proven tools like Wazuh (using Wazuh's indexer as source-side search initially) and normalizes findings into one clean operational workflow.

---

## How Events Flow Through SentinelX

```text
Endpoints / Log Sources (e.g. Wazuh agents or Event Simulator)
        │
        ▼
Integration Adapters  ──►  Validation & Common Event Schema
        │
        ▼
Deterministic Detection Rules  ──►  Alerts  ──►  Entity/Time Correlation
        │
        ▼
Incident Management & Evidence Timeline
        ├──► Evidence-Grounded AI Investigation (advisory, cited IDs)
        └──► Controlled Response Playbooks (dry-run + explicit approval)
```

---

## What SentinelX Is (and Is Not)

- **Is**: A focused modular monolith for collecting normalized security events, running testable deterministic rules, managing multi-tenant incidents, producing cited AI investigation summaries, and executing audited response playbooks.
- **Is not**: A full enterprise SIEM replacement, a network packet-inspection engine, a malware sandbox, or an unrestricted autonomous response bot.

---

## Current Project Status

> **In active Sprint 1 development (on branch `feat/auth-tenants`).**  
> We build incrementally and do not mark features complete until code and tests demonstrate them.

- **Ready now**:
  - Architecture, PRD, database schema, security rules, and MVP roadmap
  - Lightweight local Postgres 16 + Redis 7 dev stack (`docker-compose.dev.yml`)
  - `apps/api`: FastAPI application factory, typed Pydantic settings, structured JSON logging, `/healthz` and `/api/v1/health` database readiness probe, and unit tests
- **In progress / upcoming (see [ROADMAP.md](ROADMAP.md))**:
  - PostgreSQL models & Alembic migrations (`users`, `tenants`, `memberships`, `audit_logs`)
  - Authentication, server-side tenant authorization, and cross-tenant isolation tests
  - Common event schema & synthetic event simulator (`packages/event-schema`)
  - Next.js + TypeScript dashboard (`apps/web`)
  - Wazuh adapter, deterministic detection, correlation, incident lifecycle, AI investigation, and approved playbooks (Sprints 2–6)

---

## Tech Stack

- **Backend**: Python 3.12+ (developed on 3.13), FastAPI, SQLAlchemy 2, Alembic, Pydantic v2
- **Database & Cache**: PostgreSQL 16, Redis 7 (when needed for queuing/caching)
- **Frontend**: Next.js + TypeScript (`apps/web`, upcoming in Sprint 1)
- **Endpoint Integration**: Wazuh (running on a separate Linux VM/host during development)
- **Packaging & Testing**: Docker Compose, `uv`, `pytest`, `ruff`, `mypy`, frontend tests

---

## Repository Layout

Folders are added incrementally as sprints progress rather than creating empty placeholders upfront:

```text
SentinelX/
├── apps/
│   └── api/                 # FastAPI backend, config, health probes, tests
├── docker-compose.dev.yml   # Local Postgres 16 + Redis 7 (excludes Wazuh for 8GB RAM Macs)
├── .env.example             # Safe template for local environment variables
├── .gitignore               # Ignores .env, secrets, virtualenvs, and build caches
├── PRD.md                   # Product requirements and MVP acceptance criteria
├── ARCHITECTURE.md          # System boundaries, data flow, and AI safety design
├── DATABASE_SCHEMA.md       # Logical PostgreSQL model, indexes, and isolation rules
├── ROADMAP.md               # Sprint 0–6 delivery plan
└── AGENTS.md                # Engineering, security, and AI-safety rules
```

---

## Local Development Setup

### Prerequisites
- Git, Docker Desktop, Python 3.12+, `uv`, and Node.js LTS

### 1. Create your local `.env`
Copy `.env.example` to `.env` and replace the placeholder password with a strong local password (`.env` is already listed in `.gitignore` so secrets never get pushed):

```bash
cp .env.example .env
```

*(If another local Postgres instance already uses port `5432`, set `POSTGRES_PORT=5433` in `.env` and use `:5433` in `DATABASE_URL`.)*

### 2. Start Postgres and Redis
```bash
docker compose -f docker-compose.dev.yml up -d
```

> **Note on Wazuh**: `docker-compose.dev.yml` intentionally excludes Wazuh and its indexer so local development fits comfortably inside 8 GB RAM. Run Wazuh on a separate Linux VM or remote host when testing Sprint 2+ integrations.

*(For PostgreSQL migration vs runtime role separation and bootstrap instructions, see [docs/local-database-roles.md](docs/local-database-roles.md).)*

### 3. Set up and run `apps/api`
```bash
uv venv --python 3.13 apps/api/.venv
uv pip install --python apps/api/.venv/bin/python -e "./apps/api[dev]"

# Run the API locally
apps/api/.venv/bin/uvicorn sentinelx_api.main:app --app-dir apps/api/src --reload
```

Then check:
- Liveness: `http://127.0.0.1:8000/healthz`
- Readiness (verifies DB): `http://127.0.0.1:8000/api/v1/health`

### 4. Run quality checks and tests
```bash
cd apps/api
.venv/bin/ruff check src tests
.venv/bin/ruff format --check src tests
.venv/bin/mypy src
.venv/bin/pytest -v
```

---

## Security & AI Safety Guardrails

- Treat every ingested event and external payload as untrusted input.
- Derive tenant context from authenticated server-side memberships—never trust arbitrary client `tenant_id` values.
- Never commit `.env`, API keys, certificates, or real customer data.
- Delimit untrusted logs in LLM prompts and verify every evidence ID returned by a model.
- Never execute AI-generated shell commands, SQL, or unapproved response actions.

---

## Project Documents

- [Product Requirements (PRD.md)](PRD.md)
- [System Architecture (ARCHITECTURE.md)](ARCHITECTURE.md)
- [Database Schema (DATABASE_SCHEMA.md)](DATABASE_SCHEMA.md)
- [MVP Roadmap (ROADMAP.md)](ROADMAP.md)
- [Engineering & Security Rules (AGENTS.md)](AGENTS.md)
