# SentinelX

**AI-Powered Security Operations Platform**

SentinelX helps MSSPs(Managed Security Service Provider) and SMEs (Small and Medium-sized Enterprise) collect security events, detect suspicious activity, correlate alerts, investigate incidents, and manage approved response workflows.

## Locked product direction
- Differentiator: evidence-backed AI incident investigation + multi-customer security operations.
- Initial customers: MSSPs and SMEs.
- Deployment: SaaS and self-hosted, using a shared codebase.
- MVP target: 2–3 months.
- Development: solo founder with AI coding agents.

## MVP scope
1. Tenant-aware identity and access.
2. Common security event schema and simulator.
3. Event ingestion, validation, and storage.
4. Initial Wazuh adapter.
5. Deterministic detection and basic correlation.
6. Incident lifecycle and evidence timeline.
7. Evidence-grounded AI investigation.
8. Simulated or explicitly approved response playbooks.
9. Docker-based self-hosted deployment foundation.

This MVP is not intended to replace enterprise SIEM products or provide unrestricted autonomous response.

## Technology baseline
- Frontend: Next.js + TypeScript
- Backend: Python + FastAPI
- Application database: PostgreSQL
- Background work: Redis when needed
- Endpoint integration: Wazuh
- Detection content: Sigma-compatible rules where practical
- AI: provider-independent LLM adapter
- Packaging: Docker Compose
- Testing: pytest, frontend tests, later Playwright

Wazuh's indexer is not duplicated by default. Use it as the source-side search infrastructure for the first Wazuh integration where appropriate.

## Repository structure
```text
sentinelx/
├── apps/{api,web}/
├── packages/
│   ├── event-schema/
│   ├── detection-engine/
│   ├── correlation-engine/
│   ├── incident-engine/
│   ├── ai-investigation/
│   └── integrations/wazuh/
├── infrastructure/{compose,deployment}/
├── detection-rules/{sigma,custom}/
├── scripts/
├── tests/{integration,security,e2e}/
├── docs/
├── AGENTS.md
├── PRD.md
├── ARCHITECTURE.md
├── DATABASE_SCHEMA.md
├── ROADMAP.md
├── docker-compose.dev.yml
└── README.md
```

Introduce folders incrementally; do not create empty abstractions just to match this diagram.

## Local development
1. Install Git, Docker Desktop, Python 3.12+, Node.js LTS.
2. Copy `.env.example` to `.env` and change local credentials.
3. Start lightweight dependencies:
   ```bash
   docker compose -f docker-compose.dev.yml up -d
   ```
4. Run API and frontend using their documented commands.
5. Run tests before committing.

The development Compose file intentionally excludes Wazuh and its indexer because the target Mac has 8GB RAM. Use a separate Linux VM or remote host for Wazuh integration testing.

## Security principles
- Treat all ingested events as untrusted input.
- Enforce tenant isolation server-side and test it.
- Never commit secrets or real customer data.
- AI outputs must cite event/evidence identifiers.
- Never execute arbitrary AI-generated shell commands, SQL, or network actions.
- Consequential response actions require authorisation, approval, and audit records.
- Use synthetic or explicitly authorised environments only.

## Project documents
- [PRD.md](PRD.md)
- [ARCHITECTURE.md](ARCHITECTURE.md)
- [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md)
- [AGENTS.md](AGENTS.md)
- [ROADMAP.md](ROADMAP.md)
- [docker-compose.dev.yml](docker-compose.dev.yml)

**Status:** Planning locked. Sprint 1 has not yet been implemented. Do not claim features are complete until code and tests demonstrate them.
