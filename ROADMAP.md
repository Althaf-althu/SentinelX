# SentinelX — MVP Development Roadmap

**Target:** 2–3 months | **Team:** solo founder + AI coding agents  
Assumption: around 20–30 focused hours per week. Adjust scope rather than weakening security if availability is lower.

## Delivery strategy
Build the architecture for a complete Security Operations Platform, but deliver a narrow end-to-end workflow first. Do not build disconnected demonstrations.

## Sprint 0 — Repository and environment (Days 1–3)
- Create GitHub repository and clone locally.
- Add root documentation.
- Configure `AGENTS.md`, `.gitignore`, `.env.example`.
- Validate lightweight Compose.
- Configure initial GitHub Actions.

Exit: fresh clone follows setup; no secrets committed; dependencies start.

## Sprint 1 — Application foundation (Weeks 1–2)
- FastAPI and Next.js applications.
- PostgreSQL and Alembic.
- User, tenant, membership models.
- Authentication and tenant authorisation.
- Common event schema and simulator.
- Unit tests and CI.

Exit: authentication works; tenant access enforced; event validates; clean migrations; cross-tenant tests reject access.

## Sprint 2 — Ingestion and integrations (Weeks 3–4)
- Event ingestion API and idempotency.
- Normalisation and enrichment.
- Persistence and basic search.
- Simulator adapter.
- Wazuh proof of concept on remote Linux host.

Exit: simulator events flow end-to-end; supported Wazuh finding maps to schema; invalid payloads rejected; provenance retained.

## Sprint 3 — Detection and correlation (Weeks 5–6)
- Small documented detection rules.
- Rule fixtures and tests.
- Alert creation.
- Time-window/entity correlation.
- Incident candidate and evidence links.

Test scenarios: repeated authentication failures; failure followed by success for same test identity; related unusual activity on same test host. Use synthetic or authorised lab events only.

Exit: expected scenarios trigger alerts; correlation explains rule and evidence; limitations documented.

## Sprint 4 — Incidents and AI investigation (Weeks 7–8)
- Incident lifecycle, assignment, notes.
- Evidence timeline.
- Provider-independent LLM adapter.
- Evidence retrieval and structured investigation.
- Evidence reference verification and history.

Exit: analyst can investigate; facts distinguished from hypotheses; evidence IDs resolve; model failure does not break incident workflow.

## Sprint 5 — Dashboard and controlled response (Weeks 9–10)
- Security overview and event/alert/incident views.
- Incident timeline and investigation UI.
- Typed playbook definitions.
- Dry-run, approval and audit workflow.

Exit: end-to-end analyst workflow works; unapproved consequential actions cannot execute.

## Sprint 6 — Deployment and pilot readiness (Weeks 11–12)
- Self-hosted Docker deployment.
- SaaS deployment configuration.
- Backup/restore instructions.
- Tenant-isolation security tests.
- Integration, failure and basic load tests.
- User/admin documentation and demo environment.

Exit: repeatable self-hosted install; core scenarios pass; limitations documented; controlled pilot demonstrable.

## Scope priority if time is constrained
1. Authentication and tenant isolation.
2. Event ingestion and normalisation.
3. Detection and incident evidence.
4. Incident management.
5. Evidence-grounded AI investigation.
6. Dashboard.
7. Simulated response.
8. Additional integrations.

Never sacrifice security or evidence integrity to meet a date.

## Post-MVP
More integrations; threat intelligence; advanced correlation; response playbooks; onboarding/billing; self-hosted licensing/upgrades; AI application and agent security; production scaling and support.
