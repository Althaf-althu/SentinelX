# SentinelX — System Architecture

**Version:** 1.0 | **Status:** Initial architecture baseline

## 1. Principles
- Modular monolith first; split services only when justified.
- Integrate proven security infrastructure.
- Separate source adapters from the common event model.
- Keep detection deterministic and testable.
- Keep AI advisory, evidence-grounded and provider-independent.
- Enforce tenant isolation in application and database layers.
- Shared application code for SaaS and self-hosted.
- Respect the 8GB RAM development constraint.

## 2. High-level flow
```text
Customer endpoints and systems
        |
Wazuh agents / supported log sources
        |
Wazuh manager and indexer (remote Linux environment)
        |
SentinelX integration adapters
        |
Validation -> Normalisation -> Enrichment
        |
Application services and event references
        |
Detection engine -> Alerts -> Correlation
        |
Incident management and evidence timeline
        |
+----------------------+------------------+
|                                         |
AI investigation                  Response orchestration
|                                         |
+----------------------+------------------+
                       |
              SentinelX web dashboard
```

## 3. Components

### Frontend — `apps/web`
Next.js + TypeScript. Authentication, tenant navigation, overview, event/alert views, incident timeline, investigation UI, response approvals, administration. Frontend is not the security enforcement boundary.

### Backend — `apps/api`
FastAPI. Authentication, authorisation, tenant management, API versioning, ingestion, incident lifecycle, integrations, investigation orchestration, approvals and audit.

### Event schema — `packages/event-schema`
Versioned Pydantic models. Example:
```json
{
  "schema_version": "1.0",
  "event_id": "evt_example_001",
  "tenant_id": "tenant_example",
  "source": "simulator",
  "event_type": "authentication_failure",
  "event_time": "2026-12-17T10:30:00Z",
  "ingested_at": "2026-12-17T10:30:02Z",
  "severity": "high",
  "username": "test_user",
  "hostname": "lab-server-01",
  "source_ip": "192.0.2.10",
  "rule_reference": "LAB-AUTH-001",
  "description": "Repeated authentication failures",
  "raw_event_reference": "raw_example_001"
}
```
Use documentation IP ranges in examples. Distinguish event time from ingestion time.

### Integrations — `packages/integrations`
Common adapter contract: authenticate, retrieve/receive, validate, map, preserve provenance, retry safely. Start with simulator and Wazuh. Verify the deployed Wazuh version's official API and payload documentation; do not guess endpoints.

### Detection — `packages/detection-engine`
Deterministic rules, versioned content, match explanations, test fixtures, Sigma compatibility where practical.

### Correlation — `packages/correlation-engine`
Time-window, user, host, source IP, asset, and explicit rule relationships. Every correlation records its rule and evidence.

### Incident — `packages/incident-engine`
Incident lifecycle, evidence links, state transitions, assignment, notes and history.

### AI investigation — `packages/ai-investigation`
1. Accept authorised incident ID.
2. Retrieve evidence through backend services.
3. Select relevant security references.
4. Delimit logs as untrusted data.
5. Call provider-independent LLM interface.
6. Validate structured output.
7. Verify evidence IDs.
8. Persist output and provider/model metadata.

The model must not have direct database credentials, arbitrary shell access or unrestricted response tools.

### Response — `packages/response-engine`
Versioned playbooks, typed allow-listed actions, authorisation, dry-run, approval, execution audit, cancellation/failure states. No free-form AI command execution.

## 4. Data stores
PostgreSQL: users, tenants, memberships, assets, integrations, incidents, alerts, notes, investigations, playbooks, executions, audit.
Wazuh indexer: use as source-side search infrastructure initially where appropriate; do not duplicate a full search cluster locally by default.
Redis: add for background jobs, buffering and caching when needed.

## 5. Tenant isolation
- Resolve tenant from authenticated identity.
- Scope every tenant-owned query.
- Use composite constraints where useful.
- Add PostgreSQL RLS as defence in depth after safe session context is designed.
- Ensure application roles cannot bypass RLS.
- Test cross-tenant read, update, delete and indirect relationships.
- Consider separate deployment per SaaS pilot customer before a shared event plane.

## 6. Deployment
SaaS: hosted app, managed database/backups, central monitoring, tenant-aware access.
Self-hosted: Docker Compose, customer-controlled database/event infrastructure, environment configuration, upgrade and recovery docs.
Keep edition-specific infrastructure outside business logic.

## 7. Local development
On the 8GB Mac: lightweight dependencies and simulated events. Run Wazuh and indexer on a separate Linux VM/remote host. Do not run the full Wazuh stack alongside the whole app locally.

## 8. Security boundaries
Untrusted event inputs; bounded validation; redaction before LLM calls; prompt-injection resistance; evidence verification; no arbitrary AI commands; approval for consequential actions; TLS; least privilege; secrets excluded from Git/logs.

## 9. Observability
Measure received/rejected/processed events, duplicates, queue depth, delays, detection matches, incident failures, AI latency/errors/cost, and response outcomes. Use structured logs without secrets.

## 10. Architecture decision records
Record context, alternatives, decision, consequences and migration for major changes to storage, service boundaries, tenant model, response capabilities or LLM architecture.
