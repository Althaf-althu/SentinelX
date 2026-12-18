# SentinelX — Product Requirements Document

**Version:** 1.0 | **Status:** Direction locked; MVP requirements

## 1. Vision
SentinelX is an AI-assisted Security Operations Platform that helps MSSPs and SMEs collect security events, identify suspicious activity, correlate alerts, investigate incidents, and manage approved response workflows.

**Differentiator:** evidence-backed AI incident investigation combined with multi-customer security operations.

## 2. Customers and users
Initial customers: MSSPs, SMEs, IT infrastructure/security service providers.

Roles:
- Platform administrator: manages installation and platform configuration.
- MSSP administrator: manages customer tenants, users, and integrations.
- Security analyst: reviews alerts and investigates incidents.
- Incident responder: executes authorised playbooks.
- Customer administrator: views permitted organisation security data.

## 3. Problems
- Events are distributed across tools.
- Analysts manually gather context.
- Individual alerts do not show larger activity sequences.
- Investigation and reporting consume time.
- Smaller organisations lack dedicated SOC resources.
- MSSPs need repeatable workflows across customers.

## 4. Goals
1. Unified view of supported events and incidents.
2. Normalise supported sources into a stable schema.
3. Detect selected suspicious behaviours using deterministic rules.
4. Correlate related alerts transparently.
5. Preserve evidence and incident timelines.
6. Use AI to explain evidence without inventing facts.
7. Provide controlled, auditable response workflows.
8. Support SaaS and self-hosted deployments.

## 5. MVP non-goals
- Proprietary endpoint agent.
- Replacing Wazuh, Microsoft Sentinel, Splunk, or other SIEMs.
- Full network intrusion detection or packet inspection.
- Malware reverse engineering.
- Unrestricted autonomous response.
- Every cloud/log format.
- Compliance certification or guarantees of detecting all attacks.

## 6. Functional requirements

### FR-01 Identity and access
Secure authentication; tenant memberships and roles; server-side authorisation for every tenant-owned resource; audit sensitive actions.

### FR-02 Tenant management
Create/manage tenants; isolate data; derive tenant context from authenticated membership, not arbitrary client input.

### FR-03 Event ingestion
Accept supported events through authenticated APIs/adapters; validate size, type and required fields; reject malformed input safely; support idempotency; preserve provenance.

### FR-04 Normalisation
Map supported source events to a common schema. Preserve source, event time, ingestion time, severity, entities, rule reference and raw-event reference.

### FR-05 Detection
Run a small documented deterministic rule set; version rules; record match reasons; test with fixtures. ML scores are signals, not proof.

### FR-06 Correlation
Correlate by time window and entities (user, host, source IP, asset); record the rule and linked evidence; do not call a hypothesis a confirmed attack.

### FR-07 Incident management
Create incidents from alerts; support open, investigating, resolved, closed; severity, assignment, notes and timestamps; maintain history and evidence timeline.

### FR-08 AI investigation
Retrieve authorised evidence before LLM invocation; return structured summary, hypotheses, evidence references, uncertainty and recommendations; distinguish facts from hypotheses; verify evidence IDs; persist provider/model metadata. Logs are untrusted data, not instructions.

### FR-09 Response
Start with simulated playbooks; require authorisation and explicit approval for consequential actions; record requester, approver, execution and result; no arbitrary LLM-generated commands; support dry-run.

### FR-10 Reporting
Incident summaries and evidence references; export practical reports; label AI-generated content.

### FR-11 Integrations
Start with simulator; add Wazuh using documented interfaces; keep adapters replaceable; protect and rotate credentials.

### FR-12 Deployment
Lightweight local development; documented self-hosted Docker deployment; common application code; configuration, upgrades, backups and recovery documentation.

## 7. Non-functional requirements
Security: least privilege, tenant isolation, secrets management, encryption in transit, auditability.
Reliability: safe retries, idempotency, explicit failure states, backups.
Performance: measure throughput and latency before setting production targets.
Maintainability: modular code, typed interfaces, tests, migrations, documentation.
Portability: Docker and environment-driven configuration.
AI safety: evidence-grounded output and approval for consequential actions.

## 8. MVP acceptance criteria
1. User authenticates and accesses an authorised tenant.
2. Simulated event is ingested and persisted.
3. Event is validated and normalised.
4. At least three documented test scenarios trigger expected alerts.
5. Related alerts can be correlated into an incident.
6. Analyst can review timeline and evidence.
7. AI produces an evidence-referenced summary.
8. Response playbook can be dry-run and approved.
9. Tests prove cross-tenant access is denied.
10. Self-hosted deployment can be installed from documentation.

## 9. Success measures
- No silent loss of valid test events.
- Duplicate submissions handled idempotently.
- Incident evidence links to stored events or source references.
- Cross-tenant tests pass.
- AI factual claims include evidence references or are labelled uncertain.
- No unapproved consequential action executes.
- Repeatable self-hosted installation.

## 10. Evolution
1.0: ingestion, detection, correlation, incidents, evidence-grounded AI and controlled response.
2.0: more integrations, threat intelligence, advanced correlation and reporting.
3.0: AI application/agent security and permission monitoring.
4.0: governed autonomous investigation and response.
