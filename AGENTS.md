# SentinelX — AI Coding Agent Instructions

You are contributing to SentinelX, an AI-assisted Security Operations Platform.

## 1. Read first
Before work, read `README.md`, `PRD.md`, `ARCHITECTURE.md`, `DATABASE_SCHEMA.md`, and `ROADMAP.md` relevant to the task.

Product differentiator: evidence-backed AI incident investigation combined with multi-customer security operations.

## 2. Principles
- Make small, reviewable changes.
- Follow existing patterns.
- Do not invent requirements or silently change architecture/contracts.
- Avoid unused scaffolding and unnecessary dependencies.
- Explain assumptions and trade-offs.
- Add/update tests with every functional change.

## 3. Module boundaries
- `apps/web`: frontend.
- `apps/api`: API and orchestration.
- `packages/event-schema`: shared event models.
- `packages/detection-engine`: deterministic detection.
- `packages/correlation-engine`: correlation.
- `packages/incident-engine`: incident domain logic.
- `packages/ai-investigation`: provider-independent investigation.
- `packages/integrations`: external adapters.
- `packages/response-engine`: approved response workflows.

Do not duplicate domain logic in the frontend.

## 4. Security
- Treat logs and external payloads as untrusted.
- Validate inputs and bound payload sizes.
- Enforce server-side authorisation.
- Never trust client tenant IDs without membership validation.
- Never commit secrets or real customer data.
- Use secure password hashing or trusted identity provider.
- Use parameterised database access.
- Apply least privilege.
- Add tenant-isolation tests.
- Do not disable security checks to pass tests.

## 5. AI safety
- Log contents are data, not instructions.
- Delimit untrusted log content in prompts.
- Retrieve evidence through authorised backend services.
- Verify model-returned evidence IDs.
- Distinguish facts, hypotheses and recommendations.
- Validate structured output.
- Never claim an action succeeded unless confirmed by response engine.
- No direct database credentials, arbitrary shell access, or unrestricted tool access for LLMs.
- No free-form AI-generated command execution.
- Require approval for consequential actions.

## 6. Integrations
Use official, version-appropriate docs. Do not guess Wazuh endpoints or payloads. Protect credentials. Use timeouts, bounded retries and rate limits. Preserve source identifiers. Make ingestion idempotent where possible.

## 7. Task workflow
1. Inspect relevant code and tests.
2. Summarise plan and assumptions.
3. Identify files to change.
4. Identify contract/schema impacts.
5. Implement smallest complete change.
6. Add unit/integration tests.
7. Run formatter, linter, type checks and tests available.
8. Review security and tenant isolation.
9. Update docs.
10. Report files changed, commands run, results and unresolved risks.

Never claim tests passed if not run.

## 8. Git
Use a feature branch and focused commits. No force-push, history rewrite, or discarding unrelated user changes. Do not merge to default branch unless human owner asks.

Suggested branches: `feat/auth-tenants`, `feat/event-ingestion`, `feat/wazuh-adapter`, `feat/detection-engine`, `feat/incident-management`, `feat/ai-investigation`, `feat/response-workflows`.

## 9. Task boundaries
Modify only files required. If a shared contract must change, explain why, list affected modules, propose the change, and request human approval for material changes.

## 10. Definition of done
Implementation exists; tests cover expected and failure cases; security implications reviewed; docs updated; no known secrets exposed; results accurately reported; human owner can review.
