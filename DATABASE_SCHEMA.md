# SentinelX — Database Schema

**Version:** 1.0 | **Database:** PostgreSQL | **Status:** Initial logical model

## 1. Principles
- UUID primary keys.
- UTC timestamps.
- `tenant_id` on tenant-owned records.
- Server-side tenant authorisation plus PostgreSQL RLS as defence in depth.
- Migrations for all schema changes.
- Source evidence traceability.
- No plaintext secrets or passwords.

## 2. Relationships
```text
tenants
  |-- memberships -- users
  |-- assets
  |-- integrations
  |-- security_events
  |      |-- alerts
  |             |-- incident_events -- incidents
  |                                  |-- investigations
  |                                  |-- incident_notes
  |-- detection_rules
  |-- response_playbooks
  |       |-- response_executions
  |-- audit_logs
```

## 3. Tables

### tenants
`id UUID PK`, `name`, `slug UNIQUE`, `status`, `created_at`, `updated_at`.

### users
`id UUID PK`, `email UNIQUE`, `password_hash` or external identity reference, `display_name`, `is_active`, timestamps. Never store plaintext passwords.

### memberships
`id UUID PK`, `tenant_id FK`, `user_id FK`, `role`, `status`, `created_at`; unique `(tenant_id,user_id)`. Initial roles: tenant_admin, analyst, responder, viewer. Platform admin is separate.

### assets
`id UUID PK`, `tenant_id`, `external_asset_id`, `hostname`, `asset_type`, `environment`, `status`, `last_seen_at`, timestamps. Design uniqueness around tenant and source identity.

### integrations
`id UUID PK`, `tenant_id`, `integration_type`, `display_name`, `status`, `configuration JSONB`, `secret_reference`, `last_success_at`, timestamps. Never store raw credentials in configuration.

### security_events
`id UUID PK`, `tenant_id`, `source`, `source_event_id`, `schema_version`, `event_type`, `event_time`, `ingested_at`, `severity`, `hostname`, `username`, `source_ip`, `rule_reference`, `description`, `normalised_payload JSONB`, `raw_event_reference`, `deduplication_key`. Index tenant, time, type and entity fields. Use tenant-scoped deduplication.

Avoid unbounded raw payloads; apply retention controls and source references.

### detection_rules
`id UUID PK`, nullable `tenant_id` for platform rules, `rule_key`, `name`, `version`, `description`, `severity`, `enabled`, `rule_content JSONB`, timestamps.

### alerts
`id UUID PK`, `tenant_id`, nullable `detection_rule_id`, nullable `primary_event_id`, `title`, `description`, `severity`, `status`, `match_reason JSONB`, `detected_at`, `created_at`.

### incidents
`id UUID PK`, `tenant_id`, `incident_number`, `title`, `summary`, `severity`, `status`, `priority`, nullable `assigned_to`, `opened_at`, nullable `resolved_at`, nullable `closed_at`, timestamps. Initial statuses: open, investigating, resolved, closed.

### incident_events
`id UUID PK`, `tenant_id`, `incident_id`, `event_id`, `relationship_type`, `added_at`; unique `(incident_id,event_id)`.

### incident_notes
`id UUID PK`, `tenant_id`, `incident_id`, `author_user_id`, `body`, `created_at`.

### investigations
`id UUID PK`, `tenant_id`, `incident_id`, `provider`, `model`, `status`, `input_evidence_ids JSONB`, `result JSONB`, `error_summary`, `created_by`, `created_at`, `completed_at`. Store only necessary model input/output; redact and apply retention.

### response_playbooks
`id UUID PK`, nullable `tenant_id` for platform templates, `name`, `description`, `version`, `definition JSONB`, `requires_approval`, `enabled`, timestamps. Definitions use typed allow-listed actions, not arbitrary shell strings.

### response_executions
`id UUID PK`, `tenant_id`, `playbook_id`, nullable `incident_id`, `requested_by`, nullable `approved_by`, `status`, `dry_run`, `input_summary JSONB`, `result_summary JSONB`, `requested_at`, `completed_at`.

### audit_logs
`id UUID PK`, nullable `tenant_id` for platform-level events, nullable `actor_user_id`, `action`, `resource_type`, `resource_id`, `outcome`, `metadata JSONB`, `created_at`. Application roles should not update/delete audit records. Exclude secrets.

## 4. Initial indexes
- `memberships(user_id, tenant_id)`
- `assets(tenant_id, hostname)`
- `integrations(tenant_id, integration_type)`
- `security_events(tenant_id, event_time DESC)`
- `security_events(tenant_id, event_type, event_time DESC)`
- `alerts(tenant_id, status, detected_at DESC)`
- `incidents(tenant_id, status, opened_at DESC)`
- `incident_events(tenant_id, incident_id)`
- `investigations(tenant_id, incident_id, created_at DESC)`
- `audit_logs(tenant_id, created_at DESC)`

Validate with query plans as data grows.

## 5. Isolation
Resolve tenant from authenticated principal. Scope repository methods. Use composite foreign keys where useful. Add RLS only with safe connection/session context and non-bypass application roles. Test cross-tenant reads, updates, deletes and indirect relationships.

## 6. Migrations and retention
Use Alembic. Test migrations. Document backup/restore. Define configurable event and audit retention. Apply legal and contractual deletion requirements. Do not claim immutable storage unless actually implemented.
