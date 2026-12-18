# ADR-002: Browser Session Revocation, Cookies, CSRF, and Invitations

**Status:** Proposed / Security Primitives Ready (Sprint 1 Milestone 3A)  
**Scope:** `apps/api` authentication, session lifecycle, CSRF protection, and tenant invitations

## 1. Server-Verifiable Session Revocation

Clearing an HTTP-only cookie alone does not revoke a stateless JWT if the cookie value was captured or replayed before `exp`.

- **Session model (Milestone 3B)**:
  - Each login creates a persistent `user_sessions` row keyed by a unique session UUID (`jti`) with `user_id`, `expires_at`, `revoked_at`, and a non-plaintext CSRF/session digest.
  - The `sentinelx_session` cookie stores a signed HS256 JWT containing `sub` (`user_id`), `jti` (`session_id`), `csrf` (per-session nonce), `purpose="session"`, `iss="sentinelx"`, `aud="sentinelx-api"`, `iat`, and `exp`.
  - Every authenticated request validates the JWT signature/claims **and** verifies in PostgreSQL that `user_sessions.id == jti`, `revoked_at IS NULL`, `expires_at > now()`, and `users.is_active == True`.
  - `POST /api/v1/auth/logout` marks `revoked_at = now()` on the active session record and clears cookies.

## 2. Cookie & CSRF Behaviour

- **Cookies**:
  - `sentinelx_session`: `HttpOnly=True`, `SameSite=Lax` (configurable `"lax"` or `"strict"`), `Secure=True` in `staging`/`production` (fail closed if `COOKIE_SECURE=false` in staging/prod; `False` allowed only for localhost HTTP in `development`/`test`).
  - `sentinelx_csrf`: readable companion cookie (`HttpOnly=False`, matching `SameSite` and `Secure`) holding the session's bound CSRF nonce so the browser client can mirror it into `X-CSRF-Token`.
  - Authentication tokens must never be stored in `localStorage` or `sessionStorage`.
- **CSRF validation**:
  - All authenticated state-changing browser requests (`POST`, `PUT`, `PATCH`, `DELETE`, including `POST /api/v1/auth/logout`) must pass:
    1. `X-CSRF-Token` header matching the `csrf` claim inside the verified `sentinelx_session` JWT via constant-time `hmac.compare_digest`.
    2. `Origin` (or `Referer` fallback) parsed by `(scheme, hostname, effective_port)` and matched against configured `CORS_ORIGINS`.
  - **Fail-closed origin rules**:
    - `Origin` headers must carry no path (trailing `/` is rejected), no query/fragment, no userinfo, and must not be `"null"`.
    - If **both** `Origin` and `Referer` are missing on a state-changing browser request (`require_header=True`), validation fails closed and rejects the request.
    - `CORS_ORIGINS` is validated strictly at startup so invalid entries fail configuration load rather than silently weakening CSRF checks.

## 3. Argon2id Resource Bounds

- `hash_password`, `verify_password`, and `verify_dummy_password` share a `threading.BoundedSemaphore` (`ARGON2_MAX_CONCURRENCY`, default `4`, timeout `ARGON2_ACQUIRE_TIMEOUT_SECONDS`, default `2.0s`) to prevent concurrent login bursts from exhausting memory or CPU on an 8 GB host.

## 4. Single-Use, Bound Invitation Tokens

- Invitations use signed short-lived JWTs (`purpose="tenant_invite"`, default TTL 60 minutes) bound to exact `jti`, `membership_id`, `user_id`, and `tenant_id`.
- Acceptance verifies both the JWT claims and that the target `Membership` is still in `INVITED` status (with single-use tracking so replay is impossible).
- Production API responses must **not** expose raw invitation tokens in ordinary JSON responses; tokens are delivered via out-of-band/dev-only test helpers.
