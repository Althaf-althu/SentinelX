"""Redis-backed login rate limiting with HMAC-SHA256 keys and atomic Lua windows."""

import hashlib
import hmac
import ipaddress
import logging
import math
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Protocol

from redis import Redis
from redis.exceptions import RedisError
from starlette.requests import Request

if TYPE_CHECKING:
    from sentinelx_api.config import Settings

logger = logging.getLogger(__name__)

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

RATE_LIMIT_KEY_PURPOSE = b"sentinelx:rate_limit_key_v1"

_INCR_WITH_TTL_LUA = """
local current = redis.call('INCR', KEYS[1])
local window = tonumber(ARGV[1])
if current == 1 then
    redis.call('EXPIRE', KEYS[1], window)
    return {current, window}
end
local ttl = redis.call('TTL', KEYS[1])
if ttl < 0 then
    redis.call('EXPIRE', KEYS[1], window)
    ttl = window
end
return {current, ttl}
"""

_READ_WITH_TTL_LUA = """
local val = redis.call('GET', KEYS[1])
if not val then
    return {0, 0}
end
local ttl = redis.call('TTL', KEYS[1])
if ttl < 0 then
    ttl = 0
end
return {tonumber(val), ttl}
"""

_CHECK_AND_CLAIM_COOLDOWN_LUA = """
local current_pttl = redis.call('PTTL', KEYS[2])
if current_pttl > 0 then
    return {1, current_pttl}
end
local raw_count = redis.call('GET', KEYS[1])
if not raw_count then
    return {0, 0}
end
local acct_count = tonumber(raw_count)
local threshold = tonumber(ARGV[1])
if not acct_count or acct_count < threshold then
    return {0, 0}
end
local base_ms = tonumber(ARGV[2])
local max_ms = tonumber(ARGV[3])
local exponent = math.min(acct_count - threshold, 20)
local delay_ms = math.min(math.floor(base_ms * (2 ^ exponent) + 0.5), max_ms)
if delay_ms < 1 then
    delay_ms = 1
end
redis.call('SET', KEYS[2], ARGV[4], 'PX', delay_ms, 'NX')
return {0, delay_ms}
"""

_RECORD_ACCT_FAILURE_LUA = """
local acct_count = redis.call('INCR', KEYS[1])
local window = tonumber(ARGV[1])
if acct_count == 1 then
    redis.call('EXPIRE', KEYS[1], window)
else
    local ttl = redis.call('TTL', KEYS[1])
    if ttl < 0 then
        redis.call('EXPIRE', KEYS[1], window)
    end
end
local threshold = tonumber(ARGV[2])
if acct_count < threshold then
    return {acct_count, 0}
end
local base_ms = tonumber(ARGV[3])
local max_ms = tonumber(ARGV[4])
local exponent = math.min(acct_count - threshold, 20)
local delay_ms = math.min(math.floor(base_ms * (2 ^ exponent) + 0.5), max_ms)
if delay_ms < 1 then
    delay_ms = 1
end
local current_pttl = redis.call('PTTL', KEYS[2])
local target_ms = delay_ms
if current_pttl > target_ms then
    target_ms = current_pttl
end
redis.call('SET', KEYS[2], 'fail', 'PX', target_ms)
return {acct_count, target_ms}
"""

_CLEAR_SUCCESS_LIMITS_LUA = """
local ip_acct_deleted = redis.call('DEL', KEYS[1])
local claim_token = ARGV[1]
if claim_token == nil or claim_token == '' then
    return {ip_acct_deleted, 0}
end
local current_val = redis.call('GET', KEYS[2])
if current_val and current_val == claim_token then
    local cd_deleted = redis.call('DEL', KEYS[2])
    return {ip_acct_deleted, cd_deleted}
end
return {ip_acct_deleted, 0}
"""


class RateLimitRedisClient(Protocol):
    """Minimal typed Redis client interface required by LoginRateLimiter."""

    def eval(self, script: str, numkeys: int, *keys_and_args: Any) -> Any:
        """Execute an atomic Lua script."""

    def delete(self, *names: str) -> Any:
        """Delete one or more keys."""

    def close(self) -> None:
        """Close underlying network connections."""


class RateLimitExceededError(Exception):
    """Raised when an IP, IP+account, or account-cooldown rate limit is exceeded."""

    def __init__(self, *, scope: str, retry_after: int) -> None:
        super().__init__("Too many login attempts; please try again later")
        self.scope = scope
        self.retry_after = max(1, retry_after)


class RateLimitBackendUnavailableError(Exception):
    """Raised when Redis is unavailable and rate limiting is configured fail-closed."""


@dataclass(frozen=True, slots=True)
class RateLimitCheckResult:
    """Outcome of pre-authentication rate-limit and cooldown checks."""

    cooldown_armed_ms: int = 0
    cooldown_claim_token: str | None = None
    degraded: bool = False


def derive_rate_limit_hmac_key(
    auth_secret: str,
    *,
    purpose: bytes = RATE_LIMIT_KEY_PURPOSE,
) -> bytes:
    """Derive a dedicated HMAC subkey for rate-limit buckets via domain separation."""
    if not auth_secret:
        raise ValueError("auth_secret must not be empty")
    return hmac.new(auth_secret.encode("utf-8"), purpose, hashlib.sha256).digest()


def parse_trusted_proxy_networks(cidrs: Sequence[str]) -> tuple[IPNetwork, ...]:
    """Validate and parse IPv4/IPv6 CIDR strings, rejecting strict/wildcard mistakes."""
    networks: list[IPNetwork] = []
    for raw_cidr in cidrs:
        stripped = raw_cidr.strip()
        if not stripped:
            raise ValueError("TRUSTED_PROXY_CIDRS entries must not be empty")
        network = ipaddress.ip_network(stripped, strict=True)
        if network.prefixlen == 0:
            raise ValueError("Wildcard CIDR 0.0.0.0/0 or ::/0 is not permitted")
        networks.append(network)
    return tuple(networks)


@lru_cache(maxsize=64)
def cached_trusted_proxy_networks(cidrs: tuple[str, ...]) -> tuple[IPNetwork, ...]:
    """Return cached, immutable IPv4/IPv6 trusted proxy networks for a CIDR tuple."""
    return parse_trusted_proxy_networks(cidrs)


def _normalize_ip(raw_ip: str) -> IPAddress:
    ip_obj = ipaddress.ip_address(raw_ip.strip())
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _is_trusted_proxy(ip_obj: IPAddress, trusted_proxies: Sequence[IPNetwork]) -> bool:
    return any(ip_obj.version == net.version and ip_obj in net for net in trusted_proxies)


def extract_client_ip(
    request: Request,
    *,
    trusted_proxies: Sequence[IPNetwork] = (),
) -> str:
    """Extract client IP, trusting X-Forwarded-For only from configured proxy CIDRs.

    Parses forwarded chains right-to-left, skipping trusted proxy hops until the
    first untrusted valid client IP is reached. Any malformed value encountered
    along the trusted right-hand suffix forces fallback to the immediate peer IP.
    """
    peer_host = request.client.host if request.client is not None else None
    if not peer_host:
        return "unknown"
    try:
        peer_ip = _normalize_ip(peer_host)
    except ValueError:
        return "unknown"

    if not trusted_proxies or not _is_trusted_proxy(peer_ip, trusted_proxies):
        return str(peer_ip)

    xff_headers = request.headers.getlist("x-forwarded-for")
    if not xff_headers:
        return str(peer_ip)

    hops = [part.strip() for header in xff_headers for part in header.split(",")]
    if not hops or all(hop == "" for hop in hops):
        return str(peer_ip)

    for raw_hop in reversed(hops):
        if not raw_hop:
            return str(peer_ip)
        try:
            hop_ip = _normalize_ip(raw_hop)
        except ValueError:
            return str(peer_ip)
        if _is_trusted_proxy(hop_ip, trusted_proxies):
            continue
        return str(hop_ip)

    return str(peer_ip)


def normalize_rate_limit_account(raw_email: str) -> str | None:
    """Produce a bounded lowercase account key without rejecting malformed inputs."""
    if not isinstance(raw_email, str):
        return None
    normalized = raw_email.strip().lower()[:320]
    return normalized or None


class LoginRateLimiter:
    """Multi-worker non-blocking Redis login rate limiter with progressive cooldowns."""

    def __init__(
        self,
        *,
        redis_client: RateLimitRedisClient | None,
        hmac_secret: str,
        enabled: bool = True,
        window_seconds: int = 300,
        ip_max_attempts: int = 20,
        account_ip_max_failures: int = 5,
        account_window_seconds: int = 900,
        account_delay_threshold: int = 10,
        account_delay_base_seconds: float = 0.25,
        account_delay_max_seconds: float = 2.0,
        fail_closed: bool = False,
    ) -> None:
        self._redis = redis_client
        self._hmac_key = derive_rate_limit_hmac_key(hmac_secret)
        self._enabled = enabled
        self._window_seconds = window_seconds
        self._ip_max_attempts = ip_max_attempts
        self._account_ip_max_failures = account_ip_max_failures
        self._account_window_seconds = account_window_seconds
        self._account_delay_threshold = account_delay_threshold
        self._account_delay_base_ms = max(1, round(account_delay_base_seconds * 1000))
        self._account_delay_max_ms = max(
            self._account_delay_base_ms,
            round(account_delay_max_seconds * 1000),
        )
        self._fail_closed = fail_closed

    @classmethod
    def from_settings(
        cls,
        settings: "Settings",
        *,
        redis_client: RateLimitRedisClient | None = None,
    ) -> "LoginRateLimiter":
        """Build a LoginRateLimiter configured from typed Settings."""
        client: RateLimitRedisClient | None = redis_client
        if client is None and settings.rate_limit_enabled:
            client = Redis.from_url(
                settings.resolved_redis_url(),
                socket_timeout=settings.redis_socket_timeout_seconds,
                socket_connect_timeout=settings.redis_socket_timeout_seconds,
                decode_responses=True,
            )
        return cls(
            redis_client=client,
            hmac_secret=settings.resolved_auth_secret(),
            enabled=settings.rate_limit_enabled,
            window_seconds=settings.rate_limit_window_seconds,
            ip_max_attempts=settings.rate_limit_login_ip_max,
            account_ip_max_failures=settings.rate_limit_login_account_ip_max,
            account_window_seconds=settings.rate_limit_account_window_seconds,
            account_delay_threshold=settings.rate_limit_account_delay_threshold,
            account_delay_base_seconds=settings.rate_limit_account_delay_base_seconds,
            account_delay_max_seconds=settings.rate_limit_account_delay_max_seconds,
            fail_closed=bool(settings.rate_limit_fail_closed),
        )

    def close(self) -> None:
        """Close the Redis client connection pool if owned."""
        if self._redis is not None:
            try:
                self._redis.close()
            except (RedisError, OSError):
                pass

    def _derive_key(self, namespace: str, raw_identifier: str) -> str:
        digest = hmac.new(
            self._hmac_key,
            f"{namespace}:{raw_identifier}".encode(),
            hashlib.sha256,
        ).hexdigest()
        return f"sentinelx:rl:login:{namespace}:{digest}"

    @staticmethod
    def _parse_pair(raw_result: Any) -> tuple[int, int]:
        if isinstance(raw_result, (list, tuple)) and len(raw_result) >= 2:
            return int(raw_result[0]), int(raw_result[1])
        return 0, 0

    def _handle_redis_error(self, exc: Exception, *, enforce_fail_closed: bool) -> None:
        policy = "fail_closed" if (enforce_fail_closed and self._fail_closed) else "fail_open"
        logger.warning(
            "rate_limit.redis_unavailable policy=%s error_type=%s",
            policy,
            type(exc).__name__,
        )
        if enforce_fail_closed and self._fail_closed:
            raise RateLimitBackendUnavailableError("Authentication service unavailable") from None

    def check_login_attempt(
        self,
        *,
        client_ip: str,
        account_identifier: str | None,
    ) -> RateLimitCheckResult:
        """Enforce non-blocking IP, IP+account, and account-wide cooldown limits."""
        if not self._enabled or self._redis is None:
            return RateLimitCheckResult()

        ip_key = self._derive_key("ip", client_ip)
        try:
            ip_count, ip_ttl = self._parse_pair(
                self._redis.eval(_INCR_WITH_TTL_LUA, 1, ip_key, self._window_seconds)
            )
            if ip_count > self._ip_max_attempts:
                raise RateLimitExceededError(scope="ip", retry_after=ip_ttl)

            if account_identifier is not None:
                ip_acct_key = self._derive_key("ip_acct", f"{client_ip}:{account_identifier}")
                ip_acct_count, ip_acct_ttl = self._parse_pair(
                    self._redis.eval(_READ_WITH_TTL_LUA, 1, ip_acct_key)
                )
                if ip_acct_count >= self._account_ip_max_failures:
                    raise RateLimitExceededError(scope="ip_account", retry_after=ip_acct_ttl)

                acct_key = self._derive_key("acct", account_identifier)
                acct_cd_key = self._derive_key("acct_cd", account_identifier)
                claim_token = secrets.token_hex(16)
                blocked, pttl_or_delay_ms = self._parse_pair(
                    self._redis.eval(
                        _CHECK_AND_CLAIM_COOLDOWN_LUA,
                        2,
                        acct_key,
                        acct_cd_key,
                        self._account_delay_threshold,
                        self._account_delay_base_ms,
                        self._account_delay_max_ms,
                        claim_token,
                    )
                )
                if blocked:
                    retry_after = max(1, math.ceil(pttl_or_delay_ms / 1000))
                    raise RateLimitExceededError(
                        scope="account_cooldown",
                        retry_after=retry_after,
                    )
                if pttl_or_delay_ms > 0:
                    return RateLimitCheckResult(
                        cooldown_armed_ms=pttl_or_delay_ms,
                        cooldown_claim_token=claim_token,
                    )
        except (RedisError, OSError) as exc:
            self._handle_redis_error(exc, enforce_fail_closed=True)
            return RateLimitCheckResult(degraded=True)

        return RateLimitCheckResult()

    def record_failed_attempt(
        self,
        *,
        client_ip: str,
        account_identifier: str | None,
    ) -> None:
        """Atomically record failure counters and arm progressive account cooldown."""
        if not self._enabled or self._redis is None or account_identifier is None:
            return

        ip_acct_key = self._derive_key("ip_acct", f"{client_ip}:{account_identifier}")
        acct_key = self._derive_key("acct", account_identifier)
        acct_cd_key = self._derive_key("acct_cd", account_identifier)
        try:
            self._redis.eval(_INCR_WITH_TTL_LUA, 1, ip_acct_key, self._window_seconds)
            self._redis.eval(
                _RECORD_ACCT_FAILURE_LUA,
                2,
                acct_key,
                acct_cd_key,
                self._account_window_seconds,
                self._account_delay_threshold,
                self._account_delay_base_ms,
                self._account_delay_max_ms,
            )
        except (RedisError, OSError) as exc:
            self._handle_redis_error(exc, enforce_fail_closed=True)

    def record_success(
        self,
        *,
        client_ip: str,
        account_identifier: str | None,
        cooldown_claim_token: str | None = None,
    ) -> None:
        """Reset caller's IP+account failure counter and own cooldown lease atomically.

        Retains acct_key until its configured expiry and deletes acct_cd_key only
        when it still holds this attempt's claim token, preventing removal of a
        newer cooldown created by a concurrent failed login.
        """
        if not self._enabled or self._redis is None or account_identifier is None:
            return

        ip_acct_key = self._derive_key("ip_acct", f"{client_ip}:{account_identifier}")
        acct_cd_key = self._derive_key("acct_cd", account_identifier)
        try:
            self._redis.eval(
                _CLEAR_SUCCESS_LIMITS_LUA,
                2,
                ip_acct_key,
                acct_cd_key,
                cooldown_claim_token or "",
            )
        except (RedisError, OSError) as exc:
            self._handle_redis_error(exc, enforce_fail_closed=False)
