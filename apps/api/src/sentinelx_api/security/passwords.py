"""Argon2id password hashing, policy validation, bounded concurrency, and verification."""

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache

from pwdlib import PasswordHash
from pwdlib.exceptions import PwdlibError
from pwdlib.hashers.argon2 import Argon2Hasher

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

# Explicit Argon2id parameters aligned with OWASP recommendations and 8GB local dev budget.
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST_KIB = 65536
ARGON2_PARALLELISM = 4
ARGON2_HASH_LEN = 32
ARGON2_SALT_LEN = 16

DEFAULT_ARGON2_MAX_CONCURRENCY = 4
DEFAULT_ARGON2_ACQUIRE_TIMEOUT_SECONDS = 2.0

_PASSWORD_HASHER = PasswordHash(
    (
        Argon2Hasher(
            time_cost=ARGON2_TIME_COST,
            memory_cost=ARGON2_MEMORY_COST_KIB,
            parallelism=ARGON2_PARALLELISM,
            hash_len=ARGON2_HASH_LEN,
            salt_len=ARGON2_SALT_LEN,
        ),
    )
)


class PasswordHashingBusyError(RuntimeError):
    """Raised when Argon2id concurrency slots are saturated past the acquisition timeout."""


class _ConcurrencyLimiter:
    """Thread-safe bounded semaphore holder for Argon2id CPU/memory protection."""

    def __init__(self, max_concurrency: int, timeout_seconds: float) -> None:
        self._lock = threading.Lock()
        self._semaphore = threading.BoundedSemaphore(max_concurrency)
        self._timeout_seconds = timeout_seconds

    def configure(self, *, max_concurrency: int, timeout_seconds: float) -> None:
        """Replace concurrency limit and acquisition timeout."""
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be at least 1")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        with self._lock:
            self._semaphore = threading.BoundedSemaphore(max_concurrency)
            self._timeout_seconds = timeout_seconds

    @contextmanager
    def acquire(self, timeout_seconds: float | None = None) -> Iterator[None]:
        """Acquire a bounded Argon2id slot or fail fast after timeout."""
        with self._lock:
            semaphore = self._semaphore
            resolved_timeout = self._timeout_seconds if timeout_seconds is None else timeout_seconds
        if resolved_timeout <= 0:
            raise ValueError("timeout_seconds must be positive")

        if not semaphore.acquire(timeout=resolved_timeout):
            raise PasswordHashingBusyError("Password hashing capacity saturated; retry shortly")
        try:
            yield
        finally:
            semaphore.release()


_LIMITER = _ConcurrencyLimiter(
    max_concurrency=DEFAULT_ARGON2_MAX_CONCURRENCY,
    timeout_seconds=DEFAULT_ARGON2_ACQUIRE_TIMEOUT_SECONDS,
)


def configure_password_concurrency(
    *,
    max_concurrency: int = DEFAULT_ARGON2_MAX_CONCURRENCY,
    acquire_timeout_seconds: float = DEFAULT_ARGON2_ACQUIRE_TIMEOUT_SECONDS,
) -> None:
    """Configure bounded concurrency for Argon2id hashing and verification."""
    _LIMITER.configure(max_concurrency=max_concurrency, timeout_seconds=acquire_timeout_seconds)


def validate_password_policy(password: str) -> None:
    """Validate password length and reject null/control characters."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password must not exceed {MAX_PASSWORD_LENGTH} characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in password):
        raise ValueError("Password must not contain control characters")


def hash_password(password: str, *, acquire_timeout_seconds: float | None = None) -> str:
    """Hash a validated plaintext password using bounded Argon2id concurrency."""
    validate_password_policy(password)
    with _LIMITER.acquire(timeout_seconds=acquire_timeout_seconds):
        return _PASSWORD_HASHER.hash(password)


def verify_password(
    password: str,
    password_hash: str,
    *,
    acquire_timeout_seconds: float | None = None,
) -> bool:
    """Verify a password against an Argon2id hash safely with bounded concurrency."""
    if not password or not password_hash or len(password) > MAX_PASSWORD_LENGTH:
        return False
    with _LIMITER.acquire(timeout_seconds=acquire_timeout_seconds):
        try:
            return _PASSWORD_HASHER.verify(password, password_hash)
        except (PwdlibError, ValueError, TypeError):
            return False


@lru_cache(maxsize=1)
def _dummy_password_hash() -> str:
    """Generate a dummy Argon2id hash using the exact active hasher configuration."""
    with _LIMITER.acquire():
        return _PASSWORD_HASHER.hash("SentinelX-dummy-timing-check-only")


def verify_dummy_password(
    password: str,
    *,
    acquire_timeout_seconds: float | None = None,
) -> None:
    """Run Argon2id verification against a consistent dummy hash to resist user enumeration."""
    dummy_hash = _dummy_password_hash()
    verify_password(password, dummy_hash, acquire_timeout_seconds=acquire_timeout_seconds)
