"""Argon2id password hashing, policy validation, and timing-safe verification."""

from functools import lru_cache

from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

# Explicit Argon2id parameters aligned with OWASP recommendations and 8GB local dev budget.
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST_KIB = 65536
ARGON2_PARALLELISM = 4
ARGON2_HASH_LEN = 32
ARGON2_SALT_LEN = 16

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


def validate_password_policy(password: str) -> None:
    """Validate password length and reject null/control characters."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password must not exceed {MAX_PASSWORD_LENGTH} characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in password):
        raise ValueError("Password must not contain control characters")


def hash_password(password: str) -> str:
    """Hash a validated plaintext password using explicit Argon2id parameters."""
    validate_password_policy(password)
    return _PASSWORD_HASHER.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password against an Argon2id hash with bounded input length."""
    if not password or not password_hash or len(password) > MAX_PASSWORD_LENGTH:
        return False
    return _PASSWORD_HASHER.verify(password, password_hash)


@lru_cache(maxsize=1)
def _dummy_password_hash() -> str:
    """Generate a dummy Argon2id hash using the exact active hasher configuration."""
    return _PASSWORD_HASHER.hash("SentinelX-dummy-timing-check-only")


def verify_dummy_password(password: str) -> None:
    """Run Argon2id verification against a consistent dummy hash to resist user enumeration."""
    verify_password(password, _dummy_password_hash())
