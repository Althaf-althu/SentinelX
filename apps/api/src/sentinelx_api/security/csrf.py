"""CSRF token and parsed Origin/Referer validation helpers."""

import hmac
from collections.abc import Sequence
from urllib.parse import urlsplit

_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}


def _parse_origin_tuple(raw_url: str, *, allow_path: bool) -> tuple[str, str, int] | None:
    """Parse an Origin or Referer URL into (scheme, hostname, effective_port)."""
    value = raw_url.strip()
    if not value or value.lower() == "null":
        return None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None

    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if not parsed.hostname:
        return None
    if not allow_path and (parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        return None

    try:
        port = parsed.port if parsed.port is not None else _DEFAULT_PORTS[scheme]
    except ValueError:
        return None

    return (scheme, parsed.hostname.lower(), port)


def validate_csrf_token(header_token: str | None, session_csrf_token: str) -> bool:
    """Verify the request X-CSRF-Token matches the session-bound CSRF nonce."""
    if not header_token or not session_csrf_token:
        return False
    return hmac.compare_digest(header_token.strip(), session_csrf_token)


def validate_origin_or_referer(
    *,
    origin: str | None,
    referer: str | None,
    allowed_origins: Sequence[str],
    require_header: bool = True,
) -> bool:
    """Validate Origin (or Referer fallback) against allowed origins by scheme, host, and port."""
    normalized_allowed = {
        parsed
        for item in allowed_origins
        if (parsed := _parse_origin_tuple(item, allow_path=False)) is not None
    }
    if not normalized_allowed:
        return False

    if origin is not None:
        parsed_origin = _parse_origin_tuple(origin, allow_path=False)
        return parsed_origin in normalized_allowed if parsed_origin is not None else False

    if referer is not None:
        parsed_referer = _parse_origin_tuple(referer, allow_path=True)
        return parsed_referer in normalized_allowed if parsed_referer is not None else False

    return not require_header
