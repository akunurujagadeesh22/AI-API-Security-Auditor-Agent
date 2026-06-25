"""Safety guardrails ensuring only non-destructive validation requests."""

from __future__ import annotations

import re
from urllib.parse import urlparse

# HTTP methods considered safe for passive/read-only probing
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Methods allowed only with explicit safe experiment types
CONDITIONALLY_SAFE_METHODS = frozenset({"POST", "PUT", "PATCH"})

# Never allow these methods during automated scanning
BLOCKED_METHODS = frozenset({"DELETE", "CONNECT", "TRACE"})

# URL path segments that suggest destructive or admin operations
DANGEROUS_PATH_PATTERNS = re.compile(
    r"(/delete|/remove|/destroy|/drop|/purge|/admin|/shutdown|/reset|/wipe)",
    re.IGNORECASE,
)

# Payload patterns that could be harmful
DANGEROUS_BODY_PATTERNS = re.compile(
    r"(DROP\s+TABLE|DELETE\s+FROM|rm\s+-rf|<script|javascript:|eval\()",
    re.IGNORECASE,
)


def is_safe_url(url: str) -> tuple[bool, str]:
    """Validate that a target URL is acceptable for scanning."""
    try:
        parsed = urlparse(url)
    except Exception:
        return False, "Invalid URL format"

    if parsed.scheme not in ("http", "https"):
        return False, f"Unsupported scheme: {parsed.scheme}"

    if not parsed.netloc:
        return False, "URL must include a hostname"

    if DANGEROUS_PATH_PATTERNS.search(parsed.path or ""):
        return False, f"Path appears destructive: {parsed.path}"

    return True, "OK"


def is_safe_method(method: str, experiment_type: str = "") -> tuple[bool, str]:
    """Check whether an HTTP method is permitted for the given experiment."""
    method = method.upper()

    if method in BLOCKED_METHODS:
        return False, f"Method {method} is blocked for safety"

    if method in SAFE_METHODS:
        return True, "OK"

    if method in CONDITIONALLY_SAFE_METHODS:
        allowed_types = {
            "malformed_json",
            "invalid_parameters",
            "error_message_inspection",
            "no_authentication",
        }
        if experiment_type in allowed_types:
            return True, "OK"
        return False, f"Method {method} only allowed for safe experiment types"

    return False, f"Unknown or disallowed method: {method}"


def is_safe_body(body: str | None) -> tuple[bool, str]:
    """Ensure request body does not contain obviously malicious content."""
    if not body:
        return True, "OK"

    if DANGEROUS_BODY_PATTERNS.search(body):
        return False, "Body contains potentially dangerous patterns"

    if len(body) > 10_000:
        return False, "Request body exceeds maximum safe size"

    return True, "OK"


def sanitize_path_parameter(value: str) -> str:
    """Return a safe substitute for path parameter fuzzing (IDOR tests)."""
    # Use obviously invalid but non-destructive test values
    if value.isdigit():
        return "999999999"
    if re.match(r"^[0-9a-f-]{36}$", value, re.IGNORECASE):
        return "00000000-0000-0000-0000-000000000000"
    return "security-audit-test-id"


def validate_experiment(
    method: str,
    url: str,
    body: str | None = None,
    experiment_type: str = "",
) -> tuple[bool, str]:
    """Full safety validation before executing an experiment."""
    for check, args in (
        (is_safe_url, (url,)),
        (is_safe_method, (method, experiment_type)),
        (is_safe_body, (body,)),
    ):
        ok, reason = check(*args)
        if not ok:
            return False, reason
    return True, "OK"
