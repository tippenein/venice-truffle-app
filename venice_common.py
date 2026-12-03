"""Shared Venice API constants and helpers for the Truffle app.

Kept stdlib-only. Model IDs, prices and rate limits are read from the API at
runtime, never hardcoded here (Venice adds and retires models frequently).
"""

from __future__ import annotations

import os
from typing import Any, Optional

BASE_URL = "https://api.venice.ai/api/v1"
API_KEY_ENV = "VENICE_API_KEY"

# Default image model, checked against the live list on 2026-12-01.
# Overridable at call time; the live list is the source of truth for models and prices.
DEFAULT_IMAGE_MODEL = "z-image-turbo"

# Venice returns inline media as base64. These are the documented ceilings;
# anything larger is written to disk and returned as a path.
BASE64_CEILINGS = {
    "image": 32 * 1024 * 1024,
    "video": 25 * 1024 * 1024,
    "audio": 32 * 1024 * 1024,
}

# Statuses that are an auth problem (AppAuthError) rather than a soft failure.
AUTH_STATUSES = frozenset({401, 403})

# Balance / spend-limit failures that must surface as err(), not auth.
SPEND_CODES = frozenset(
    {
        "API_KEY_USD_SPEND_LIMIT_EXCEEDED",
        "API_KEY_DIEM_SPEND_LIMIT_EXCEEDED",
        "INSUFFICIENT_BALANCE",
    }
)

RETRYABLE_STATUSES = frozenset({408, 425, 429, 500, 502, 503, 504})

# TEE endpoints. /tee/attestation is reachable without a key; /tee/signature
# is not. Nonce is 32 bytes, hex-encoded.
ATTESTATION_PATH = "/tee/attestation"
SIGNATURE_PATH = "/tee/signature"
NONCE_HEX_CHARS = 64

# The attestation report uses these names; `signing_key` and `verified` are
# what the docs describe, but the live report returns `signing_public_key` and
# `request_nonce`. Read either, never assume one.
ATTESTATION_KEY_FIELDS = ("signing_public_key", "signing_key")
ATTESTATION_NONCE_FIELDS = ("request_nonce", "nonce")


def read_api_key(env_var: str = API_KEY_ENV) -> str:
    """Read the key from the environment the connection runtime provides."""
    key = (os.environ.get(env_var) or "").strip()
    if not key:
        raise RuntimeError(f"{env_var} is not set")
    return key


def mask_key(key: str) -> str:
    """Show enough of the key to identify it without exposing the secret."""
    if len(key) <= 8:
        return key[:2] + "***"
    return f"{key[:4]}***{key[-4:]}"


def parse_retry_after_seconds(response: Any) -> Optional[int]:
    """Coerce a retry-after header to seconds, if present and numeric."""
    headers = getattr(response, "headers", {}) or {}
    value = headers.get("retry-after") or headers.get("Retry-After")
    if value is None:
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def header_value(response: Any, name: str) -> Optional[str]:
    headers = getattr(response, "headers", {}) or {}
    return headers.get(name) or headers.get(name.lower())


def balance_from_headers(response: Any) -> dict[str, str]:
    """Balance and rate-limit headers Venice returns on inference responses.

    Not returned on GET /models, 400 or 402, so absence is normal.
    """
    out: dict[str, str] = {}
    for name in (
        "x-venice-balance-usd",
        "x-venice-balance-diem",
        "x-ratelimit-limit-requests",
        "x-ratelimit-remaining-requests",
        "x-ratelimit-reset-requests",
        "x-ratelimit-limit-tokens",
        "x-ratelimit-remaining-tokens",
        "x-ratelimit-reset-tokens",
    ):
        value = header_value(response, name)
        if value:
            out[name] = str(value)
    return out


def error_code_from_payload(payload: Any) -> str:
    """Pull the Venice error code out of a JSON error body, defensively."""
    if not isinstance(payload, dict):
        return ""
    code = payload.get("error")
    if isinstance(code, dict):
        return str(code.get("code") or code.get("type") or "")
    if isinstance(code, str):
        return code
    details = payload.get("details")
    if isinstance(details, dict):
        return str(details.get("code") or "")
    return ""


def is_retryable(status_code: Optional[int], error_code: str) -> bool:
    """True when the caller should retry. Transport failures count: a socket
    timeout is the canonical retryable failure and carries no status code."""
    if status_code is not None and status_code in RETRYABLE_STATUSES:
        return True
    lowered = error_code.lower()
    return any(token in lowered for token in
               ("rate limit", "too many requests", "timeout", "transport"))