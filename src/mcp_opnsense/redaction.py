"""Redact known credential fields from structured API responses."""

from typing import Any

_SECRET_FIELDS = {
    "password", "passwd", "secret", "prv", "prv_payload", "privkey",
    "privatekey", "private_key", "psk", "otp_seed", "apikeys", "api_key",
    "api_secret", "user_apitoken", "auth-gen-token-secret", "key", "client_prv",
}


def redact_credentials(value: Any) -> Any:
    """Return a copy; field-name filtering does not sanitize arbitrary text."""
    if isinstance(value, dict):
        return {
            key: (
                "[REDACTED]"
                if key.lower().lstrip("%") in _SECRET_FIELDS
                else redact_credentials(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_credentials(item) for item in value]
    return value
