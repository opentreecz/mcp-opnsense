"""Redact known credentials from structured API responses and config/command text."""

import re
from typing import Any

_SECRET_FIELDS = {
    "password", "passwd", "secret", "prv", "prv_payload", "privkey",
    "privatekey", "private_key", "psk", "otp_seed", "apikeys", "api_key",
    "api_secret", "user_apitoken", "auth-gen-token-secret", "key", "client_prv",
    "pre-shared-key", "shared_key", "tls", "authkey", "bindpw", "ldap_bindpw",
}
_SECRET_SUFFIXES = ("password", "secret", "-hash", "_hash", "token", "_psk")
_PUBLIC_FIELDS = {"pubkey", "publickey", "public_key", "public-key"}

REDACTED = "[REDACTED]"


def is_secret_field(name: str) -> bool:
    """True when a JSON key or XML tag name is known to carry credentials."""
    lowered = name.lower().lstrip("%")
    if lowered in _PUBLIC_FIELDS:
        return False
    return lowered in _SECRET_FIELDS or lowered.endswith(_SECRET_SUFFIXES)


def redact_credentials(value: Any) -> Any:
    """Return a copy with credential-bearing fields replaced; input is not mutated."""
    if isinstance(value, dict):
        return {
            key: REDACTED if is_secret_field(str(key)) else redact_credentials(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_credentials(item) for item in value]
    return value


_XML_ELEMENT = re.compile(r"<([A-Za-z_][\w.\-]*)(\s[^<>]*)?>(.*?)</\1>", re.DOTALL)
_KEY_BLOCK = re.compile(
    r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY|OpenVPN Static key V1)-----.*?-----END \1-----",
    re.DOTALL,
)


_B64_KEY = re.compile(r"^[A-Za-z0-9+/]{43}=$")
# `key = value` / `key: value` in strongSwan, WireGuard and similar config/CLI output.
_ASSIGNMENT = re.compile(
    r"(?im)^(\s*(?:secret|password|psk|private ?key|preshared ?key|presharedkey|privatekey"
    r"|auth-token-secret)\s*[=:]\s*)(?!\(hidden\)|\(none\))\S.*$"
)


def _redact_wg_dump_line(line: str) -> str:
    """`wg show dump` / `wg show preshared-keys`: tab-separated base64 key fields."""
    fields = line.split("\t")
    if len(fields) < 2 or not (_B64_KEY.match(fields[0]) and _B64_KEY.match(fields[1])):
        return line
    if len(fields) >= 3 and fields[2].isdigit():
        fields[0] = REDACTED  # interface line: private-key, public-key, listen-port, ...
    else:
        fields[1] = REDACTED  # peer line: public-key, preshared-key, endpoint, ...
    return "\t".join(fields)


def redact_text(text: str) -> str:
    """Redact credentials in config/command text.

    Covers PEM private keys, OpenVPN static keys, secret XML elements (config.xml),
    `secret = ...`/`PrivateKey = ...` assignments (strongSwan, WireGuard) and key
    fields in `wg show dump`. Pattern-based: unknown formats are not guaranteed.
    """
    text = _KEY_BLOCK.sub(lambda m: f"-----BEGIN {m.group(1)}-----{REDACTED}-----END {m.group(1)}-----", text)
    text = _ASSIGNMENT.sub(lambda m: m.group(1) + REDACTED, text)
    text = "\n".join(_redact_wg_dump_line(line) for line in text.split("\n"))

    def element(match: "re.Match[str]") -> str:
        tag, attrs, body = match.group(1), match.group(2) or "", match.group(3)
        if is_secret_field(tag) and body:
            return f"<{tag}{attrs}>{REDACTED}</{tag}>"
        if "<" in body:  # container: redact nested elements
            return f"<{tag}{attrs}>{_XML_ELEMENT.sub(element, body)}</{tag}>"
        return match.group(0)

    return _XML_ELEMENT.sub(element, text)
