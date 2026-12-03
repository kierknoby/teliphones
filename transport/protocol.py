"""Strict, versioned transport protocol primitives. No WireGuard private keys."""
from __future__ import annotations

import base64
import json
import re
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROTOCOL = "teliphones-rendezvous/1"
DOMAIN = b"TELIPHONES-RENDEZVOUS/1\x00"
MAX_CONTROL_BYTES = 8192
MAX_DATAGRAM_BYTES = 2048
MAX_GRANT_SECONDS = 60
MODES = ("direct", "relay")


class ProtocolError(ValueError):
    """A deliberately non-sensitive protocol error."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError("duplicate JSON field")
        result[key] = value
    return result


def _invalid_constant(_value: str) -> None:
    raise ProtocolError("non-finite JSON number")


def parse_object(raw: str | bytes, limit: int = MAX_CONTROL_BYTES) -> dict:
    try:
        if isinstance(raw, bytes):
            if len(raw) > limit:
                raise ProtocolError("message too large")
            raw = raw.decode("utf-8", errors="strict")
        elif not isinstance(raw, str) or len(raw.encode("utf-8")) > limit:
            raise ProtocolError("message too large")
        obj = json.loads(raw, object_pairs_hook=_unique_object,
                         parse_constant=_invalid_constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ProtocolError("invalid JSON") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("expected JSON object")
    return obj


def b64_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def b64_decode(value: object, size: int) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ProtocolError("invalid encoding")
    if len(value) != (size * 8 + 5) // 6:
        raise ProtocolError("invalid encoding length")
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4),
                               altchars=b"-_", validate=True)
    except ValueError as exc:
        raise ProtocolError("invalid encoding") from exc
    if len(raw) != size or b64_encode(raw) != value:
        raise ProtocolError("non-canonical encoding")
    return raw


def identity(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", value):
        raise ProtocolError("invalid identity")
    return value


def random_id(value: object) -> str:
    b64_decode(value, 16)
    return value  # type: ignore[return-value]


def public_key(value: object) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(b64_decode(value, 32))


def integer(value: object, minimum: int = 0,
            maximum: int = (1 << 53) - 1) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ProtocolError("invalid integer")
    return value


def modes(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or any(not isinstance(x, str) for x in value):
        raise ProtocolError("invalid transport modes")
    result = tuple(value)
    if result not in (("direct",), ("relay",), MODES):
        raise ProtocolError("invalid or non-canonical transport modes")
    return result


def exact(obj: dict, fields: set[str]) -> None:
    if set(obj) != fields:
        raise ProtocolError("unexpected or missing fields")


def signed_bytes(obj: dict) -> bytes:
    """Canonical ASCII JSON, sorted keys, no spaces, signature excluded."""
    return DOMAIN + json.dumps(
        {k: v for k, v in obj.items() if k != "signature"},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def verify(obj: dict, key: Ed25519PublicKey) -> None:
    try:
        key.verify(b64_decode(obj.get("signature"), 64), signed_bytes(obj))
    except (InvalidSignature, ValueError, TypeError, RecursionError) as exc:
        raise ProtocolError("signature verification failed") from exc


def common(obj: dict, provider: str, kind: str) -> None:
    if (obj.get("protocol") != PROTOCOL or obj.get("provider_id") != provider
            or obj.get("type") != kind):
        raise ProtocolError("protocol, provider or message mismatch")


AUTH_PBX = {"protocol", "type", "provider_id", "role", "pbx_id",
            "challenge", "issued_at", "signature"}
AUTH_WORKSTATION = AUTH_PBX | {"binding_id", "attempt_id", "workstation_key", "modes", "generation"}
GRANT = {"protocol", "type", "provider_id", "pbx_id", "binding_id",
         "attempt_id", "workstation_key", "request_challenge", "generation",
         "modes", "issued_at", "expires_at", "signature"}
DATA_AUTH = {"protocol", "type", "provider_id", "role", "pbx_id",
             "binding_id", "attempt_id", "generation", "challenge",
             "issued_at", "signature"}
DISCOVER = (DATA_AUTH - {"challenge"}) | {"nonce"}

# Short routing registrations are not management or transport-session grants.
MAX_BINDING_SECONDS = 300
BINDING = {"protocol", "type", "provider_id", "pbx_id", "binding_id",
           "workstation_key", "generation", "modes", "issued_at", "expires_at",
           "challenge", "signature"}
UNBIND = {"protocol", "type", "provider_id", "pbx_id", "binding_id",
          "generation", "issued_at", "challenge", "signature"}
