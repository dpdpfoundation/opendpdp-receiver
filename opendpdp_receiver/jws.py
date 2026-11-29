"""OpenDPDP signing helpers (vendored copy of opendpdp-sdk-python opendpdp/jws.py; keep in sync).

Detached JWS (RFC 7515, Appendix F) over OpenDPDP canonical JSON.

Canonical JSON (OpenDPDP v0.1): object keys sorted, no insignificant
whitespace, UTF-8, no floats (use integers or strings). For ASCII keys and
integer-only numbers this matches RFC 8785 (JCS).

Supported algorithms: EdDSA (Ed25519, recommended) and ES256 (P-256).
Keys are JWKs (RFC 7517 / RFC 8037).
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

__all__ = [
    "SignatureError",
    "b64u",
    "b64u_decode",
    "canonicalize",
    "sha256_hex",
    "generate_jwk",
    "public_jwk",
    "sign_detached",
    "verify_detached",
    "find_key",
]


class SignatureError(Exception):
    """Raised when a signature is missing, malformed or does not verify."""


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _check(value: Any) -> None:
    if isinstance(value, float):
        raise ValueError("floats are not allowed in signed OpenDPDP bodies; use integers or strings")
    if isinstance(value, Mapping):
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("object keys must be strings")
            _check(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _check(v)


def canonicalize(obj: Any) -> bytes:
    """Return OpenDPDP canonical JSON bytes for obj."""
    _check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _int_to_b64u(n: int, length: int) -> str:
    return b64u(n.to_bytes(length, "big"))


def generate_jwk(kid: str, alg: str = "EdDSA") -> dict:
    """Generate a new private JWK. Never commit the result."""
    if alg == "EdDSA":
        key = ed25519.Ed25519PrivateKey.generate()
        from cryptography.hazmat.primitives import serialization as s

        d = key.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())
        x = key.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
        return {"kty": "OKP", "crv": "Ed25519", "x": b64u(x), "d": b64u(d), "kid": kid, "alg": "EdDSA", "use": "sig"}
    if alg == "ES256":
        key = ec.generate_private_key(ec.SECP256R1())
        nums = key.private_numbers()
        return {
            "kty": "EC",
            "crv": "P-256",
            "x": _int_to_b64u(nums.public_numbers.x, 32),
            "y": _int_to_b64u(nums.public_numbers.y, 32),
            "d": _int_to_b64u(nums.private_value, 32),
            "kid": kid,
            "alg": "ES256",
            "use": "sig",
        }
    raise ValueError(f"unsupported alg {alg}")


def public_jwk(jwk: Mapping[str, Any]) -> dict:
    return {k: v for k, v in jwk.items() if k != "d"}


def _alg_for(jwk: Mapping[str, Any]) -> str:
    if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
        return "EdDSA"
    if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
        return "ES256"
    raise ValueError("unsupported key type; use OKP/Ed25519 or EC/P-256")


def _private_key(jwk: Mapping[str, Any]):
    alg = _alg_for(jwk)
    if "d" not in jwk:
        raise ValueError("private JWK required for signing")
    if alg == "EdDSA":
        return alg, ed25519.Ed25519PrivateKey.from_private_bytes(b64u_decode(jwk["d"]))
    d = int.from_bytes(b64u_decode(jwk["d"]), "big")
    return alg, ec.derive_private_key(d, ec.SECP256R1())


def _public_key(jwk: Mapping[str, Any]):
    alg = _alg_for(jwk)
    if alg == "EdDSA":
        return alg, ed25519.Ed25519PublicKey.from_public_bytes(b64u_decode(jwk["x"]))
    x = int.from_bytes(b64u_decode(jwk["x"]), "big")
    y = int.from_bytes(b64u_decode(jwk["y"]), "big")
    return alg, ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def sign_detached(payload: Any, private_jwk: Mapping[str, Any]) -> str:
    """Sign payload (a JSON-compatible object) and return '<protected>..<signature>'."""
    alg, key = _private_key(private_jwk)
    header = {"alg": alg, "kid": private_jwk.get("kid", "")}
    protected = b64u(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    signing_input = (protected + "." + b64u(canonicalize(payload))).encode("ascii")
    if alg == "EdDSA":
        sig = key.sign(signing_input)
    else:
        der = key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{protected}..{b64u(sig)}"


def find_key(jwks: Mapping[str, Any] | Iterable[Mapping[str, Any]], kid: str) -> Mapping[str, Any]:
    keys = jwks.get("keys", []) if isinstance(jwks, Mapping) else list(jwks)
    for k in keys:
        if k.get("kid") == kid:
            return k
    raise SignatureError(f"no key with kid {kid!r}")


def verify_detached(jws: str | None, payload: Any, jwks: Mapping[str, Any] | Iterable[Mapping[str, Any]]) -> dict:
    """Verify a detached JWS against payload using a JWKS. Returns the protected header."""
    if not jws:
        raise SignatureError("missing signature")
    parts = jws.split(".")
    if len(parts) != 3 or parts[1] != "":
        raise SignatureError("signature must be a detached JWS '<protected>..<signature>'")
    try:
        header = json.loads(b64u_decode(parts[0]))
    except Exception as exc:  # noqa: BLE001
        raise SignatureError("malformed protected header") from exc
    jwk = find_key(jwks, header.get("kid", ""))
    alg, key = _public_key(jwk)
    if header.get("alg") != alg:
        raise SignatureError("alg does not match key")
    signing_input = (parts[0] + "." + b64u(canonicalize(payload))).encode("ascii")
    sig = b64u_decode(parts[2])
    try:
        if alg == "EdDSA":
            key.verify(sig, signing_input)
        else:
            if len(sig) != 64:
                raise SignatureError("bad ES256 signature length")
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            key.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise SignatureError("signature does not verify") from exc
    return header
