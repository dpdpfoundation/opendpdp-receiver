"""Configuration from environment variables. See README for the full list."""
from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

from . import jws

log = logging.getLogger("opendpdp.receiver")
PKG = Path(__file__).resolve().parent


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


@dataclass
class Settings:
    party_id: str = "dp:reference-receiver.example"
    public_base_url: str = "http://127.0.0.1:8080"
    signing_key: dict = field(default_factory=dict)
    trusted: dict = field(default_factory=dict)  # party_id -> JWKS
    callback_allowlist: list[str] = field(default_factory=list)
    bearer_token: str = ""
    processing_delay_ms: int = 300
    dev_endpoints: bool = False
    sample_data_path: Path = PKG / "sample_data.json"
    sub_processors: list[str] = field(default_factory=list)
    unreachable_sub_processors: list[str] = field(default_factory=list)
    callback_retries: int = 3
    callback_backoff_ms: int = 200
    max_clock_skew_s: int = 300


def load_settings() -> Settings:
    s = Settings()
    s.party_id = _env("OPENDPDP_PARTY_ID", s.party_id)
    s.public_base_url = _env("OPENDPDP_PUBLIC_BASE_URL", s.public_base_url).rstrip("/")
    key_file = _env("OPENDPDP_SIGNING_KEY_FILE")
    if key_file:
        s.signing_key = json.loads(Path(key_file).read_text())
    else:
        s.signing_key = jws.generate_jwk(kid=f"{s.party_id.split(':', 1)[1]}-ephemeral")
        log.warning("OPENDPDP_SIGNING_KEY_FILE not set: using an ephemeral signing key (dev only)")
    trusted_file = _env("OPENDPDP_TRUSTED_JWKS_FILE")
    if trusted_file:
        s.trusted = json.loads(Path(trusted_file).read_text()).get("parties", {})
    else:
        log.warning("OPENDPDP_TRUSTED_JWKS_FILE not set: no senders are trusted; all signed requests will be rejected")
    s.callback_allowlist = [p.strip() for p in _env("OPENDPDP_CALLBACK_ALLOWLIST").split(",") if p.strip()]
    s.bearer_token = _env("OPENDPDP_BEARER_TOKEN")
    s.processing_delay_ms = int(_env("OPENDPDP_PROCESSING_DELAY_MS", str(s.processing_delay_ms)))
    s.dev_endpoints = _env("OPENDPDP_DEV_ENDPOINTS") == "1"
    if _env("OPENDPDP_SAMPLE_DATA"):
        s.sample_data_path = Path(_env("OPENDPDP_SAMPLE_DATA"))
    s.sub_processors = [p.strip() for p in _env("OPENDPDP_SUBPROCESSORS", "sp:cloudhost-sample.example").split(",") if p.strip()]
    s.unreachable_sub_processors = [p.strip() for p in _env("OPENDPDP_UNREACHABLE_SUBPROCESSORS").split(",") if p.strip()]
    s.callback_retries = int(_env("OPENDPDP_CALLBACK_RETRIES", str(s.callback_retries)))
    s.callback_backoff_ms = int(_env("OPENDPDP_CALLBACK_BACKOFF_MS", str(s.callback_backoff_ms)))
    return s
