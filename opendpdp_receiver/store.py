"""In-memory state: sample data, requests, receipts, holds, consent ledger and a hash-chained audit log."""
from __future__ import annotations

import copy
import hashlib
import json
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from . import jws

IST = timezone(timedelta(hours=5, minutes=30))
FINAL = {"completed", "partially_completed", "denied", "cancelled", "expired"}


def now() -> datetime:
    return datetime.now(IST)


def iso(dt: datetime) -> str:
    return dt.astimezone(IST).isoformat(timespec="seconds")


def parse_ts(v: str) -> datetime:
    return datetime.fromisoformat(v.replace("Z", "+00:00"))


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def hash_identity(type_: str, value: str) -> str:
    v = value.strip()
    if type_ == "email":
        v = v.lower()
    return hashlib.sha256(v.encode("utf-8")).hexdigest()


class Store:
    def __init__(self, party_id: str, sample_path: Path):
        self.party_id = party_id
        self.sample_path = sample_path
        self.reset()

    # ------------------------------------------------------------------ data
    def reset(self) -> None:
        raw = json.loads(self.sample_path.read_text())
        self.principals: list[dict[str, Any]] = []
        for p in raw["principals"]:
            p = copy.deepcopy(p)
            p["keys"] = {
                ("email", "sha256", hash_identity("email", p["email"])),
                ("email", "raw", p["email"].lower()),
                ("customer_id", "raw", p["customer_id"]),
                ("customer_id", "sha256", hash_identity("customer_id", p["customer_id"])),
            }
            for s in p["systems"]:
                s.setdefault("erased", False)
                s.setdefault("processing_stopped_for", [])
            self.principals.append(p)
        self.requests: dict[str, dict[str, Any]] = {}
        self.receipts: dict[str, dict[str, Any]] = {}
        self.holds: dict[str, dict[str, Any]] = {}
        self.ledger: dict[str, dict[str, Any]] = {}
        self.cm_sequences: dict[str, int] = {}
        self.audit: list[dict[str, Any]] = []

    def match(self, identities: list[dict[str, str]]) -> Optional[dict[str, Any]]:
        for ident in identities:
            value = ident["value"].lower() if ident["type"] == "email" and ident["format"] == "raw" else ident["value"]
            key = (ident["type"], ident["format"], value)
            for p in self.principals:
                if key in p["keys"]:
                    return p
        return None

    def active_holds(self, principal_label: str) -> list[dict[str, Any]]:
        today = date.today().isoformat()
        return [h for h in self.holds.values() if h["principal"] == principal_label and h["active"] and h["retain_until"] >= today]

    # ----------------------------------------------------------------- audit
    def log(self, action: str, actor: Optional[str] = None, before: Optional[str] = None, after: Optional[str] = None,
            payload: Any = None, **subject: str) -> dict[str, Any]:
        prev = self.audit[-1]["event_hash"] if self.audit else None
        ev: dict[str, Any] = {
            "object": "audit_event",
            "opendpdp_version": "0.1",
            "event_id": new_id("ev"),
            "at": iso(now()),
            "actor": {"party_id": actor or self.party_id, "kind": "system" if (actor or self.party_id) == self.party_id else "api_client"},
            "action": action,
            "subject": {k: v for k, v in subject.items() if v},
            "before": before,
            "after": after,
            "prev_event_hash": prev,
            "retain_until": (date.today() + timedelta(days=365)).isoformat(),
        }
        if payload is not None:
            ev["payload_hash"] = "sha256:" + jws.sha256_hex(jws.canonicalize(payload))
        ev["event_hash"] = "sha256:" + jws.sha256_hex(jws.canonicalize(ev))
        self.audit.append(ev)
        return ev
