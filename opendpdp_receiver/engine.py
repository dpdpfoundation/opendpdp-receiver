"""Request lifecycle: received -> in_progress -> final, with callbacks, cascade stub and signed receipts."""
from __future__ import annotations

import asyncio
import logging
from datetime import date, timedelta
from typing import Any, Optional

import httpx

from . import jws
from .config import Settings
from .models import DrppRequest
from .store import FINAL, Store, iso, new_id, now, parse_ts

log = logging.getLogger("opendpdp.receiver")

# Proposed default SLA profile "opendpdp-default/0.1" (Proposal, not law).
SLA_DAYS = {
    "correction": 7, "completion": 7, "update": 7, "access_inventory": 7,
    "erasure": 15, "purpose_expiry_erasure": 15, "retention_release": 15,
    "consent_withdrawal_cease": 2, "retention_hold": 1,
}
ERASING = {"erasure", "purpose_expiry_erasure"}
CASCADING = {"erasure", "purpose_expiry_erasure", "consent_withdrawal_cease", "correction", "completion", "update"}


class Engine:
    def __init__(self, settings: Settings, store: Store):
        self.s = settings
        self.store = store
        self.tasks: set[asyncio.Task] = set()

    # ------------------------------------------------------------- helpers
    def status_body(self, rec: dict[str, Any]) -> dict[str, Any]:
        body: dict[str, Any] = {"request_id": rec["request_id"], "status": rec["status"]}
        for k in ("reason", "received_at", "updated_at", "expected_by", "processing_details", "receipt_id", "duplicate_of"):
            if rec.get(k):
                body[k] = rec[k]
        if rec.get("receipt_id"):
            body["receipt_url"] = f"{self.s.public_base_url}/opendpdp/v0/receipts/{rec['receipt_id']}"
        if rec.get("results"):
            body["results"] = rec["results"]
        if rec.get("cascade"):
            body["cascade"] = rec["cascade"]
        return body

    def _expected_by(self, req: DrppRequest) -> str:
        due = now() + timedelta(days=SLA_DAYS.get(req.type, 15))
        if req.deadline_at:
            d = parse_ts(req.deadline_at)
            if d < due:
                due = d
        return iso(due)

    # -------------------------------------------------------------- submit
    def create(self, req: DrppRequest, raw: dict[str, Any], status: str = "received", **extra: Any) -> dict[str, Any]:
        ts = iso(now())
        rec: dict[str, Any] = {
            "request_id": req.request_id,
            "sender": req.sender,
            "request": raw,
            "model": req,
            "request_hash": "sha256:" + jws.sha256_hex(jws.canonicalize(raw)),
            "status": status,
            "received_at": ts,
            "updated_at": ts,
            "results": [],
            "cascade": [],
        }
        if status == "received":
            rec["expected_by"] = self._expected_by(req)
        rec.update(extra)
        self.store.requests[req.request_id] = rec
        self.store.log("drpp.received", actor=req.sender, after=status, payload=raw, request_id=req.request_id, principal_ref=req.principal_ref)
        if status == "received":
            t = asyncio.create_task(self._run(req.request_id))
            self.tasks.add(t)
            t.add_done_callback(self.tasks.discard)
        return rec

    def find_semantic_duplicate(self, req: DrppRequest) -> Optional[str]:
        idents = sorted((i.type, i.format, i.value) for i in req.subject_identities)
        for rid, rec in self.store.requests.items():
            m: DrppRequest = rec["model"]
            if rec["status"] in FINAL or rec["sender"] != req.sender or m.type != req.type:
                continue
            if sorted((i.type, i.format, i.value) for i in m.subject_identities) == idents and m.scope == req.scope:
                return rid
        return None

    # ----------------------------------------------------------- lifecycle
    async def _run(self, request_id: str) -> None:
        delay = self.s.processing_delay_ms / 1000
        await asyncio.sleep(delay)
        rec = self.store.requests[request_id]
        if rec["status"] in FINAL:
            return
        await self.transition(rec, "in_progress")
        await asyncio.sleep(delay)
        if rec["status"] in FINAL:
            return
        try:
            status, reason, details = self._process(rec)
        except Exception as exc:  # noqa: BLE001
            log.exception("processing failed")
            status, reason, details = "denied", "other", f"internal processing error: {exc.__class__.__name__}"
        if status in ("completed", "partially_completed", "denied"):
            rec["receipt_id"] = self._issue_receipt(rec, status)
        await self.transition(rec, status, reason=reason, processing_details=details)

    async def transition(self, rec: dict[str, Any], status: str, reason: Optional[str] = None, processing_details: Optional[str] = None) -> None:
        previous = rec["status"]
        rec["status"] = status
        rec["updated_at"] = iso(now())
        if reason:
            rec["reason"] = reason
        if processing_details:
            rec["processing_details"] = processing_details
        self.store.log("drpp.status_changed", before=previous, after=status, request_id=rec["request_id"], principal_ref=rec["model"].principal_ref)
        await self._callbacks(rec, previous)

    async def cancel(self, rec: dict[str, Any]) -> bool:
        if rec["status"] in FINAL:
            return False
        await self.transition(rec, "cancelled", processing_details="cancelled by sender")
        return True

    # ------------------------------------------------------------ callbacks
    async def _callbacks(self, rec: dict[str, Any], previous: Optional[str]) -> None:
        urls = rec["model"].status_callback_urls
        if not urls:
            return
        base: dict[str, Any] = {"request_id": rec["request_id"], "status": rec["status"], "previous_status": previous, "at": rec["updated_at"]}
        for k in ("reason", "processing_details", "receipt_id"):
            if rec.get(k):
                base[k] = rec[k]
        if rec.get("receipt_id"):
            base["receipt_url"] = f"{self.s.public_base_url}/opendpdp/v0/receipts/{rec['receipt_id']}"
        if rec.get("cascade"):
            base["cascade"] = rec["cascade"]
        for url in urls:
            t = asyncio.create_task(self._deliver(url, dict(base), rec["request_id"]))
            self.tasks.add(t)
            t.add_done_callback(self.tasks.discard)

    async def _deliver(self, url: str, body: dict[str, Any], request_id: str) -> None:
        async with httpx.AsyncClient(timeout=10) as client:
            for attempt in range(1, self.s.callback_retries + 2):
                body["delivery_attempt"] = attempt
                headers = {"Content-Type": "application/json", "OpenDPDP-Signature": jws.sign_detached(body, self.s.signing_key)}
                try:
                    r = await client.post(url, content=jws.canonicalize(body), headers=headers)
                    if 200 <= r.status_code < 300:
                        self.store.log("drpp.callback_delivered", after=body["status"], request_id=request_id)
                        return
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(self.s.callback_backoff_ms / 1000 * (2 ** (attempt - 1)))
        self.store.log("drpp.callback_failed", after=body["status"], request_id=request_id)

    # ----------------------------------------------------------- processing
    def _systems(self, p: dict[str, Any], req: DrppRequest) -> list[dict[str, Any]]:
        out = []
        for s in p["systems"]:
            if s["erased"]:
                continue
            sc = req.scope
            if sc and sc.purposes and "all" not in sc.purposes and not set(sc.purposes) & set(s["purposes"]):
                continue
            if sc and sc.systems and "all" not in sc.systems and s["system"] not in sc.systems:
                continue
            out.append(s)
        return out

    def _erase(self, p: dict[str, Any], systems: list[dict[str, Any]], rec: dict[str, Any]) -> list[dict[str, Any]]:
        results = []
        holds = self.store.active_holds(p["label"])
        for s in systems:
            if s.get("retention"):
                until = (date.today() + timedelta(days=s["retention"]["days"])).isoformat()
                results.append({"system": s["system"], "action": "denied", "reason": "legal_retention", "citation": s["retention"]["citation"], "retain_until": until})
            elif holds:
                s["pending_erasure_receipt"] = rec["request_id"]
                results.append({"system": s["system"], "action": "denied", "reason": "legal_retention", "citation": holds[0]["citation"], "retain_until": holds[0]["retain_until"]})
            else:
                s["erased"] = True
                s["fields"] = {}
                results.append({"system": s["system"], "action": "erased", "method": "hard_delete", "records": 1, "data_categories": s["data_categories"]})
        return results

    def _process(self, rec: dict[str, Any]) -> tuple[str, Optional[str], Optional[str]]:
        req: DrppRequest = rec["model"]
        p = self.store.match([i.model_dump() for i in req.subject_identities])
        if p is None:
            return "denied", "no_match", "No data held for the given identifiers."
        systems = self._systems(p, req)
        results: list[dict[str, Any]] = []
        details = None
        if req.type in ERASING:
            results = self._erase(p, systems, rec)
        elif req.type == "consent_withdrawal_cease":
            purposes = req.scope.purposes if req.scope and req.scope.purposes else []
            for s in systems:
                s["processing_stopped_for"] = sorted(set(s["processing_stopped_for"]) | set(purposes))
                results.append({"system": s["system"], "action": "ceased", "method": "processing_stopped"})
            if req.then == "erase_unless_retention_required":
                results += self._erase(p, systems, rec)
        elif req.type in ("correction", "completion", "update"):
            action = {"correction": "corrected", "completion": "completed", "update": "updated"}[req.type]
            assert req.payload is not None
            touched = set()
            for ch in req.payload.changes:
                targets = [s for s in systems if ch.field in s["fields"]] or systems[:1]
                for s in targets:
                    if ch.op == "set":
                        s["fields"][ch.field] = ch.value
                    else:
                        s["fields"].pop(ch.field, None)
                    touched.add(s["system"])
            results = [{"system": name, "action": action, "method": "field_update", "records": 1} for name in sorted(touched)]
        elif req.type == "access_inventory":
            results = [{"system": s["system"], "action": "reported", "method": "inventory", "data_categories": s["data_categories"]} for s in systems]
        elif req.type == "retention_hold":
            assert req.retention is not None
            self.store.holds[req.request_id] = {"principal": p["label"], "citation": req.retention.citation, "retain_until": req.retention.retain_until, "active": True}
            results = [{"system": "all", "action": "held", "method": "hold_set", "citation": req.retention.citation, "retain_until": req.retention.retain_until}]
        elif req.type == "retention_release":
            hold = self.store.holds.get(req.hold_ref or "")
            if not hold or hold["principal"] != p["label"]:
                return "denied", "outside_scope", "Unknown hold_ref for this principal."
            hold["active"] = False
            results.append({"system": "all", "action": "released", "method": "hold_released"})
            if not self.store.active_holds(p["label"]):
                pending = [s for s in p["systems"] if s.get("pending_erasure_receipt") and not s["erased"]]
                for s in pending:
                    rec.setdefault("supersedes", self.store.requests.get(s.pop("pending_erasure_receipt"), {}).get("receipt_id"))
                results += self._erase(p, pending, rec)
        rec["results"] = results
        # cascade stub: simulated sub-processors
        if req.cascade and req.type in CASCADING and p.get("held_by_sub_processors"):
            for sp in self.s.sub_processors:
                if sp in self.s.unreachable_sub_processors:
                    rec["cascade"].append({"party_id": sp, "status": "unknown", "request_id": new_id("drpp")})
                else:
                    rec["cascade"].append({"party_id": sp, "status": "completed", "request_id": new_id("drpp"), "receipt_id": new_id("rcpt")})
        denied = [r for r in results if r["action"] == "denied"]
        done = [r for r in results if r["action"] != "denied"]
        unknown = [c for c in rec["cascade"] if c["status"] == "unknown"]
        if not results:
            return "completed", None, "Nothing held in scope (already erased or out of scope)."
        if denied and not done:
            return "denied", denied[0].get("reason", "other"), "All items kept: " + "; ".join(f"{r['system']} under {r.get('citation')}" for r in denied)
        if denied or unknown:
            parts = []
            if denied:
                parts.append("Kept: " + "; ".join(f"{r['system']} until {r.get('retain_until')} under {r.get('citation')}" for r in denied))
            if unknown:
                parts.append("Sub-processor status unknown: " + ", ".join(c["party_id"] for c in unknown))
            return "partially_completed", ("legal_retention" if denied else "other"), " ".join(parts)
        return "completed", None, details

    def _issue_receipt(self, rec: dict[str, Any], status: str) -> str:
        receipt: dict[str, Any] = {
            "object": "completion_receipt",
            "opendpdp_version": "0.1",
            "receipt_id": new_id("rcpt"),
            "request_id": rec["request_id"],
            "request_hash": rec["request_hash"],
            "issuer": self.s.party_id,
            "status": status,
            "completed_at": iso(now()),
            "results": rec["results"],
        }
        erased = any(r["action"] == "erased" for r in rec["results"])
        receipt["backups"] = {"method": "expire_by_rotation", "purge_by": (date.today() + timedelta(days=90)).isoformat()} if erased else {"method": "not_applicable"}
        if rec["cascade"]:
            receipt["sub_processors"] = rec["cascade"]
        if rec.get("supersedes"):
            receipt["supersedes_receipt_id"] = rec["supersedes"]
        receipt["signature"] = jws.sign_detached(receipt, self.s.signing_key)
        self.store.receipts[receipt["receipt_id"]] = receipt
        self.store.log("drpp.receipt_issued", after=status, payload=receipt, request_id=rec["request_id"], principal_ref=rec["model"].principal_ref)
        return receipt["receipt_id"]
