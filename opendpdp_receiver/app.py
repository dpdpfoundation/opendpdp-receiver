"""FastAPI app: OpenDPDP v0.1 reference receiver (processor role, plus a fiduciary-side consent ledger demo)."""
from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Any, Optional

from fastapi import FastAPI, Request
from fastapi.responses import Response
from pydantic import ValidationError

from . import __version__, jws
from .config import Settings, load_settings
from .engine import Engine
from .models import CmNotification, DrppRequest
from .store import FINAL, Store, iso, now, parse_ts

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
SIG = "OpenDPDP-Signature"

SUPPORTED_TYPES = ["erasure", "correction", "completion", "update", "consent_withdrawal_cease",
                   "purpose_expiry_erasure", "access_inventory", "retention_hold", "retention_release"]


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    s = settings or load_settings()
    store = Store(s.party_id, s.sample_data_path)
    engine = Engine(s, store)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        yield

    app = FastAPI(title="OpenDPDP reference receiver", version=__version__, lifespan=lifespan,
                  description="Reference receiver for OpenDPDP v0.1 (draft). DPDP Foundation - dpdpfoundation.org")
    app.state.settings, app.state.store, app.state.engine = s, store, engine

    # ---------------------------------------------------------------- helpers
    def signed(body: Any, status_code: int = 200, headers: Optional[dict[str, str]] = None) -> Response:
        h = {SIG: jws.sign_detached(body, s.signing_key)}
        if headers:
            h.update(headers)
        return Response(content=jws.canonicalize(body), status_code=status_code, media_type="application/json", headers=h)

    def error(status_code: int, code: str, message: str, fatal: bool = True, details: Optional[list[str]] = None) -> Response:
        err: dict[str, Any] = {"code": code, "message": message, "fatal": fatal}
        if details:
            err["details"] = details[:10]
        return signed({"error": err}, status_code)

    def authorised(request: Request) -> bool:
        if not s.bearer_token:
            return True
        return request.headers.get("authorization", "") == f"Bearer {s.bearer_token}"

    async def read_signed(request: Request, sender_field: str, fallback_field: str) -> tuple[Optional[dict], Optional[Response]]:
        try:
            raw = json.loads(await request.body())
            if not isinstance(raw, dict):
                raise ValueError
        except ValueError:
            return None, error(400, "invalid_request", "body must be a JSON object")
        sender = raw.get(sender_field) or raw.get(fallback_field)
        keys = s.trusted.get(sender or "")
        if not keys:
            return None, error(401, "invalid_signature", f"sender {sender!r} is not a trusted party")
        try:
            jws.verify_detached(request.headers.get(SIG), raw, keys)
        except (jws.SignatureError, ValueError) as exc:
            store.log("drpp.signature_rejected", actor=sender if isinstance(sender, str) and ":" in sender else None)
            return None, error(401, "invalid_signature", str(exc))
        return raw, None

    # ------------------------------------------------------------- discovery
    @app.get("/.well-known/opendpdp.json")
    async def discovery() -> Response:
        return signed({
            "opendpdp_versions": ["0.1"],
            "party_id": s.party_id,
            "roles": ["processor"],
            "conformance_level": 3,
            "api_base": f"{s.public_base_url}/opendpdp/v0",
            "auth": ["bearer_dev_only"] if s.bearer_token else ["mtls", "oauth2_client_credentials"],
            "jwks_uri": f"{s.public_base_url}/.well-known/opendpdp-jwks.json",
            "signing_algs": ["EdDSA", "ES256"],
            "supported_request_types": SUPPORTED_TYPES,
            "supported_identities": [{"type": "email", "format": "sha256"}, {"type": "email", "format": "raw"},
                                     {"type": "customer_id", "format": "raw"}, {"type": "customer_id", "format": "sha256"}],
            "sla_profile": "opendpdp-default/0.1",
            "manual_channel": {"email": "privacy-requests@reference-receiver.example"},
        })

    @app.get("/.well-known/opendpdp-jwks.json")
    async def jwks() -> Response:
        return Response(content=json.dumps({"keys": [jws.public_jwk(s.signing_key)]}), media_type="application/json")

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"ok": True, "version": __version__}

    # -------------------------------------------------------------- requests
    @app.post("/opendpdp/v0/requests")
    async def submit(request: Request) -> Response:
        if not authorised(request):
            return error(401, "unauthorized", "missing or wrong bearer token")
        raw, err = await read_signed(request, "sender_id", "fiduciary_id")
        if err:
            return err
        assert raw is not None
        try:
            req = DrppRequest.model_validate(raw)
        except ValidationError as exc:
            return error(400, "invalid_request", "request does not match drpp-request schema",
                         details=[f"{'/'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()])
        if req.processor_id != s.party_id:
            return error(400, "wrong_recipient", f"processor_id must be {s.party_id}")
        for url in req.status_callback_urls:
            if not any(url.startswith(prefix) for prefix in s.callback_allowlist):
                return error(400, "callback_not_registered", f"callback URL not registered: {url}")
        existing = store.requests.get(req.request_id)
        if existing:
            if existing["sender"] != req.sender:
                return error(409, "conflict", "request_id already used by another sender")
            if existing["request_hash"] != "sha256:" + jws.sha256_hex(jws.canonicalize(raw)):
                return error(409, "conflict", "request_id reused with a different body")
            return signed(engine.status_body(existing), 200, {"OpenDPDP-Duplicate": "true"})
        current = now()
        if parse_ts(req.issued_at) > current + timedelta(seconds=s.max_clock_skew_s):
            return error(400, "invalid_request", "issued_at is in the future")
        if parse_ts(req.expires_at) < current:
            rec = engine.create(req, raw, status="expired", processing_details="received after expires_at; not processed")
            return signed(engine.status_body(rec), 200)
        dup = engine.find_semantic_duplicate(req)
        if dup:
            rec = engine.create(req, raw, status="denied", reason="duplicate", duplicate_of=dup,
                                processing_details=f"same request already open as {dup}")
            return signed(engine.status_body(rec), 200)
        rec = engine.create(req, raw)
        return signed(engine.status_body(rec), 201)

    @app.get("/opendpdp/v0/requests/{request_id}")
    async def status(request_id: str, request: Request) -> Response:
        if not authorised(request):
            return error(401, "unauthorized", "missing or wrong bearer token")
        rec = store.requests.get(request_id)
        if not rec:
            return error(404, "not_found", "unknown request_id", fatal=False)
        return signed(engine.status_body(rec))

    @app.delete("/opendpdp/v0/requests/{request_id}")
    async def cancel(request_id: str, request: Request) -> Response:
        if not authorised(request):
            return error(401, "unauthorized", "missing or wrong bearer token")
        rec = store.requests.get(request_id)
        if not rec:
            return error(404, "not_found", "unknown request_id", fatal=False)
        if not await engine.cancel(rec):
            return error(409, "not_final" if rec["status"] not in FINAL else "conflict", f"request already {rec['status']}", fatal=False)
        return signed(engine.status_body(rec))

    @app.get("/opendpdp/v0/receipts/{receipt_id}")
    async def receipt(receipt_id: str, request: Request) -> Response:
        if not authorised(request):
            return error(401, "unauthorized", "missing or wrong bearer token")
        r = store.receipts.get(receipt_id)
        if not r:
            return error(404, "not_found", "unknown receipt_id", fatal=False)
        return signed(r)

    @app.get("/opendpdp/v0/audit/export")
    async def audit_export(request: Request) -> Response:
        if not authorised(request):
            return error(401, "unauthorized", "missing or wrong bearer token")
        return signed({"party_id": s.party_id, "exported_at": iso(now()), "events": store.audit})

    # ------------------------------------- consent ledger (fiduciary-side demo)
    @app.post("/opendpdp-cm/notifications")
    async def cm_notification(request: Request) -> Response:
        raw, err = await read_signed(request, "sender_id", "cm_id")
        if err:
            return err
        assert raw is not None
        try:
            n = CmNotification.model_validate(raw)
        except ValidationError as exc:
            return error(400, "invalid_request", "notification does not match cm-notification schema",
                         details=[f"{'/'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()])
        last = store.cm_sequences.get(n.sender, 0)
        if n.sequence <= last:
            store.log("cm.notification_ignored_stale", actor=n.sender, payload=raw, artefact_id=n.artefact_id, principal_ref=n.principal_ref)
            return signed({"accepted": True, "applied": False, "reason": f"stale sequence {n.sequence} <= {last}"})
        store.cm_sequences[n.sender] = n.sequence
        status = n.event.split(".", 1)[1]
        principal = n.principal_ref or f"artefact:{n.artefact_id}"
        entries = []
        for purpose in n.purposes:
            key = f"{principal}|{purpose}"
            e = store.ledger.setdefault(key, {"principal_ref": principal, "purpose_id": purpose, "sources": {}})
            e["sources"][n.sender] = {"status": status, "at": n.at, "sequence": n.sequence, "artefact_id": n.artefact_id}
            statuses = {v["status"] for v in e["sources"].values()}
            if statuses == {"given"}:
                e["status"] = "given"
            else:
                # Withdrawal wins (Proposal): any withdrawn/denied/expired source overrides "given".
                for st in ("withdrawn", "denied", "expired"):
                    if st in statuses:
                        e["status"] = st
                        break
            e["needs_reconciliation"] = len(statuses) > 1
            entries.append(e)
            store.log("cm.ledger_updated", actor=n.sender, after=e["status"], payload=raw, artefact_id=n.artefact_id,
                      principal_ref=n.principal_ref)
        return signed({"accepted": True, "applied": True, "entries": entries})

    @app.get("/opendpdp-cm/v0/ledger/{principal_ref}")
    async def ledger(principal_ref: str, request: Request) -> Response:
        if not authorised(request):
            return error(401, "unauthorized", "missing or wrong bearer token")
        return signed({"principal_ref": principal_ref,
                       "entries": [e for e in store.ledger.values() if e["principal_ref"] == principal_ref]})

    # -------------------------------------------------------------- dev only
    if s.dev_endpoints:
        @app.post("/opendpdp/v0/_dev/reset")
        async def dev_reset() -> dict:
            store.reset()
            return {"reset": True}

    return app


app = create_app()
