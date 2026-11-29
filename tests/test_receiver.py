import hashlib
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx

from opendpdp_receiver import jws

FID = "df:acme-retail.example"
PROC = "dp:reference-receiver.example"
IST = timezone(timedelta(hours=5, minutes=30))


def h(email):
    return hashlib.sha256(email.lower().encode()).hexdigest()


def req(type_, email, **extra):
    now = datetime.now(IST)
    body = {"opendpdp_version": "0.1", "request_id": f"drpp_{uuid.uuid4().hex[:12]}", "fiduciary_id": FID, "processor_id": PROC,
            "issued_at": now.isoformat(timespec="seconds"), "expires_at": (now + timedelta(minutes=10)).isoformat(timespec="seconds"),
            "type": type_, "legal_basis": "DPDP Act s.12(3)", "subject_identities": [{"type": "email", "format": "sha256", "value": h(email)}]}
    body.update(extra)
    return body


def post(rcv, body, key=None):
    sig = jws.sign_detached(body, key or rcv["key"])
    return httpx.post(rcv["base"] + "/opendpdp/v0/requests", content=jws.canonicalize(body), headers={"OpenDPDP-Signature": sig, "Content-Type": "application/json"})


def wait_final(rcv, rid, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        r = httpx.get(f"{rcv['base']}/opendpdp/v0/requests/{rid}").json()
        if r["status"] in ("completed", "partially_completed", "denied", "cancelled", "expired"):
            return r
        time.sleep(0.05)
    raise AssertionError("not final")


def jwks(rcv):
    return httpx.get(rcv["base"] + "/.well-known/opendpdp-jwks.json").json()


def test_discovery_signed(receiver):
    r = httpx.get(receiver["base"] + "/.well-known/opendpdp.json")
    assert r.status_code == 200
    jws.verify_detached(r.headers["OpenDPDP-Signature"], r.json(), jwks(receiver))
    assert r.json()["party_id"] == PROC


def test_erasure_completed_with_receipt(receiver):
    body = req("erasure", "asha.sample@example.com")
    r = post(receiver, body)
    assert r.status_code == 201 and r.json()["status"] == "received"
    final = wait_final(receiver, body["request_id"])
    assert final["status"] == "completed"
    rc = httpx.get(f"{receiver['base']}/opendpdp/v0/receipts/{final['receipt_id']}").json()
    sig = rc.pop("signature")
    jws.verify_detached(sig, rc, jwks(receiver))
    assert rc["request_hash"] == "sha256:" + jws.sha256_hex(jws.canonicalize(body))


def test_partial_legal_retention(receiver):
    body = req("erasure", "ravi.sample@example.com")
    post(receiver, body)
    final = wait_final(receiver, body["request_id"])
    assert final["status"] == "partially_completed" and final["reason"] == "legal_retention"
    kept = [x for x in final["results"] if x["action"] == "denied"]
    assert kept and kept[0]["citation"] and kept[0]["retain_until"]


def test_bad_signature_rejected(receiver):
    other = jws.generate_jwk("acme-test-1")  # same kid, different key
    r = post(receiver, req("erasure", "dev.sample@example.com"), key=other)
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_signature"


def test_no_match(receiver):
    body = req("erasure", "nobody.unknown@example.com")
    post(receiver, body)
    final = wait_final(receiver, body["request_id"])
    assert final["status"] == "denied" and final["reason"] == "no_match"


def test_correction_requires_payload(receiver):
    r = post(receiver, req("correction", "dev.sample@example.com"))
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_request"
