# OpenDPDP reference receiver

A small **FastAPI** service that implements the processor side of **DRPP** (OpenDPDP chapter 8): discovery, signed
requests, status, cancel, callbacks with retries, completion receipts, retention holds, a simulated sub-processor
cascade and a hash-chained audit export. It also includes a fiduciary-side **consent-ledger demo** (OpenDPDP 4.5) so
that conformance test T13 can run.

Status: **v0.1 draft**. A reference for implementers and a target for the conformance suite. It keeps all state in
memory and uses fictional sample data; **it is not a production service.**

## Quickstart (local Python)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"

# keys for local testing (written to git-ignored config/local/)
mkdir -p config/local
python -m opendpdp_receiver.keys generate receiver-dev-1 --out config/local/receiver.key.json > config/local/receiver.jwks.json
python -m opendpdp_receiver.keys generate acme-dev-1 --out config/local/fiduciary.key.json > config/local/fiduciary.jwks.json
python -m opendpdp_receiver.keys trust df:acme-retail.example config/local/fiduciary.jwks.json config/local/trusted-parties.json

OPENDPDP_SIGNING_KEY_FILE=config/local/receiver.key.json \
OPENDPDP_TRUSTED_JWKS_FILE=config/local/trusted-parties.json \
OPENDPDP_CALLBACK_ALLOWLIST=http://127.0.0.1: \
uvicorn opendpdp_receiver.app:app --port 8080
```

Check it: `curl http://127.0.0.1:8080/.well-known/opendpdp.json`

Send a signed erasure request with the [Python SDK](https://github.com/dpdpfoundation/opendpdp-sdk-python)
(`pip install opendpdp`, or install it from a checkout):

```python
import json
from opendpdp import OpenDPDPClient, RequestBuilder, identity

key = json.load(open("config/local/fiduciary.key.json"))
client = OpenDPDPClient("http://127.0.0.1:8080/.well-known/opendpdp.json", signing_key=key)
builder = RequestBuilder("df:acme-retail.example", "dp:reference-receiver.example")

req = builder.erasure([identity("email", "ravi.sample@example.com")])
print(client.submit(req).status)            # received
final = client.wait_final(req["request_id"])
print(final.status, final.reason)           # partially_completed legal_retention
receipt = client.receipt(final.receipt_id, request=req)   # signature and request_hash verified
for r in receipt.results:
    print(r.system, r.action, r.citation, r.retain_until)
```

Run the tests (they start the receiver on a free port):

```bash
pytest -q
```

## Run with Docker

Create the keys in `config/local/` as above, then:

```bash
docker compose up --build
```

The compose file mounts `config/local` read-only at `/config`. (The Dockerfile and compose file were written for
v0.1 but have not yet been tested in CI; please report problems.)

## Endpoints

| Method and path | Purpose |
|---|---|
| `GET /.well-known/opendpdp.json` | Signed discovery document |
| `GET /.well-known/opendpdp-jwks.json` | Public signing keys |
| `GET /healthz` | Liveness |
| `POST /opendpdp/v0/requests` | Submit a DRPP request (detached JWS in `OpenDPDP-Signature`) |
| `GET /opendpdp/v0/requests/{id}` | Status |
| `DELETE /opendpdp/v0/requests/{id}` | Cancel (best effort) |
| `GET /opendpdp/v0/receipts/{id}` | Signed completion receipt |
| `GET /opendpdp/v0/audit/export` | Hash-chained audit events |
| `POST /opendpdp-cm/notifications` | Consent-manager notifications (ledger demo) |
| `GET /opendpdp-cm/v0/ledger/{principal_ref}` | Ledger entries (demo) |
| `POST /opendpdp/v0/_dev/reset` | Reset state; only when `OPENDPDP_DEV_ENDPOINTS=1` |

Every response body is signed with the receiver's key.

## Behaviour worth knowing

- New request → `201` with `received`; then `in_progress` → a final status, with a signed callback to each
  registered callback URL on every change (retried with backoff).
- Same `request_id` and body again → `200`, original status, header `OpenDPDP-Duplicate: true`. Same id, different
  body → `409 conflict`.
- Received after `expires_at` → `200` with `expired`. Same request already open under another id → `denied` /
  `duplicate`.
- `expected_by` follows the proposed default SLA profile `opendpdp-default/0.1` (7 days for corrections, 15 for
  erasure, 2 for withdrawal, 1 for holds), capped at `deadline_at`.
- Retained data is reported with `reason: legal_retention`, a citation and `retain_until`.
- `cascade: true` fans out to the simulated sub-processors in `OPENDPDP_SUBPROCESSORS`; names in
  `OPENDPDP_UNREACHABLE_SUBPROCESSORS` report `unknown`.
- Callbacks may arrive out of order (a retried `in_progress` after `completed`); receivers must order by `at` and
  `previous_status` (spec 8.7).

## Sample data

`opendpdp_receiver/sample_data.json` holds five fictional principals (`*.sample@example.com`):

| Label | Shows |
|---|---|
| asha | Plain erasure and correction |
| ravi | Delivery logs kept under DPDP Rules r.8(3) → `partially_completed` |
| meera | Data held by sub-processors → cascade |
| kiran | Active `pp_marketing_sms` processing → consent withdrawal stops it |
| dev | Order history; retention hold and release |

Requests match on sha256 of the normalised email or on the raw `customer_id`.

## Configuration

All settings are environment variables; see [config/receiver.env.example](config/receiver.env.example).

| Variable | Default | Meaning |
|---|---|---|
| `OPENDPDP_PARTY_ID` | `dp:reference-receiver.example` | This receiver's party id |
| `OPENDPDP_PUBLIC_BASE_URL` | `http://127.0.0.1:8080` | Base URL used in discovery and receipt links |
| `OPENDPDP_SIGNING_KEY_FILE` | (ephemeral key) | Private JWK file |
| `OPENDPDP_TRUSTED_JWKS_FILE` | (none trusted) | `{"parties": {party_id: jwks}}` |
| `OPENDPDP_CALLBACK_ALLOWLIST` | (none) | Comma-separated callback URL prefixes |
| `OPENDPDP_BEARER_TOKEN` | (off) | Require `Authorization: Bearer …` (stand-in for mTLS/OAuth2) |
| `OPENDPDP_PROCESSING_DELAY_MS` | `300` | Delay per lifecycle step |
| `OPENDPDP_DEV_ENDPOINTS` | off | `1` enables the reset endpoint |
| `OPENDPDP_SAMPLE_DATA` | bundled | Alternative sample data file |
| `OPENDPDP_SUBPROCESSORS` | `sp:cloudhost-sample.example` | Simulated sub-processors |
| `OPENDPDP_UNREACHABLE_SUBPROCESSORS` | (none) | Simulated sub-processors that never answer |
| `OPENDPDP_CALLBACK_RETRIES` | `3` | Callback retries |
| `OPENDPDP_CALLBACK_BACKOFF_MS` | `200` | Initial backoff, doubled each retry |

## Production gaps (by design)

In-memory state; no mTLS or OAuth2 (bearer token stand-in only); simulated sub-processors; no rate limiting; keys from
files rather than an HSM/KMS. `opendpdp_receiver/jws.py` is a vendored copy of the SDK's signing module; keep them in
sync.

## Licence

Apache-2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).

## Related repositories

All under [github.com/dpdpfoundation](https://github.com/dpdpfoundation) (planned organisation):

| Repo | What it holds |
|---|---|
| [opendpdp-spec](https://github.com/dpdpfoundation/opendpdp-spec) | The OpenDPDP specification (Markdown, CC BY 4.0) |
| [opendpdp-schemas](https://github.com/dpdpfoundation/opendpdp-schemas) | JSON Schemas 2020-12 and examples |
| [opendpdp-openapi](https://github.com/dpdpfoundation/opendpdp-openapi) | OpenAPI 3.1 definition of DRPP and the consent-manager interface |
| [opendpdp-sdk-js](https://github.com/dpdpfoundation/opendpdp-sdk-js) | TypeScript / JavaScript SDK |
| [opendpdp-sdk-python](https://github.com/dpdpfoundation/opendpdp-sdk-python) | Python SDK |
| [opendpdp-receiver](https://github.com/dpdpfoundation/opendpdp-receiver) | Reference processor-side receiver (FastAPI) |
| [opendpdp-conformance](https://github.com/dpdpfoundation/opendpdp-conformance) | Conformance tests T01–T14 |
| [opendpdp-dpa-clauses](https://github.com/dpdpfoundation/opendpdp-dpa-clauses) | 12-clause processor contract pack (CC BY 4.0) |
| [.github](https://github.com/dpdpfoundation/.github) | Organisation profile, contributing guide, code of conduct, governance |

Website: [dpdpfoundation.org](https://dpdpfoundation.org) (planned).

## Status and disclaimer

**v0.1 draft.** OpenDPDP is initiated and authored by TruePrivacy / NamLabs and stewarded by the proposed DPDP
Foundation as a vendor-neutral open standard. It is not endorsed by MeitY or the Data Protection Board of India.
Field names, endpoints and default deadlines are proposals; the DPDP Act 2023 and DPDP Rules 2025 prescribe no
technical format. Nothing here is legal advice.
