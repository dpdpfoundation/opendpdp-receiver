"""Key helper.

python -m opendpdp_receiver.keys generate <kid> --out key.json [--alg EdDSA|ES256]
    Writes a private JWK (keep it secret, never commit it) and prints the public JWKS.
python -m opendpdp_receiver.keys trust <party_id> <public-jwks.json> <trusted.json>
    Adds a sender's public JWKS to a trusted-parties file.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from . import jws


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("kid")
    g.add_argument("--alg", default="EdDSA", choices=["EdDSA", "ES256"])
    g.add_argument("--out", required=True, help="private JWK output path (chmod 600)")
    t = sub.add_parser("trust")
    t.add_argument("party_id")
    t.add_argument("public_jwks")
    t.add_argument("trusted_file")
    a = ap.parse_args()
    if a.cmd == "generate":
        key = jws.generate_jwk(a.kid, a.alg)
        out = Path(a.out)
        out.write_text(json.dumps(key, indent=2))
        os.chmod(out, 0o600)
        print(json.dumps({"keys": [jws.public_jwk(key)]}, indent=2))
    else:
        tf = Path(a.trusted_file)
        data = json.loads(tf.read_text()) if tf.exists() else {"parties": {}}
        data.setdefault("parties", {})[a.party_id] = json.loads(Path(a.public_jwks).read_text())
        tf.write_text(json.dumps(data, indent=2))
        print(f"trusted {a.party_id} in {tf}")


if __name__ == "__main__":
    main()
