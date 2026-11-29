import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from opendpdp_receiver import jws  # noqa: E402

FIDUCIARY = "df:acme-retail.example"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def receiver(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("receiver")
    fid_key = jws.generate_jwk("acme-test-1")
    (tmp / "trusted.json").write_text(json.dumps({"parties": {FIDUCIARY: {"keys": [jws.public_jwk(fid_key)]}}}))
    port = free_port()
    env = dict(os.environ,
               OPENDPDP_PUBLIC_BASE_URL=f"http://127.0.0.1:{port}",
               OPENDPDP_TRUSTED_JWKS_FILE=str(tmp / "trusted.json"),
               OPENDPDP_CALLBACK_ALLOWLIST="http://127.0.0.1:",
               OPENDPDP_PROCESSING_DELAY_MS="50",
               OPENDPDP_DEV_ENDPOINTS="1")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "opendpdp_receiver.app:app", "--port", str(port), "--log-level", "warning"],
                            cwd=Path(__file__).resolve().parent.parent, env=env)
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            if httpx.get(base + "/healthz").status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        proc.kill()
        raise RuntimeError("receiver did not start")
    yield {"base": base, "key": fid_key}
    proc.terminate()
    proc.wait(10)
