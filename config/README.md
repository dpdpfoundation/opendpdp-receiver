# Configuration

The receiver is configured only through environment variables (see the main README). This folder holds examples.
Put real files in `config/local/`, which is git-ignored and mounted by `docker-compose.yml`.

**Never commit private keys.** The files below contain no keys.

| File | Purpose |
|---|---|
| [`receiver.env.example`](receiver.env.example) | All environment variables with safe example values |
| [`trusted-parties.example.json`](trusted-parties.example.json) | Shape of the trusted-senders file: party id → public JWKS |

Create local keys:

```bash
mkdir -p config/local
# the receiver's own signing key (private; stays in config/local)
python -m opendpdp_receiver.keys generate receiver-dev-1 --out config/local/receiver.key.json > config/local/receiver.jwks.json
# a test fiduciary key, then trust its public JWKS
python -m opendpdp_receiver.keys generate acme-dev-1 --out config/local/fiduciary.key.json > config/local/fiduciary.jwks.json
python -m opendpdp_receiver.keys trust df:acme-retail.example config/local/fiduciary.jwks.json config/local/trusted-parties.json
```
