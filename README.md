# OCIT2026-PoC

Local proof of concept for selected SecureIoRT mechanisms.

This local three-service demo exercises selected SecureIoRT mechanisms:

- Robot A and Robot B derive a shared P-256 ECDH key, use HKDF-SHA-256, and
  verify key confirmation in both directions.
- Robot A encrypts a payload with a random AES-256-GCM data key and wraps that
  key to Robot B using an ECIES-style P-256/HKDF/AES-GCM construction.
- The storage/policy service stores ciphertext only and issues short-lived,
  role- and object-scoped HMAC tokens. Retrieval checks token scope, a fresh
  timestamp and one-time nonce, the recipient, ciphertext digest, and current
  version.
- A local replay script resends a captured handshake initiation and expects
  Robot B to reject it.

## Important limitations

This is a **desktop protocol demo**, not production security evidence:

- `fake_puf` is a deterministic placeholder based on caller-supplied
  attributes; it is not a physical PUF or a fuzzy extractor.
- ECDH key confirmation is not peer identity authentication. Without signed
  certificates or pinned identity keys, an active man-in-the-middle is not
  prevented.
- Services communicate over local HTTP. The in-memory registry, object store,
  replay caches, and robot keys are lost on restart.
- The admin-token defaults in `podman-compose.yml` are for a local demo only.
  Override them before running. Never expose these services to an untrusted
  network or reuse demo secrets.
- The custom ECIES-style wrapping format is for this prototype only; use a
  reviewed, standard protocol/library profile for deployment.
- The Compose ports are bound to loopback. Do not remove the `127.0.0.1`
  bindings or expose these demo services on an untrusted network.
- Measurements are host/container measurements, not embedded robot or PUF
  measurements. Report the machine, configuration, run count, and observed
  variation; do not claim real-time suitability from these results alone.

## Requirements

- Podman Desktop / Podman machine
- `podman-compose` or `podman compose`
- Python 3.10+ for the metrics summarizer and tests

The containers install pinned Python dependencies from `requirements.txt`.

## Run the full demo on Windows

From PowerShell in this directory, generate independent temporary secrets and
run the complete flow:

```powershell
$env:POC_ADMIN_TOKEN = (python -c "import secrets; print(secrets.token_urlsafe(32))").Trim()
$env:POC_TOKEN_SECRET = (python -c "import secrets; print(secrets.token_urlsafe(32))").Trim()
powershell -ExecutionPolicy Bypass -File .\scripts\run_demo.ps1 -Rebuild -StopWhenDone
```

Never commit `.env` or paste these generated values into source files.

The demo starts the services, registers the robots, establishes and confirms
an ECDH session, issues scoped writer/reader tokens, uploads an encrypted
payload, retrieves and decrypts it at Robot B, and replays the captured
handshake to verify replay rejection.

To leave the services running, omit `-StopWhenDone`. Health endpoints are
available at `http://localhost:8100/health`, `http://localhost:8101/health`,
and `http://localhost:8102/health`. These host ports and container names are
isolated from the earlier SecR2R simulation containers.

## Run tests

From the project directory:

```powershell
python -m unittest discover -s tests -v
```

Tests cover ECDH/HKDF agreement, transcript-bound key confirmation, envelope
encryption and metadata binding, token scope, upload version progression, and
nonce replay rejection.

## Measurement output

Each run gets a unique ID and separate files under `logs/`:

- `robot_a_metrics_<run-id>.csv`
- `robot_b_metrics_<run-id>.csv`
- `server_metrics_<run-id>.csv`
- `paper_metrics_summary_<run-id>.csv`
- `paper_metrics_summary_latest.csv`

The summary reports completed-operation sample count, mean, median, sample
standard deviation, 95th percentile, and average bytes in/out per event. Failed
requests are not included in these timing samples. It never combines old log
files into the current run. Repeat the run multiple times under a documented
configuration before drawing performance conclusions.
