# Ransomware Behavior Monitor (`v1.0.0`)

![Version](https://img.shields.io/badge/version-v1.0.0-blue)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)
![SQLite WAL](https://img.shields.io/badge/SQLite-WAL-003B57?logo=sqlite&logoColor=white)
![Docker Hardened](https://img.shields.io/badge/Docker-NonRoot%20ReadOnly-2496ED?logo=docker&logoColor=white)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

Production-grade behavioral ransomware Endpoint Detection & Response (EDR) workbench combining Shannon byte-entropy analysis, magic-header vs. extension overwrite forensics, Pearson chi-square ciphertext uniformity scoring, canary tripwires, and sliding-window modification burst correlation with persistent SQLite WAL alert quarantine management.

## Live Demo & Screenshot

![Ransomware Behavior Monitor EDR Workbench](docs/screenshot.png)

![Ransomware Behavior Monitor Interactive Demo](docs/demo.gif)

## Architecture Flow

```mermaid
flowchart LR
    A[Artifact Buffer / Safe Watch Dir] --> B[Shannon Entropy & Chi-Square Uniformity]
    A --> C[Magic Header vs Extension Forensics]
    A --> D[Sliding-Window VelocityTracker]
    B --> E{Behavioral Risk Scoring Engine}
    C --> E
    D --> E
    E -->|CRITICAL / HIGH / MED| F[(SQLite WAL Alert & Quarantine Queue)]
    E --> G[16-Bucket Nibble Histogram Canvas UI]
    F --> H[PATCH /api/alerts/:id QUARANTINED]
```

## Key Capabilities

- **Shannon Entropy & Ciphertext Uniformity**: Computes true $0.0\text{--}8.0$ bits/byte Shannon entropy plus Pearson $\chi^2$ byte distribution test across 256 byte values.
- **Magic Header Overwrite Forensics**: Verifies `.png`, `.jpg`, `.pdf`, `.zip`, `.docx`, `.xlsx`, `.gif`, and text/JSON buffers against expected headers to flag header-destroyed or extension-spoofed files.
- **Burst Velocity & Canary Tripwires**: Tracks file-modification bursts across a rolling sliding window (`EDR-MASS-ENCRYPT-BURST`) and flags known ransomware extensions (`.locked`, `.enc`, `.crypt`, `.lockbit`, `.akira`) and decoy tripwire filenames (`EDR-CANARY-TRIPWIRE`).
- **Path-Traversal Safe Directory Scanner**: Canonicalizes `WATCH_DIR` boundaries via `Path.resolve()` and rejects any `..` directory escape or symlink traversal.
- **Hardened Runtime**: Non-root `UID 1000`, `read_only` root filesystem support, strict Content-Security-Policy headers, HTTPOnly HMAC session cookies / `X-API-Key` header auth via `secrets.compare_digest`.

## Quick Start

### 1. Local Python CLI & Workbench

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Populate EDR_API_KEY and SESSION_SECRET in .env
set -a && source .env && set +a

# CLI scan on a safe workspace directory
python main.py scan --dir ./sample_workspace

# Start FastAPI EDR Workbench
python main.py serve
```

### 2. Hardened Docker & Compose

```bash
cp .env.example .env
# Edit .env with strong EDR_API_KEY and SESSION_SECRET values

docker compose up --build -d
```

Or standalone `docker run`:

```bash
docker build -t ransomware-behavior-monitor:v1.0.0 .
docker run -d \
  --read-only \
  --user 1000:1000 \
  --cap-drop=ALL \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  -v edr_data:/app/data \
  --env-file .env \
  -p 8000:8000 \
  ransomware-behavior-monitor:v1.0.0
```

### 3. Kubernetes & Render Deployment

- Kubernetes hardened non-root manifests: `kubectl apply -f k8s/deployment.yaml`
- Render Blueprint: `render.yaml`
- Ubuntu `systemd` VM setup: `deploy/vm/bootstrap.sh`

## Verification

```bash
pytest -v
```
