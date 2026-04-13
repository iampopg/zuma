# Zuma — Air-Gap / Offline Deployment Guide

> For Nigerian government environments with no internet access.

## Prerequisites

On an internet-connected machine, download everything first:

### 1. Python packages

```bash
pip download -d ./offline-packages flask sqlalchemy psycopg2-binary httpx boto3
```

### 2. Prowler repository

```bash
git clone https://github.com/prowler-cloud/prowler
cd prowler
pip download -d ./offline-packages -r requirements.txt
```

### 3. Ollama model (for AI)

```bash
# On internet machine
ollama pull llama3.2:3b
# Copy the model directory
cp -r ~/.ollama ./ollama-models
```

### 4. Docker images (if using Docker)

```bash
docker pull ollama/ollama:latest
docker pull postgres:16-alpine
docker pull prom/prometheus:latest
docker pull grafana/grafana:latest

docker save ollama/ollama:latest > ollama.tar
docker save postgres:16-alpine > postgres.tar
docker save prom/prometheus:latest > prometheus.tar
docker save grafana/grafana:latest > grafana.tar
```

---

## Transfer to Air-Gapped Server

Copy these to the target server via USB/secure transfer:
- `prowler/` directory (full repo)
- `offline-packages/` directory
- `ollama-models/` directory
- Docker `.tar` files (if using Docker)

---

## Install on Air-Gapped Server

### Option A: Direct Python (recommended for simplicity)

```bash
# Install Python packages from local cache
pip install --no-index --find-links=./offline-packages flask sqlalchemy psycopg2-binary httpx boto3

# Install Prowler
cd prowler
pip install --no-index --find-links=./offline-packages -r requirements.txt

# Install Ollama (download binary separately)
# https://github.com/ollama/ollama/releases — download the Linux binary
chmod +x ollama
sudo mv ollama /usr/local/bin/

# Load the model
mkdir -p ~/.ollama
cp -r ./ollama-models/* ~/.ollama/

# Start Ollama
ollama serve &

# Start Zuma
cd zuma-dashboard
python zuma.py
```

### Option B: Docker

```bash
# Load images
docker load < ollama.tar
docker load < postgres.tar
docker load < prometheus.tar
docker load < grafana.tar

# Start with docker-compose
docker compose up -d
```

---

## Configuration

### Database

Zuma uses SQLite by default (zero config). For production with Postgres:

```bash
export ZUMA_DATABASE_URL=postgresql://user:password@localhost:5432/zuma_db
```

### AI (Ollama)

Default connects to `http://localhost:11434`. No internet required once model is loaded.

```bash
# Verify model is available
ollama list
# Should show: llama3.2:3b
```

### Cloud Provider Credentials

Configure via the web UI at `http://localhost:5000/providers`.

For AWS in air-gapped environments:
- Use IAM access keys (not SSO/federation)
- Ensure the server can reach AWS API endpoints (or use VPC endpoints)

---

## Security Notes

- **No data leaves the server** — AI runs locally via Ollama
- **Groq fallback is disabled by default** — set `GROQ_FALLBACK_ENABLED=false` (default)
- **All AI calls are audited** — check `/api/health` and the `zuma_ai_audit_log` table
- **SQLite DB file** is at `zuma-dashboard/zuma.db` — back it up regularly
- **Logs** are structured JSON in production mode (`ZUMA_DEBUG=false`)

---

## Verification

```bash
# Check health
curl http://localhost:5000/api/health

# Check metrics
curl http://localhost:5000/metrics

# Check AI is working
curl http://localhost:5000/api/ai/chat \
  -H "Content-Type: application/json" \
  -d '{"message": "What is Zuma?"}'
```

---

## Updating

1. On internet machine: `git pull` the latest Prowler repo
2. Download new packages: `pip download -d ./offline-packages -r requirements.txt`
3. Transfer to air-gapped server
4. Install: `pip install --no-index --find-links=./offline-packages -r requirements.txt`
5. Restart: `python zuma.py`

Database migrations are automatic — tables are created/updated on startup.
