# ZUMA — Nigerian Government Cloud Security Platform

<p align="center">
  <img src="https://img.shields.io/badge/Built%20on-Prowler-9FD655?style=flat-square" />
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square" />
  <img src="https://img.shields.io/badge/License-Apache%202.0-green?style=flat-square" />
  <img src="https://img.shields.io/badge/Cloud-AWS%20%7C%20GCP%20%7C%20Azure-orange?style=flat-square" />
  <img src="https://img.shields.io/badge/AI-Groq%20%7C%20Ollama-purple?style=flat-square" />
</p>

> **ZUMA** is a production-grade Cloud Security Posture Management (CSPM) platform built for the Nigerian government on top of [Prowler](https://github.com/prowler-cloud/prowler). It extends Prowler with real-time threat detection, AI-powered analysis, Nigerian regulatory compliance (NITDA & NDPA 2023), and a modern no-code dashboard.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🛡 **Security Scanning** | 500+ checks across AWS, GCP, Azure, Kubernetes, GitHub via Prowler SDK |
| 🇳🇬 **Nigerian Compliance** | NITDA Cybersecurity Framework + NDPA 2023 built-in |
| 🧠 **UBA Engine** | User & Entity Behaviour Analytics with 0–100 risk scoring |
| ☁️ **Cloud Detections** | AWS GuardDuty, GCP SCC, Azure Defender — real-time polling |
| 🤖 **AI Assistant** | MCP tool-calling AI (Groq cloud or local Ollama for air-gap) |
| 📊 **Analytics** | Pass/fail charts, severity trends, region heatmaps, compliance drill-down |
| 🔒 **Auth** | bcrypt password hashing, RBAC (admin/analyst), first-time setup flow |
| 📦 **Resources Inventory** | All cloud resources with finding counts and severity |
| 🐳 **Docker Ready** | Full docker-compose with Postgres, Ollama, Prometheus, Grafana |
| ✈️ **Air-Gap Capable** | Runs fully offline with local AI — no data leaves your network |

---

## 🚀 Quick Start

### Requirements
- Python 3.10+
- pip

### Install & Run

```bash
git clone https://github.com/your-org/zuma-dashboard
cd zuma-dashboard
pip install -r requirements.txt
python zuma.py
```

Open http://localhost:5000 — you'll be guided through first-time setup to create your admin account.

### Docker

```bash
cp .env.docker .env
docker compose up -d
```

---

## 🏗 Architecture

```
zuma-dashboard/
├── zuma.py              # Entry point (Flask app + background scheduler)
├── config.py            # All settings from .env
├── db.py                # SQLAlchemy models (SQLite dev / Postgres prod)
├── services/
│   ├── scanner.py       # Prowler scan runner (venv SDK)
│   ├── uba.py           # UBA risk scoring engine
│   ├── guardduty.py     # AWS GuardDuty poller
│   ├── gcp_scc.py       # GCP Security Command Center poller
│   ├── azure_defender.py# Azure Defender poller
│   ├── ai.py            # AI chat with MCP tool-calling
│   ├── mcp_tools.py     # 5 MCP tools (alerts, entities, threats, detections, scans)
│   ├── compliance.py    # Compliance framework drill-down
│   ├── providers.py     # Cloud provider credential management
│   ├── auth.py          # Authentication & RBAC
│   └── encryption.py    # Credential encryption at rest
├── routes/
│   ├── main.py          # All Flask routes (45 endpoints)
│   └── metrics.py       # Prometheus /metrics endpoint
└── templates/           # 24 Jinja2 HTML templates
```

---

## 🇳🇬 Nigerian Compliance Frameworks

ZUMA includes two frameworks not available in standard Prowler:

- **NITDA Cybersecurity Framework** — National IT Development Agency guidelines for government IT systems (CC-1 through CC-5: IAM, Encryption, Audit Logging, Network Security, Incident Response)
- **NDPA 2023** — Nigeria Data Protection Act mapped to cloud controls (Sections 24–43: Data Security, Access Control, Audit, Breach Notification, Data Minimisation, Cross-border Transfer)

Available for AWS, GCP, and Azure.

---

## 🤖 AI Assistant

The AI uses **MCP (Model Context Protocol) tool-calling** — it queries your real security data before answering:

```
You: "What are my biggest risks?"
AI → calls get_threat_summary() → gets real data → answers with actual numbers
```

**Providers:**
- **Groq** (cloud, fast, free tier) — for testing
- **Ollama** (local, air-gap safe) — for production/government use

---

## 📊 Compliance Frameworks Supported

44 frameworks detected automatically from scan data including: NITDA, NDPA, CIS 6.0, ISO 27001:2022, PCI DSS 4.0, SOC 2, NIST CSF 2.0, GDPR, HIPAA, MITRE ATT&CK, and more.

---

## 🔧 Configuration

Copy `.env.docker` to `.env` and configure:

```bash
# Database (SQLite by default, Postgres for production)
ZUMA_DATABASE_URL=postgresql://user:pass@localhost:5432/zuma_db

# AI
GROQ_API_KEY=gsk_...          # Leave empty to use local Ollama
GROQ_FALLBACK_ENABLED=false   # Never enable in production

# Security
ZUMA_SECRET_KEY=change-me-in-production
```

---

## 🧪 Tests

```bash
python -m pytest tests/ -v
```

38 tests covering: auth, UBA engine, MCP tools, scanner, providers, rules, health.

---

## 📖 Documentation

See [Help & Documentation](/help) in the dashboard for detailed guides on every feature.

For offline/air-gap deployment: [OFFLINE_DEPLOY.md](OFFLINE_DEPLOY.md)

---

## 🤝 Contributing

Contributions welcome. Please open an issue first to discuss what you'd like to change.

---

## 📄 License

Apache License 2.0 — same as Prowler.

---

## 🙏 Built On

- [Prowler](https://github.com/prowler-cloud/prowler) — the world's most widely used open-source cloud security tool
- [Flask](https://flask.palletsprojects.com/) — web framework
- [SQLAlchemy](https://www.sqlalchemy.org/) — database ORM
- [Groq](https://groq.com/) / [Ollama](https://ollama.com/) — AI inference
