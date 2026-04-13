# ZUMA — Nigeria Government Cloud Security Platform
## Prowler Extension: Full Build Plan

> **Classification:** Internal Engineering Reference  
> **Target:** B2G — Federal Republic of Nigeria  
> **Stack:** Prowler SDK + API + UI + OpenUBA (selective) + LocalAI + Groq + MCP Server

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [What We Are Building](#2-what-we-are-building)
3. [Architecture](#3-architecture)
4. [What We Take From OpenUBA](#4-what-we-take-from-openuba)
5. [Phase 1 — GuardDuty Pollers](#5-phase-1--guardduty-pollers)
6. [Phase 2 — UBA Engine (Slim)](#6-phase-2--uba-engine-slim)
7. [Phase 3 — AI Layer](#7-phase-3--ai-layer)
8. [Phase 4 — Admin Dashboard](#8-phase-4--admin-dashboard)
9. [Phase 5 — Prowler CLI Runner (No-Code)](#9-phase-5--prowler-cli-runner-no-code)
10. [Phase 6 — NITDA & NDPA Compliance Frameworks](#10-phase-6--nitda--ndpa-compliance-frameworks)
11. [Phase 7 — MCP Tools Extension](#11-phase-7--mcp-tools-extension)
12. [Phase 8 — Docker Compose Wiring](#12-phase-8--docker-compose-wiring)
13. [Database Models Summary](#13-database-models-summary)
14. [Environment Variables](#14-environment-variables)
15. [File Creation Master List](#15-file-creation-master-list)
16. [Build Order](#16-build-order)

---

## 1. Project Overview

ZUMA is a B2G cloud security platform built on top of Prowler for the Nigerian government. Think Prisma Cloud — a unified cloud security posture management (CSPM) platform that gives government agencies full visibility into their cloud environments, compliance posture, and threat activity across AWS, GCP, and Azure.

It extends Prowler's existing security scanning capabilities with:

- Real-time threat detection across AWS, GCP, and Azure using native cloud detection services (GuardDuty, GCP SCC, Azure Defender)
- User and Entity Behaviour Analytics (UBA) to detect anomalous patterns from cloud events
- AI-powered analysis connected directly to the existing Prowler MCP Server — LocalAI (Ollama) is primary for data sovereignty, Groq is fallback for testing only
- A clean admin dashboard (like Prisma Cloud's UI) that lets operators run Prowler scans, view compliance posture, and investigate anomalies — no command line needed
- Nigerian regulatory compliance frameworks: **NITDA Cybersecurity Framework** and **NDPA (Nigeria Data Protection Act)**

The platform is designed to run fully on-premises or in a government-controlled cloud environment. No data is sent to external services unless the operator explicitly enables Groq as a fallback.

---

## 2. What We Are Building

| Component | Description |
|---|---|
| GuardDuty Pollers | Celery beat tasks that poll AWS EventBridge/GuardDuty, GCP SCC, and Azure Defender every 5 minutes |
| UBA Engine | Slim extraction from OpenUBA — anomaly detection, rule engine, alert firing — no Kubernetes, no Spark, no Elasticsearch |
| AI Router + MCP | AI (LocalAI primary, Groq fallback) connected to the existing Prowler MCP Server. The MCP server is the tool bridge — AI calls MCP tools to query findings, scans, anomalies, and compliance data |
| Admin Dashboard | New section in the existing Prowler UI — Prisma Cloud style. Cloud posture overview, compliance status, threat feed, UBA console, CLI runner, AI chat |
| CLI Runner | API endpoint + Celery task that runs `prowler <provider>` as a subprocess and streams output back to the UI |
| MCP Extension | New UBA + GuardDuty tools added to the existing MCP server tools directory |
| NITDA Compliance | New compliance framework JSON for NITDA Cybersecurity Framework mapped to existing Prowler checks |
| NDPA Compliance | New compliance framework JSON for Nigeria Data Protection Act mapped to existing Prowler checks |

---

## 3. Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                    ZUMA Admin Dashboard (UI)                     │
│                                                                    │
│  ┌─────────────┐  ┌──────────────┐  ┌──────────┐  ┌──────────┐  │
│  │ Threat Feed │  │  UBA Console │  │CLI Runner│  │ AI Chat  │  │
│  └──────┬──────┘  └──────┬───────┘  └────┬─────┘  └────┬─────┘  │
└─────────┼────────────────┼───────────────┼──────────────┼────────┘
          │                │               │              │
          ▼                ▼               ▼              ▼
┌─────────────────────────────────────────────────────────────────┐
│                     Prowler API (Django + Celery)                 │
│                                                                   │
│  /api/v1/dashboard/findings    /api/v1/dashboard/uba    /api/v1/dashboard/cli-run  │
│                                                                   │
│  ┌──────────────────────────────────────────────────────────┐    │
│  │                    Celery Workers                         │    │
│  │  poll_guardduty_aws  (every 5 min)                       │    │
│  │  poll_guardduty_gcp  (every 5 min)                       │    │
│  │  poll_guardduty_azure (every 5 min)                      │    │
│  │  run_prowler_cli     (on demand)                         │    │
│  └──────────────────────────────────────────────────────────┘    │
└──────────────────────────┬──────────────────────────────────────┘
                           │
          ┌────────────────┼────────────────┐
          ▼                ▼                ▼
   ┌─────────────┐  ┌────────────┐  ┌─────────────┐
   │  AWS        │  │  GCP       │  │  Azure      │
   │  GuardDuty  │  │  SCC       │  │  Defender   │
   │  EventBridge│  │  API       │  │  API        │
   └──────┬──────┘  └─────┬──────┘  └──────┬──────┘
          └───────────────┼────────────────┘
                          │ normalized findings
                          ▼
          ┌───────────────────────────────┐
          │     UBA Engine (slim)         │
          │  anomaly detection            │
          │  rule engine                  │
          │  alert firing                 │
          │  entity risk scoring          │
          └───────────────┬───────────────┘
                          │
                          ▼
          ┌───────────────────────────────┐
          │         AI Router             │
          │  1. LocalAI / Ollama (primary)│
          │  2. Groq API (fallback/test)  │
          │                               │
          │  via MCP Server tools         │
          └───────────────────────────────┘
```

---

## 4. What We Take From OpenUBA

OpenUBA is already in the repo at `/OpenUBA/`. It is a full platform with Kubernetes operators, Spark, Elasticsearch, Docker model runners, and a JupyterLab workspace. We do **not** need any of that.

### What we copy / extract

| OpenUBA File | What we use it for | Where it goes |
|---|---|---|
| `core/services/rule_engine.py` | Flow-based rule evaluation, alert deduplication | `api/src/backend/uba/rule_engine.py` |
| `core/anomaly.py` | Base anomaly job concept | Rewritten as a simple class |
| `core/db/models.py` | Alert, Rule, Anomaly model structure | New Django models in `api/src/backend/api/models.py` |
| `core/repositories/anomaly_repository.py` | Anomaly CRUD pattern | Adapted into Django ORM |

### What we do NOT take

- Kubernetes CRDs and operators
- Spark connector and data ingestion
- Elasticsearch connector
- Docker model runner containers
- JupyterLab workspace
- Model registry (HuggingFace, Kubeflow adapters)
- The full FastAPI app (`core/fastapi_app.py`)

### Our UBA approach

Instead of running OpenUBA as a separate service, we embed a slim UBA engine directly inside the Prowler API Django app. This means:

- No extra service to deploy
- Uses the same Postgres database already running for Prowler
- Uses the same Celery workers already running
- UBA anomalies and alerts are stored in the same DB as Prowler findings
- The existing Prowler RLS (Row Level Security) tenant isolation applies automatically

---

## 5. Phase 1 — GuardDuty Pollers

### Goal
Poll AWS GuardDuty, GCP Security Command Center, and Azure Defender for Cloud every 5 minutes using Celery beat. Normalize findings into a shared schema and store them in Postgres. Feed each finding into the UBA engine.

### 5.1 Shared Normalized Schema

Every finding from any cloud provider gets normalized into this structure before being stored or sent to UBA:

```python
{
    "id": "unique-finding-id",
    "provider": "aws" | "gcp" | "azure",
    "account_id": "123456789",
    "region": "us-east-1",
    "severity": "critical" | "high" | "medium" | "low" | "informational",
    "type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
    "title": "Human readable title",
    "description": "Full description",
    "resource_type": "IAMUser" | "Instance" | "S3Bucket" | ...,
    "resource_id": "arn:aws:iam::123:user/admin",
    "entity_id": "arn:aws:iam::123:user/admin",   # used by UBA
    "entity_type": "user" | "role" | "instance" | "bucket",
    "raw": { ... },   # original cloud provider payload
    "detected_at": "2025-01-01T00:00:00Z",
    "ingested_at": "2025-01-01T00:00:05Z",
}
```

### 5.2 Django Model

New model added to `api/src/backend/api/models.py`:

```python
class GuardDutyFinding(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE)
    provider = models.CharField(max_length=10)          # aws, gcp, azure
    account_id = models.CharField(max_length=64)
    region = models.CharField(max_length=64, blank=True)
    severity = models.CharField(max_length=20)
    finding_type = models.CharField(max_length=256)
    title = models.CharField(max_length=512)
    description = models.TextField(blank=True)
    resource_type = models.CharField(max_length=128, blank=True)
    resource_id = models.CharField(max_length=512, blank=True)
    entity_id = models.CharField(max_length=512, blank=True)
    entity_type = models.CharField(max_length=64, blank=True)
    raw = models.JSONField(default=dict)
    detected_at = models.DateTimeField()
    ingested_at = models.DateTimeField(auto_now_add=True)
    uba_processed = models.BooleanField(default=False)

    class Meta:
        indexes = [
            models.Index(fields=["tenant", "ingested_at"]),
            models.Index(fields=["tenant", "severity"]),
            models.Index(fields=["entity_id"]),
            models.Index(fields=["uba_processed"]),
        ]
```

### 5.3 AWS GuardDuty Poller

**File:** `api/src/backend/tasks/jobs/guardduty_aws.py`

Logic:
1. For each AWS provider configured in Prowler (from `Provider` model where `provider="aws"`), get credentials
2. Call `boto3` `guardduty.list_findings()` + `guardduty.get_findings()` for findings updated in the last 5 minutes
3. Also check EventBridge via CloudWatch Events for real-time delivery if configured
4. Normalize each finding to the shared schema
5. Upsert into `GuardDutyFinding` (skip duplicates by native finding ID)
6. For each new finding, call `ingest_to_uba(finding)`

Key boto3 calls:
```python
# List detectors first
detectors = guardduty.list_detectors()

# Get findings updated in last 5 min
findings = guardduty.list_findings(
    DetectorId=detector_id,
    FindingCriteria={
        "Criterion": {
            "updatedAt": {
                "GreaterThanOrEqual": int((now - timedelta(minutes=5)).timestamp() * 1000)
            }
        }
    }
)
```

### 5.4 GCP Security Command Center Poller

**File:** `api/src/backend/tasks/jobs/guardduty_gcp.py`

Logic:
1. For each GCP provider, use the stored service account credentials
2. Call GCP SCC API: `securitycenter.organizations.sources.findings.list` with `filter="state=ACTIVE AND eventTime>..."` 
3. Normalize to shared schema
4. Upsert and feed to UBA

Key GCP SCC call:
```python
from google.cloud import securitycenter

client = securitycenter.SecurityCenterClient(credentials=creds)
findings = client.list_findings(
    request={
        "parent": f"organizations/{org_id}/sources/-",
        "filter": f'state="ACTIVE" AND eventTime>"{five_min_ago.isoformat()}"',
    }
)
```

### 5.5 Azure Defender Poller

**File:** `api/src/backend/tasks/jobs/guardduty_azure.py`

Logic:
1. For each Azure provider, use stored credentials
2. Call Azure Security Center API: `GET /subscriptions/{sub}/providers/Microsoft.Security/alerts?api-version=2022-01-01`
3. Filter by `properties.timeGeneratedUtc` in last 5 minutes
4. Normalize to shared schema
5. Upsert and feed to UBA

### 5.6 Celery Beat Registration

**File:** `api/src/backend/tasks/jobs/guardduty_beat.py`

```python
from celery.schedules import crontab

GUARDDUTY_BEAT_SCHEDULE = {
    "guardduty-aws-poll": {
        "task": "tasks.jobs.guardduty_aws.poll_guardduty_aws",
        "schedule": crontab(minute="*/5"),
    },
    "guardduty-gcp-poll": {
        "task": "tasks.jobs.guardduty_gcp.poll_guardduty_gcp",
        "schedule": crontab(minute="*/5"),
    },
    "guardduty-azure-poll": {
        "task": "tasks.jobs.guardduty_azure.poll_guardduty_azure",
        "schedule": crontab(minute="*/5"),
    },
}
```

This dict gets merged into the existing `CELERY_BEAT_SCHEDULE` in `config/django/base.py`.

### 5.7 Deduplication Strategy

Each cloud provider gives findings a stable native ID:
- AWS: `finding["Id"]` (UUID from GuardDuty)
- GCP: `finding.name` (full resource path)
- Azure: `alert["id"]` (ARM resource ID)

We store this as `raw["native_id"]` and use `update_or_create(raw__native_id=native_id)` to avoid duplicates across poll cycles.


---

## 6. Phase 2 — UBA Engine (Slim)

### Goal
Detect anomalous behaviour patterns from the stream of GuardDuty findings. Score entities (users, roles, IPs, instances) by risk. Fire alerts when rules are triggered. All inside the Prowler API Django app — no separate service.

### 6.1 What "UBA" means here

For each cloud entity (an IAM user, a service account, a VM, an IP address), we track:
- How many findings have been generated against it
- The severity distribution of those findings
- Whether the finding types match known attack patterns (lateral movement, privilege escalation, data exfiltration)
- A rolling risk score (0–100) updated every time a new finding arrives

When the risk score crosses a threshold, or when a rule matches, an alert is fired.

### 6.2 Django Models for UBA

Added to `api/src/backend/api/models.py`:

```python
class UBAEntity(models.Model):
    """Tracks a cloud entity being monitored."""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE)
    entity_id = models.CharField(max_length=512)       # ARN, email, IP, etc.
    entity_type = models.CharField(max_length=64)      # user, role, instance, ip
    provider = models.CharField(max_length=10)
    risk_score = models.FloatField(default=0.0)
    finding_count = models.IntegerField(default=0)
    last_seen = models.DateTimeField(auto_now=True)
    first_seen = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = [["tenant", "entity_id", "provider"]]
        indexes = [models.Index(fields=["tenant", "risk_score"])]


class UBAAnomaly(models.Model):
    """A detected anomaly for an entity."""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE)
    entity = models.ForeignKey(UBAEntity, on_delete=models.CASCADE)
    anomaly_type = models.CharField(max_length=128)    # e.g. "privilege_escalation"
    risk_score = models.FloatField()
    details = models.JSONField(default=dict)
    source_finding = models.ForeignKey(
        GuardDutyFinding, on_delete=models.SET_NULL, null=True
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["tenant", "created_at"]),
            models.Index(fields=["entity", "created_at"]),
        ]


class UBAAlert(models.Model):
    """An alert fired by the rule engine."""
    SEVERITY_CHOICES = [
        ("critical", "Critical"), ("high", "High"),
        ("medium", "Medium"), ("low", "Low"),
    ]
    id = models.UUIDField(primary_key=True, default=uuid.uuid4)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE)
    entity = models.ForeignKey(UBAEntity, on_delete=models.CASCADE)
    anomaly = models.ForeignKey(UBAAnomaly, on_delete=models.SET_NULL, null=True)
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES)
    title = models.CharField(max_length=512)
    message = models.TextField()
    acknowledged = models.BooleanField(default=False)
    ai_explanation = models.TextField(blank=True)      # filled by AI router
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["tenant", "created_at"]),
            models.Index(fields=["tenant", "acknowledged"]),
        ]
```

### 6.3 Risk Scoring Logic

**File:** `api/src/backend/uba/risk_scorer.py`

Scoring rules (additive, capped at 100):

| Condition | Score Added |
|---|---|
| Finding severity = critical | +40 |
| Finding severity = high | +25 |
| Finding severity = medium | +10 |
| Finding severity = low | +3 |
| Finding type contains "PrivilegeEscalation" | +20 bonus |
| Finding type contains "Exfiltration" | +20 bonus |
| Finding type contains "LateralMovement" | +15 bonus |
| Finding type contains "Persistence" | +15 bonus |
| Same entity seen 3+ times in 1 hour | +10 |
| Same entity seen 5+ times in 1 hour | +20 |

Score decays by 10% every 24 hours if no new findings arrive (handled by a daily Celery task).

### 6.4 Anomaly Detection Logic

**File:** `api/src/backend/uba/anomaly_detector.py`

We map GuardDuty finding types to anomaly categories:

```python
FINDING_TYPE_TO_ANOMALY = {
    "PrivilegeEscalation": "privilege_escalation",
    "Exfiltration": "data_exfiltration",
    "LateralMovement": "lateral_movement",
    "Persistence": "persistence",
    "UnauthorizedAccess": "unauthorized_access",
    "Recon": "reconnaissance",
    "CryptoCurrency": "cryptomining",
    "Trojan": "malware",
    "Backdoor": "backdoor",
    "Impact": "impact",
}
```

For each incoming normalized finding:
1. Look up or create the `UBAEntity`
2. Update `risk_score` using `risk_scorer.py`
3. Map finding type to anomaly category
4. Create `UBAAnomaly` record
5. Pass anomaly to rule engine
6. If rule fires → create `UBAAlert`
7. If `risk_score > 70` → always create a high-severity alert regardless of rules

### 6.5 Rule Engine (from OpenUBA)

**File:** `api/src/backend/uba/rule_engine.py`

This is a direct adaptation of `OpenUBA/core/services/rule_engine.py` with:
- SQLAlchemy replaced with Django ORM
- `Alert` model replaced with `UBAAlert`
- `Rule` model replaced with a simple `UBARule` Django model
- Kubernetes/Docker execution removed entirely
- Same flow-graph DAG evaluation logic kept intact

`UBARule` model:
```python
class UBARule(models.Model):
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE)
    name = models.CharField(max_length=256)
    description = models.TextField(blank=True)
    enabled = models.BooleanField(default=True)
    # conditions stored as JSON: {"severity": ["critical","high"], "anomaly_types": [...], "min_risk": 60}
    conditions = models.JSONField(default=dict)
    alert_severity = models.CharField(max_length=20, default="high")
    alert_title = models.CharField(max_length=512)
    created_at = models.DateTimeField(auto_now_add=True)
```

Default rules seeded on first run:
- "Critical finding on any entity" → critical alert
- "3+ high findings on same entity in 1 hour" → high alert
- "Privilege escalation detected" → critical alert
- "Data exfiltration detected" → critical alert
- "Lateral movement detected" → high alert

### 6.6 Ingestion Entry Point

**File:** `api/src/backend/uba/ingest.py`

```python
def ingest_finding(finding: GuardDutyFinding, tenant_id: str):
    """
    Main entry point called by every GuardDuty poller.
    1. Upsert UBAEntity
    2. Update risk score
    3. Create UBAAnomaly
    4. Run rule engine
    5. Trigger AI explanation async (low priority Celery task)
    """
```

This is the single function all three pollers call after normalizing a finding.


---

## 7. Phase 3 — AI Layer

### Goal
Provide AI-powered analysis of findings and anomalies. The AI is connected to the **existing Prowler MCP Server** — this is the key integration point. The MCP server already has tools for scans, findings, compliance, providers, and resources. We extend it with UBA and GuardDuty tools. The AI calls these tools to answer questions and generate analysis.

LocalAI (Ollama-compatible) is the primary — all inference stays on-premises, which is a hard requirement for Nigerian government data sovereignty. Groq is the fallback used only for testing or when local AI is unavailable.

### 7.0 How AI + MCP Works Together

```
User asks: "What is the biggest threat right now?"
         ↓
    AI Router (LocalAI / Groq)
         ↓
    Prowler MCP Server  ←── already running, already has tools
         ↓
    MCP calls tools:
      ├─ prowler_app_list_scans        (existing)
      ├─ prowler_app_search_findings   (existing)
      ├─ prowler_app_list_compliance   (existing)
      ├─ uba_get_alerts                (new — Phase 6)
      └─ uba_get_threat_summary        (new — Phase 6)
         ↓
    AI synthesises tool results into a response
         ↓
    "The highest threat is IAM user admin-prod with risk score 95.
     3 critical GuardDuty findings in the last hour..."
```

The AI does not call the Prowler API directly. It only calls MCP tools. This is the existing Lighthouse architecture — we are extending it, not replacing it.

### 7.1 AI Router

**File:** `api/src/backend/ai/router.py`

The router is used in two places:
1. By the async `ai_enrichment.py` Celery task (auto-enriches alerts in background)
2. By the AI Chat panel in the UI (user-initiated questions via MCP)

```python
class AIRouter:
    """
    Tries LocalAI first. Falls back to Groq if local is unavailable.
    All prompts and responses are logged for audit.
    The AI is expected to call MCP tools to get data — it does not
    query the database directly.
    """
    def complete(self, prompt: str, system: str = "", tools: list = None) -> str:
        try:
            return self._local_complete(prompt, system, tools)
        except LocalAIUnavailableError:
            if settings.GROQ_FALLBACK_ENABLED:
                return self._groq_complete(prompt, system, tools)
            raise
```

### 7.2 LocalAI Client

**File:** `api/src/backend/ai/local_ai_client.py`

Uses the OpenAI-compatible REST API that Ollama exposes at `http://localhost:11434/v1` (or `http://local-ai:11434/v1` in Docker). Passes MCP tool definitions in the `tools` field so the model can make tool calls.

```python
import httpx

class LocalAIClient:
    def __init__(self):
        self.base_url = settings.LOCAL_AI_URL  # http://local-ai:11434/v1
        self.model = settings.LOCAL_AI_MODEL   # e.g. "llama3.2" or "mistral"
        self.timeout = 30

    def complete(self, prompt: str, system: str = "") -> str:
        response = httpx.post(
            f"{self.base_url}/chat/completions",
            json={
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0.2,
                "max_tokens": 512,
            },
            timeout=self.timeout,
        )
        response.raise_for_status()
        return response.json()["choices"][0]["message"]["content"]
```

### 7.3 Groq Client

**File:** `api/src/backend/ai/groq_client.py`

```python
import httpx

class GroqClient:
    def __init__(self):
        self.api_key = settings.GROQ_API_KEY
        self.model = settings.GROQ_MODEL  # e.g. "llama-3.3-70b-versatile"
        self.base_url = "https://api.groq.com/openai/v1"

    def complete(self, prompt: str, system: str = "") -> str:
        response = httpx.post(
            f"{self.base_url}/chat/completions",
            headers={"Authorization": f"Bearer {self.api_key}"},
            json={
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0.2,
                "max_tokens": 512,
            },
            timeout=30,
        )
        response.raise_for_status()
        return response.json()["choices"][0]["message"]["content"]
```

### 7.4 AI Prompts

**File:** `api/src/backend/ai/prompts.py`

Three prompt templates:

**1. Finding Explanation**
```
System: You are a cloud security analyst for the Nigerian government.
        Explain security findings in clear, non-technical language.
        Be concise. Maximum 3 sentences.

User: Explain this security finding:
      Type: {finding_type}
      Severity: {severity}
      Resource: {resource_id}
      Description: {description}
```

**2. Anomaly Analysis**
```
System: You are a threat analyst. Analyse user/entity behaviour anomalies.
        Focus on what the entity was doing, why it is suspicious,
        and what the likely attacker intent is.

User: Entity: {entity_id} (type: {entity_type})
      Risk Score: {risk_score}/100
      Anomaly Type: {anomaly_type}
      Recent Findings: {finding_summary}
      Analyse this behaviour.
```

**3. Remediation Suggestion**
```
System: You are a cloud security engineer. Provide specific,
        actionable remediation steps. Number each step.
        Maximum 5 steps.

User: Provider: {provider}
      Finding Type: {finding_type}
      Resource: {resource_type} — {resource_id}
      What should the security team do immediately?
```

### 7.5 Async AI Enrichment

When a `UBAAlert` is created, a low-priority Celery task is queued to:
1. Call `AIRouter.complete()` with the anomaly analysis prompt
2. Store the result in `UBAAlert.ai_explanation`
3. The UI polls for this field and shows a loading state until it arrives

**File:** `api/src/backend/tasks/jobs/ai_enrichment.py`

```python
@shared_task(queue="low_priority")
def enrich_alert_with_ai(alert_id: str, tenant_id: str):
    alert = UBAAlert.objects.get(id=alert_id, tenant_id=tenant_id)
    router = AIRouter()
    explanation = router.complete(
        prompt=build_anomaly_prompt(alert),
        system=ANOMALY_ANALYSIS_SYSTEM_PROMPT,
    )
    alert.ai_explanation = explanation
    alert.save(update_fields=["ai_explanation"])
```

### 7.6 AI Audit Log

Every AI call (prompt + response + model used + latency) is logged to a `AIAuditLog` Django model. This is a government requirement — all AI decisions must be auditable.

```python
class AIAuditLog(models.Model):
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE)
    model_used = models.CharField(max_length=128)   # "local/llama3.2" or "groq/llama-3.3"
    prompt_hash = models.CharField(max_length=64)   # SHA256 of prompt, not the prompt itself
    response_preview = models.CharField(max_length=256)
    latency_ms = models.IntegerField()
    used_fallback = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
```

Note: We store a hash of the prompt, not the raw prompt, to avoid storing potentially sensitive finding data in a separate table. The full context is already in `UBAAlert`.


---

## 8. Phase 4 — Admin Dashboard

### Goal
A new section in the existing Prowler Next.js UI styled like Prisma Cloud — clean, data-dense, government-appropriate. Operators get full cloud security posture visibility, compliance status, threat activity, and UBA in one place. No command line needed.

### 8.1 New Routes

All new pages live under `ui/app/(prowler)/dashboard/`:

| Route | Page | Description |
|---|---|---|
| `/dashboard` | `page.tsx` | Main overview — cloud posture score, compliance summary, live threat feed |
| `/dashboard/threats` | `threats/page.tsx` | Full threat timeline with filters |
| `/dashboard/uba` | `uba/page.tsx` | UBA console — entity list, risk scores, anomaly history |
| `/dashboard/uba/[entityId]` | `uba/[entityId]/page.tsx` | Single entity deep-dive |
| `/dashboard/guardduty` | `guardduty/page.tsx` | GuardDuty findings per cloud provider |
| `/dashboard/compliance` | `compliance/page.tsx` | NITDA + NDPA + all other frameworks status |
| `/dashboard/cli-runner` | `cli-runner/page.tsx` | Run Prowler CLI checks from UI |
| `/dashboard/ai-chat` | `ai-chat/page.tsx` | AI assistant panel (via MCP) |

### 8.2 Dashboard Overview Page (`/dashboard`)

Layout styled like Prisma Cloud — clean cards, status indicators, no clutter:

```
┌─────────────────────────────────────────────────────────────┐
│  CLOUD POSTURE SCORE  │  ACTIVE ALERTS  │  COMPLIANCE STATUS      │
│       74 / 100        │      14         │  NITDA: 68%  NDPA: 71%  │
│   [NEEDS ATTENTION]   │  ↑ 3 new        │  CIS: 82%               │
├──────────────────┴─────────────────┴────────────────────────┤
│                                                              │
│  LIVE THREAT FEED                    SEVERITY HEATMAP        │
│  ┌──────────────────────────────┐   ┌──────────────────┐    │
│  │ 14:32 CRITICAL               │   │  AWS  GCP  Azure │    │
│  │ Privilege escalation         │   │  ███  ██   █     │    │
│  │ entity: arn:aws:iam::user/x  │   │  Critical        │    │
│  │ [Investigate] [Explain AI]   │   │  ██   █    ██    │    │
│  │──────────────────────────────│   │  High            │    │
│  │ 14:28 HIGH                   │   └──────────────────┘    │
│  │ Unauthorized API call        │                            │
│  └──────────────────────────────┘                            │
│                                                              │
│  TOP RISKY ENTITIES                  RECENT PROWLER SCANS   │
│  ┌──────────────────────────────┐   ┌──────────────────┐    │
│  │ user/admin-prod    95/100    │   │ AWS scan  PASS   │    │
│  │ 10.0.0.45          72/100   │   │ GCP scan  FAIL   │    │
│  │ role/lambda-exec   61/100   │   │ [Run New Scan]   │    │
│  └──────────────────────────────┘   └──────────────────┘    │
└─────────────────────────────────────────────────────────────┘
```

### 8.3 New UI Components

All components go in `ui/components/dashboard/`:

| Component | File | Description |
|---|---|---|
| ThreatScoreCard | `ThreatScoreCard.tsx` | Big number card showing overall threat score |
| LiveThreatFeed | `LiveThreatFeed.tsx` | Auto-refreshing list of latest alerts (polls every 15s) |
| SeverityHeatmap | `SeverityHeatmap.tsx` | Grid showing finding counts by provider × severity |
| EntityRiskTable | `EntityRiskTable.tsx` | Sortable table of entities with risk scores |
| AnomalyTimeline | `AnomalyTimeline.tsx` | Chronological anomaly chart for a single entity |
| GuardDutyFeed | `GuardDutyFeed.tsx` | Filterable table of raw GuardDuty findings |
| CliRunner | `CliRunner.tsx` | Form + streaming output terminal for Prowler CLI |
| AIExplanationPanel | `AIExplanationPanel.tsx` | Shows AI explanation with loading skeleton |
| AIChatPanel | `AIChatPanel.tsx` | Full chat interface with message history |

### 8.4 Live Threat Feed Implementation

The `LiveThreatFeed` component polls `GET /api/v1/dashboard/alerts?limit=20&ordering=-created_at` every 15 seconds using `setInterval`. When a new alert arrives (detected by comparing the latest `id` with the previous fetch), it animates in at the top of the list with a red flash.

No WebSocket needed for MVP — simple polling is sufficient and easier to deploy in government network environments where WebSocket proxying may be restricted.

### 8.5 UBA Entity Deep-Dive Page

The `/dashboard/uba/[entityId]` page shows:
- Entity metadata (type, provider, first/last seen)
- Risk score gauge (0–100) with colour coding
- Timeline chart of risk score over last 7 days
- List of all anomalies with timestamps and types
- List of all source GuardDuty findings
- AI explanation for each alert (with "Regenerate" button)
- "Acknowledge All" button to mark alerts as reviewed

### 8.6 Navigation Integration

Add dashboard section to the existing sidebar in `ui/lib/menu-list.ts`:

```typescript
{
  groupLabel: "Cloud Security",
  menus: [
    { href: "/dashboard", label: "Overview", icon: LayoutDashboard },
    { href: "/dashboard/threats", label: "Threat Feed", icon: Activity },
    { href: "/dashboard/uba", label: "UBA Console", icon: Users },
    { href: "/dashboard/guardduty", label: "Cloud Detections", icon: Cloud },
    { href: "/dashboard/compliance", label: "Compliance", icon: ClipboardCheck },
    { href: "/dashboard/cli-runner", label: "CLI Runner", icon: Terminal },
    { href: "/dashboard/ai-chat", label: "AI Assistant", icon: Bot },
  ]
}
```

### 8.7 API Actions (Next.js Server Actions)

New action files under `ui/actions/dashboard/`:

| File | Actions |
|---|---|
| `alerts.ts` | `getAlerts`, `acknowledgeAlert`, `getAlertById` |
| `entities.ts` | `getEntities`, `getEntityById`, `getEntityAnomalies` |
| `guardduty.ts` | `getGuardDutyFindings`, `getGuardDutyStats` |
| `cli-runner.ts` | `triggerCliRun`, `getCliRunStatus`, `getCliRunOutput` |
| `ai-chat.ts` | `sendChatMessage`, `getChatHistory` |
| `compliance.ts` | `getNITDAStatus`, `getNDPAStatus`, `getComplianceOverview` |


---

## 9. Phase 5 — Prowler CLI Runner (No-Code)

### Goal
Let operators trigger Prowler security scans from the dashboard without touching a terminal. Select provider, choose checks or compliance framework, hit Run — see streaming output in the browser.

### 9.1 API Endpoint

**File:** `api/src/backend/api/v1/dashboard_views.py`

```
POST /api/v1/dashboard/cli-run
{
    "provider": "aws",
    "provider_id": "<uuid of configured provider>",
    "checks": ["iam_root_hardware_mfa_enabled", "s3_bucket_public_access"],
    "compliance": null,       // or "cis_2.0_aws"
    "output_formats": ["json"]
}

Response:
{
    "task_id": "<celery-task-uuid>",
    "status": "queued"
}
```

```
GET /api/v1/dashboard/cli-run/{task_id}/status
{
    "task_id": "...",
    "status": "running" | "completed" | "failed",
    "output_lines": ["[INFO] Starting scan...", "..."],
    "findings_count": 42,
    "started_at": "...",
    "completed_at": null
}
```

### 9.2 Celery Task

**File:** `api/src/backend/tasks/jobs/cli_runner.py`

```python
@shared_task(bind=True, queue="scans")
def run_prowler_cli(self, tenant_id, provider, checks, compliance, output_formats, provider_credentials):
    """
    Runs prowler CLI as a subprocess.
    Captures stdout line by line and stores in Redis for streaming.
    """
    cmd = ["python", "prowler-cli.py", provider]

    if checks:
        cmd += ["--checks"] + checks
    if compliance:
        cmd += ["--compliance", compliance]

    # Write credentials to a temp file, pass via env
    env = build_provider_env(provider, provider_credentials)

    process = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
        cwd=PROWLER_ROOT,
    )

    output_lines = []
    for line in process.stdout:
        output_lines.append(line.rstrip())
        # Store in Redis so the status endpoint can stream it
        cache.set(f"cli_run:{self.request.id}:output", output_lines, timeout=3600)

    process.wait()
    return {
        "exit_code": process.returncode,
        "lines": len(output_lines),
    }
```

### 9.3 CLI Runner UI Component

**File:** `ui/components/dashboard/CliRunner.tsx`

The component has three states:

**State 1 — Configuration Form**
- Provider dropdown (populated from existing configured providers)
- Check selector (multi-select, searchable, loaded from `prowler <provider> --list-checks`)
- OR compliance framework dropdown
- "Run Scan" button

**State 2 — Running**
- Animated terminal window showing streaming output lines
- Progress indicator
- "Cancel" button (sends DELETE to the task endpoint)

**State 3 — Complete**
- Summary: X findings, Y passed, Z failed
- Link to full findings in the Prowler findings view
- "Run Again" button

The component polls `GET /api/v1/dashboard/cli-run/{task_id}/status` every 2 seconds while running.

### 9.4 Security Considerations for CLI Runner

This is a government platform — running arbitrary CLI commands from a web UI is a significant attack surface. Mitigations:

1. **Allowlist only** — `checks` parameter is validated against the known check list. No arbitrary strings accepted.
2. **Provider credentials never in URL** — credentials are fetched server-side from the existing `ProviderSecret` model using the `provider_id`.
3. **Temp credential files** — written to a tmpfs mount, deleted immediately after the process exits.
4. **RBAC** — only users with `admin` or `security_analyst` role can trigger CLI runs.
5. **Rate limiting** — maximum 1 concurrent CLI run per tenant.
6. **Audit log** — every CLI run is logged with the user who triggered it, the parameters, and the result.


---

## 10. Phase 6 — NITDA & NDPA Compliance Frameworks

### Goal
Add two Nigerian regulatory compliance frameworks to Prowler so government agencies can measure their cloud posture against local law and policy — not just international standards.

### 10.1 NITDA Cybersecurity Framework

**NITDA** is the National Information Technology Development Agency. Their cybersecurity framework covers IT governance, access control, data protection, incident response, and audit requirements for Nigerian government and public sector organisations.

**File:** `prowler/compliance/aws/nitda_cybersecurity_framework_aws.json`

Structure follows the exact same JSON schema as existing frameworks like `gdpr_aws.json`:

```json
{
  "Framework": "NITDA-Cybersecurity-Framework",
  "Name": "NITDA Cybersecurity Framework",
  "Version": "1.0",
  "Provider": "AWS",
  "Description": "The National Information Technology Development Agency (NITDA) Cybersecurity Framework provides guidelines for securing information systems in Nigerian government and public sector organisations. It covers IT governance, access control, data protection, incident response, and audit requirements.",
  "Requirements": [
    {
      "Id": "nitda_cc_1",
      "Name": "CC-1: Identity and Access Management",
      "Description": "Organisations must implement strong identity and access management controls including MFA, least privilege, and regular access reviews.",
      "Checks": [
        "iam_root_hardware_mfa_enabled",
        "iam_root_mfa_enabled",
        "iam_no_root_access_key",
        "iam_user_mfa_enabled_console_access",
        "iam_aws_attached_policy_no_administrative_privileges",
        "iam_customer_attached_policy_no_administrative_privileges",
        "iam_rotate_access_key_90_days",
        "iam_user_accesskey_unused",
        "iam_user_console_access_unused"
      ]
    },
    {
      "Id": "nitda_cc_2",
      "Name": "CC-2: Data Protection and Encryption",
      "Description": "All sensitive government data must be encrypted at rest and in transit.",
      "Checks": [
        "s3_bucket_default_encryption",
        "s3_bucket_secure_transport_policy",
        "rds_instance_storage_encrypted",
        "ec2_ebs_volume_encryption",
        "kms_cmk_rotation_enabled",
        "cloudtrail_kms_encryption_enabled",
        "dynamodb_tables_kms_cmk_encryption_enabled",
        "efs_encryption_at_rest_enabled"
      ]
    },
    {
      "Id": "nitda_cc_3",
      "Name": "CC-3: Audit Logging and Monitoring",
      "Description": "All system activities must be logged and monitored. Logs must be tamper-proof and retained for a minimum of 1 year.",
      "Checks": [
        "cloudtrail_multi_region_enabled",
        "cloudtrail_log_file_validation_enabled",
        "cloudtrail_cloudwatch_logging_enabled",
        "cloudtrail_logs_s3_bucket_access_logging_enabled",
        "config_recorder_all_regions_enabled",
        "vpc_flow_logs_enabled",
        "s3_bucket_server_access_logging_enabled"
      ]
    },
    {
      "Id": "nitda_cc_4",
      "Name": "CC-4: Network Security",
      "Description": "Network perimeters must be secured. Public exposure of sensitive resources must be minimised.",
      "Checks": [
        "ec2_securitygroup_default_restrict_traffic",
        "ec2_securitygroup_allow_ingress_from_internet_to_port_22",
        "ec2_securitygroup_allow_ingress_from_internet_to_port_3389",
        "s3_bucket_public_access",
        "rds_instance_no_public_access",
        "ec2_instance_public_ip",
        "vpc_flow_logs_enabled"
      ]
    },
    {
      "Id": "nitda_cc_5",
      "Name": "CC-5: Incident Response and Recovery",
      "Description": "Organisations must have backup and recovery capabilities and be able to detect and respond to incidents.",
      "Checks": [
        "rds_instance_backup_enabled",
        "dynamodb_tables_pitr_enabled",
        "s3_bucket_versioning_enabled",
        "guardduty_is_enabled",
        "securityhub_enabled",
        "cloudwatch_alarm_actions_enabled"
      ]
    }
  ]
}
```

Also create for GCP and Azure:
- `prowler/compliance/gcp/nitda_cybersecurity_framework_gcp.json`
- `prowler/compliance/azure/nitda_cybersecurity_framework_azure.json`

### 10.2 NDPA — Nigeria Data Protection Act

**NDPA** (2023) is Nigeria's primary data protection law, similar in scope to GDPR. It is enforced by the Nigeria Data Protection Commission (NDPC). It applies to any organisation processing personal data of Nigerian citizens.

**File:** `prowler/compliance/aws/ndpa_2023_aws.json`

Key articles mapped to checks:

| NDPA Article | Topic | Key Checks |
|---|---|---|
| Section 24 | Data Security | Encryption at rest, encryption in transit, KMS key rotation |
| Section 25 | Access Control | IAM MFA, least privilege, no root access keys |
| Section 26 | Audit and Records | CloudTrail multi-region, log file validation, Config recorder |
| Section 27 | Data Breach Notification | GuardDuty enabled, SecurityHub enabled, CloudWatch alarms |
| Section 34 | Data Minimisation | S3 public access blocked, no public RDS, no public EC2 |
| Section 43 | Cross-border Transfer | S3 bucket policies, CloudFront HTTPS, ACM certificate expiry |

Also create for GCP and Azure:
- `prowler/compliance/gcp/ndpa_2023_gcp.json`
- `prowler/compliance/azure/ndpa_2023_azure.json`

### 10.3 Dashboard Compliance Page

The `/dashboard/compliance` page shows NITDA and NDPA prominently at the top, above the international frameworks. Each framework shows:
- Pass/fail percentage
- Number of failing checks
- Download report button
- "Run scan for this framework" button (triggers CLI runner)

### 10.4 Registration in Prowler

No code changes needed. Prowler auto-discovers compliance JSON files from the `prowler/compliance/<provider>/` directories. Once the JSON files are placed there, they are available via:
```bash
prowler aws --list-compliance        # shows nitda_cybersecurity_framework_aws
prowler aws --compliance nitda_cybersecurity_framework_aws
```

---

## 11. Phase 7 — MCP Tools Extension

### Goal
Extend the existing Prowler MCP Server with UBA-specific tools so the AI assistant (Lighthouse and the dashboard AI Chat) can query anomalies, explain alerts, and suggest remediations using structured tool calls.

### 11.1 New MCP Tool File

**File:** `mcp_server/prowler_mcp_server/prowler_app/tools/uba_tools.py`

This file registers new tools on the existing `app_mcp_server` FastMCP instance. It follows the exact same pattern as the existing tools in `prowler_app/tools/`.

### 11.2 Tools to Add

**Tool 1: `get_uba_alerts`**
```python
@app_mcp_server.tool()
async def get_uba_alerts(
    tenant_id: str,
    severity: str = "all",
    limit: int = 10,
    acknowledged: bool = False,
) -> list[dict]:
    """
    Get recent UBA alerts for a tenant.
    Returns alerts with entity info, anomaly type, risk score, and AI explanation.
    """
```

**Tool 2: `get_entity_risk_profile`**
```python
@app_mcp_server.tool()
async def get_entity_risk_profile(
    tenant_id: str,
    entity_id: str,
) -> dict:
    """
    Get the full risk profile for a cloud entity.
    Returns risk score, anomaly history, finding count, and behaviour summary.
    """
```

**Tool 3: `explain_guardduty_finding`**
```python
@app_mcp_server.tool()
async def explain_guardduty_finding(
    finding_id: str,
    tenant_id: str,
) -> str:
    """
    Get an AI explanation for a specific GuardDuty finding.
    Calls the AI router and returns a plain-language explanation.
    """
```

**Tool 4: `get_threat_summary`**
```python
@app_mcp_server.tool()
async def get_threat_summary(
    tenant_id: str,
    hours: int = 24,
) -> dict:
    """
    Get a summary of the threat landscape for the last N hours.
    Returns: total alerts, critical count, top risky entities, top finding types.
    """
```

**Tool 5: `acknowledge_alert`**
```python
@app_mcp_server.tool()
async def acknowledge_alert(
    alert_id: str,
    tenant_id: str,
    note: str = "",
) -> dict:
    """
    Acknowledge a UBA alert, optionally with an analyst note.
    """
```

### 11.3 MCP Server Registration

The new tools file is auto-discovered by the existing `tool_loader.py` in `prowler_app/utils/`. No changes needed to `server.py` — the loader scans the `tools/` directory automatically.

### 11.4 AI Chat Panel Integration

The `/dashboard/ai-chat` page connects to the MCP server via the existing Lighthouse infrastructure. The MCP server already has tools for scans, findings, compliance, providers, attack paths, and resources. Our new UBA tools extend that. The AI assistant can:
- Answer questions like "What is the current threat level?"
- Investigate specific entities: "Tell me about user/admin-prod"
- Explain findings: "What does this GuardDuty finding mean?"
- Check compliance: "Are we compliant with NITDA CC-3?"
- Suggest actions: "What should I do about the privilege escalation alert?"

The chat uses the same `AIRouter` — LocalAI primary, Groq fallback. The AI calls MCP tools to get real data before answering.


---

## 12. Phase 8 — Docker Compose Wiring

### Goal
Add LocalAI (Ollama) to the existing `docker-compose.yml` so the full stack runs with a single `docker compose up`. No Kubernetes. No Spark. No Elasticsearch.

### 11.1 Services to Add

**LocalAI (Ollama)**
```yaml
local-ai:
  image: ollama/ollama:latest
  container_name: prowler-local-ai
  ports:
    - "11434:11434"
  volumes:
    - ollama_models:/root/.ollama
  environment:
    - OLLAMA_KEEP_ALIVE=24h
  restart: unless-stopped
  # GPU support (optional, for faster inference on government servers with GPU)
  # deploy:
  #   resources:
  #     reservations:
  #       devices:
  #         - driver: nvidia
  #           count: 1
  #           capabilities: [gpu]
```

**Model Pull on Startup**

A one-shot init container that pulls the default model:
```yaml
local-ai-init:
  image: ollama/ollama:latest
  depends_on:
    - local-ai
  entrypoint: >
    sh -c "sleep 5 && ollama pull ${LOCAL_AI_MODEL:-llama3.2:3b}"
  environment:
    - OLLAMA_HOST=http://local-ai:11434
  restart: "no"
```

### 11.2 Updated `.env` File

New variables to add to the existing `.env`:

```bash
# AI Configuration
LOCAL_AI_URL=http://local-ai:11434/v1
LOCAL_AI_MODEL=llama3.2:3b
GROQ_API_KEY=                          # leave empty to disable Groq fallback
GROQ_MODEL=llama-3.3-70b-versatile
GROQ_FALLBACK_ENABLED=false            # set to true only for testing

# GuardDuty Polling
GUARDDUTY_POLL_INTERVAL_MINUTES=5
GUARDDUTY_LOOKBACK_MINUTES=10          # overlap window to avoid missing findings

# UBA Configuration
UBA_RISK_DECAY_HOURS=24
UBA_CRITICAL_THRESHOLD=80              # risk score above this = critical alert
UBA_HIGH_THRESHOLD=60
UBA_AI_ENRICHMENT_ENABLED=true
UBA_AI_ENRICHMENT_QUEUE=low_priority

# CLI Runner
PROWLER_CLI_MAX_CONCURRENT_RUNS=1
PROWLER_CLI_TIMEOUT_SECONDS=3600
```

### 11.3 Volume Additions

```yaml
volumes:
  ollama_models:        # persists downloaded AI models across restarts
    driver: local
```

### 11.4 Network

All new services join the existing `prowler` Docker network. No new networks needed.

### 11.5 Celery Worker Queue Configuration

The existing Celery worker needs to handle the new `low_priority` queue for AI enrichment. Update the worker start command:

```bash
# Before
python -m celery -A config.celery worker -l info -E

# After
python -m celery -A config.celery worker -l info -E -Q celery,scans,low_priority
```

Or add a dedicated low-priority worker in docker-compose:
```yaml
api-worker-low:
  <<: *api-worker-base
  command: python -m celery -A config.celery worker -l info -E -Q low_priority -c 2
```

---

## 13. Database Models Summary

All new Django models and their migration order:

| Migration | Models Added |
|---|---|
| `0088_guardduty_findings.py` | `GuardDutyFinding` |
| `0089_uba_entities.py` | `UBAEntity` |
| `0090_uba_anomalies.py` | `UBAAnomaly` |
| `0091_uba_alerts.py` | `UBAAlert`, `UBARule` |
| `0092_ai_audit_log.py` | `AIAuditLog` |
| `0093_cli_run_log.py` | `CLIRunLog` |

`CLIRunLog` tracks every CLI runner invocation:
```python
class CLIRunLog(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4)
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE)
    triggered_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)
    provider = models.CharField(max_length=10)
    checks = models.JSONField(default=list)
    compliance = models.CharField(max_length=128, blank=True)
    celery_task_id = models.CharField(max_length=64)
    status = models.CharField(max_length=20, default="queued")
    findings_count = models.IntegerField(null=True)
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True)
```

---

## 14. Environment Variables

Complete reference of all new environment variables:

| Variable | Default | Description |
|---|---|---|
| `LOCAL_AI_URL` | `http://local-ai:11434/v1` | Ollama/LocalAI base URL |
| `LOCAL_AI_MODEL` | `llama3.2:3b` | Model to use for inference |
| `GROQ_API_KEY` | _(empty)_ | Groq API key — leave empty to disable |
| `GROQ_MODEL` | `llama-3.3-70b-versatile` | Groq model name |
| `GROQ_FALLBACK_ENABLED` | `false` | Enable Groq when local AI fails |
| `GUARDDUTY_POLL_INTERVAL_MINUTES` | `5` | How often to poll cloud providers |
| `GUARDDUTY_LOOKBACK_MINUTES` | `10` | Lookback window per poll cycle |
| `UBA_RISK_DECAY_HOURS` | `24` | Hours before risk score starts decaying |
| `UBA_CRITICAL_THRESHOLD` | `80` | Risk score for critical auto-alert |
| `UBA_HIGH_THRESHOLD` | `60` | Risk score for high auto-alert |
| `UBA_AI_ENRICHMENT_ENABLED` | `true` | Whether to enrich alerts with AI |
| `PROWLER_CLI_MAX_CONCURRENT_RUNS` | `1` | Max parallel CLI runs per tenant |
| `PROWLER_CLI_TIMEOUT_SECONDS` | `3600` | CLI run timeout |
| `NEO4J_HOST` | `neo4j` | Already exists — for attack paths |
| `NEO4J_PORT` | `7687` | Already exists |


---

## 15. File Creation Master List

### New Python Files (API / Backend)

```
api/src/backend/
├── uba/
│   ├── __init__.py
│   ├── ingest.py                    # main entry point for all pollers
│   ├── risk_scorer.py               # entity risk scoring logic
│   ├── anomaly_detector.py          # finding type → anomaly category mapping
│   └── rule_engine.py               # adapted from OpenUBA, Django ORM version
│
├── ai/
│   ├── __init__.py
│   ├── router.py                    # tries local, falls back to Groq
│   ├── local_ai_client.py           # Ollama-compatible client
│   ├── groq_client.py               # Groq API client
│   └── prompts.py                   # all prompt templates
│
├── tasks/jobs/
│   ├── guardduty_aws.py             # AWS GuardDuty + EventBridge poller
│   ├── guardduty_gcp.py             # GCP SCC poller
│   ├── guardduty_azure.py           # Azure Defender poller
│   ├── guardduty_beat.py            # beat schedule definitions
│   ├── ai_enrichment.py             # async AI explanation task
│   └── cli_runner.py                # Prowler CLI subprocess task
│
└── api/migrations/
    ├── 0088_guardduty_findings.py
    ├── 0089_uba_entities.py
    ├── 0090_uba_anomalies.py
    ├── 0091_uba_alerts.py
    ├── 0092_ai_audit_log.py
    └── 0093_cli_run_log.py
```

### Modified Python Files (API / Backend)

```
api/src/backend/
├── api/models.py                    # add GuardDutyFinding, UBAEntity, UBAAnomaly,
│                                    # UBAAlert, UBARule, AIAuditLog, CLIRunLog
├── api/v1/urls.py                   # add dashboard URL patterns
├── api/v1/dashboard_views.py              # new file: all dashboard DRF views
├── config/django/base.py            # merge GUARDDUTY_BEAT_SCHEDULE into CELERY_BEAT_SCHEDULE
└── config/celery.py                 # add low_priority queue
```

### New MCP Server Files

```
mcp_server/prowler_mcp_server/prowler_app/tools/
└── uba_tools.py                     # 5 new MCP tools for UBA
```

### New UI Files

```
ui/
├── app/(prowler)/dashboard/
│   ├── page.tsx                     # dashboard overview
│   ├── threats/
│   │   └── page.tsx                 # threat timeline
│   ├── uba/
│   │   ├── page.tsx                 # UBA entity list
│   │   └── [entityId]/
│   │       └── page.tsx             # entity deep-dive
│   ├── guardduty/
│   │   └── page.tsx                 # GuardDuty findings
│   ├── cli-runner/
│   │   └── page.tsx                 # CLI runner
│   └── ai-chat/
│       └── page.tsx                 # AI chat
│
├── components/dashboard/
│   ├── ThreatScoreCard.tsx
│   ├── LiveThreatFeed.tsx
│   ├── SeverityHeatmap.tsx
│   ├── EntityRiskTable.tsx
│   ├── AnomalyTimeline.tsx
│   ├── GuardDutyFeed.tsx
│   ├── CliRunner.tsx
│   ├── AIExplanationPanel.tsx
│   └── AIChatPanel.tsx
│
├── actions/dashboard/
│   ├── alerts.ts
│   ├── entities.ts
│   ├── guardduty.ts
│   ├── cli-runner.ts
│   └── ai-chat.ts
│
└── types/
    └── dashboard.ts                       # TypeScript types for all dashboard data
```

### Modified UI Files

```
ui/
├── lib/menu-list.ts                 # add Cloud Security navigation group
└── types/index.ts                   # re-export dashboard types
```

### Docker / Config Files

```
docker-compose.yml                   # add local-ai, local-ai-init services, ollama_models volume
.env                                 # add new env vars (see section 14)
```

### New Compliance Framework Files

```
prowler/compliance/
├── aws/
│   ├── nitda_cybersecurity_framework_aws.json
│   └── ndpa_2023_aws.json
├── gcp/
│   ├── nitda_cybersecurity_framework_gcp.json
│   └── ndpa_2023_gcp.json
└── azure/
    ├── nitda_cybersecurity_framework_azure.json
    └── ndpa_2023_azure.json
```

---

## 16. Build Order

Follow this exact order. Each phase depends on the previous.

### Step 1 — Compliance Frameworks (Quick Win)
1. Write `nitda_cybersecurity_framework_aws.json`
2. Write `ndpa_2023_aws.json`
3. Run `prowler aws --list-compliance` to verify they appear
4. Write GCP and Azure variants
5. Test a scan: `prowler aws --compliance nitda_cybersecurity_framework_aws`

### Step 2 — Database Foundation
1. Add all new models to `api/src/backend/api/models.py`
2. Generate and run migrations 0088–0093
3. Verify tables exist in Postgres

### Step 3 — UBA Engine
1. Create `api/src/backend/uba/` package
2. Write `risk_scorer.py`
3. Write `anomaly_detector.py`
4. Adapt `rule_engine.py` from OpenUBA
5. Write `ingest.py` tying them together
6. Seed default `UBARule` records via a Django management command

### Step 4 — GuardDuty Pollers
1. Write `guardduty_aws.py` — test with a real AWS account
2. Write `guardduty_gcp.py`
3. Write `guardduty_azure.py`
4. Write `guardduty_beat.py` and register in `base.py`
5. Verify findings appear in `GuardDutyFinding` table after 5 minutes

### Step 5 — AI Layer
1. Add Ollama to `docker-compose.yml`, pull `llama3.2:3b`
2. Write `local_ai_client.py` and test with a simple prompt
3. Write `groq_client.py` and test with Groq API key
4. Write `router.py` with fallback logic
5. Write `prompts.py`
6. Write `ai_enrichment.py` Celery task
7. Verify `UBAAlert.ai_explanation` gets populated after an alert fires

### Step 6 — API Endpoints
1. Write `api/v1/dashboard_views.py` with all dashboard DRF views
2. Add URL patterns to `api/v1/urls.py`
3. Test all endpoints with curl / Postman
4. Verify RBAC — non-admin users cannot trigger CLI runs

### Step 7 — CLI Runner
1. Write `cli_runner.py` Celery task
2. Test locally: trigger a scan, verify output streams to Redis
3. Add `CLIRunLog` creation and status updates

### Step 8 — MCP Tools
1. Write `uba_tools.py`
2. Restart MCP server, verify tools appear in tool list
3. Test each tool via MCP client

### Step 9 — UI: Dashboard Pages
1. Create `ui/types/dashboard.ts` TypeScript types
2. Create all action files in `ui/actions/dashboard/`
3. Build components one by one, starting with `ThreatScoreCard` and `LiveThreatFeed`
4. Build pages, starting with `/dashboard` overview
5. Add navigation to `menu-list.ts`
6. Test full flow: GuardDuty finding → UBA alert → appears in dashboard
7. Verify NITDA and NDPA compliance pages show correct pass/fail counts

### Step 10 — Integration Testing
1. Trigger a test GuardDuty finding (AWS has a "generate sample findings" feature)
2. Verify: finding stored → UBA entity updated → anomaly created → alert fired → AI explanation populated → appears in dashboard
3. Run a Prowler CLI scan from the dashboard
4. Run a NITDA compliance scan from the dashboard, verify results appear on compliance page
5. Test AI chat with UBA questions — verify it calls MCP tools to get real data

### Step 11 — Hardening
1. Add rate limiting to CLI runner endpoint
2. Verify all new endpoints respect tenant RLS
3. Review AI audit log is capturing all calls
4. Load test the 5-minute poller with 1000+ findings
5. Verify risk score decay task runs daily
6. Confirm AI chat is routing through MCP tools, not calling API directly

---

## Appendix A — Nigerian Government Compliance Notes

This platform handles sensitive government security data. Key requirements:

- **Data Sovereignty**: LocalAI is the primary AI — no finding data leaves the government network. Groq fallback must be explicitly enabled and should only be used in non-production environments.
- **Audit Trail**: Every action (scan triggered, alert acknowledged, AI query made) is logged with user, timestamp, and IP address.
- **Access Control**: Role-based access using the existing Prowler RBAC system. Minimum two roles: `security_analyst` (read + acknowledge) and `security_admin` (full access including CLI runner).
- **Encryption**: All data at rest encrypted via Postgres encryption. All data in transit via TLS. Ollama model files stored on encrypted volumes.
- **Air-Gap Capable**: The full stack can run without internet access once Docker images and Ollama models are pre-pulled. Document the offline setup procedure.
- **Retention Policy**: GuardDuty findings retained for 90 days by default (configurable). UBA anomalies retained for 1 year. AI audit logs retained for 2 years.

## Appendix B — Recommended Ollama Models

| Model | Size | Use Case | Notes |
|---|---|---|---|
| `llama3.2:3b` | 2GB | Default, fast | Good for finding explanation on CPU |
| `llama3.2:8b` | 5GB | Better quality | Recommended if server has 16GB+ RAM |
| `mistral:7b` | 4GB | Alternative | Good instruction following |
| `llama3.1:8b` | 5GB | Best quality | Use if server has GPU |

Start with `llama3.2:3b` for MVP. Upgrade model based on available hardware.

## Appendix C — Glossary

| Term | Definition |
|---|---|
| UBA | User and Entity Behaviour Analytics — detecting anomalous patterns in how cloud entities behave |
| CSPM | Cloud Security Posture Management — unified security platform combining multiple detection sources |
| GuardDuty | AWS threat detection service. We use the same term loosely for GCP SCC and Azure Defender |
| Entity | Any cloud resource that can be a threat actor: IAM user, service account, VM, IP address |
| Risk Score | 0–100 score assigned to each entity based on the severity and frequency of findings against it |
| Anomaly | A detected deviation from normal behaviour for an entity |
| Alert | A notification fired when a rule matches an anomaly or a risk score threshold is crossed |
| MCP | Model Context Protocol — the protocol used by the Prowler MCP Server to expose tools to AI assistants |
| RLS | Row Level Security — Postgres feature used by Prowler to isolate data between tenants |
| B2G | Business-to-Government — software sold directly to government agencies |

---

## Appendix D — Testing Strategy

### D.1 Test Pyramid

```
                    ┌─────────────────┐
                    │   E2E Tests     │  ← Playwright (UI flows)
                    │   (few, slow)   │
                    └────────┬────────┘
               ┌─────────────┴─────────────┐
               │    Integration Tests       │  ← Django TestCase + DB
               │    (moderate, medium)      │
               └─────────────┬─────────────┘
          ┌───────────────────┴───────────────────┐
          │           Unit Tests                   │  ← pytest (pure logic)
          │      (many, fast, no DB/network)       │  ← vitest (UI components)
          └───────────────────────────────────────┘
```

### D.2 Backend Unit Tests (pytest — already running)

Run command:
```bash
PYTHONPATH=api/src/backend venv/bin/python -m pytest api/src/backend/zuma/tests/ --noconftest -v
```

Current coverage: **64 tests passing**

| Test File | What it covers |
|---|---|
| `test_uba.py` | Baseline learner, risk scorer, anomaly detector, rule engine, AWS normalizer |
| `test_ai.py` | LocalAI client, Groq client, AI router fallback, audit log, prompts |
| `test_views.py` | Serializers, threat summary logic |
| `test_cli_runner.py` | Cache helpers, progress tracking, scan counting |

**To add more tests:**
```bash
# Run with coverage report
PYTHONPATH=api/src/backend venv/bin/python -m pytest api/src/backend/zuma/tests/ \
  --noconftest --cov=zuma --cov-report=term-missing
```

### D.3 Backend Integration Tests (Django TestCase + real DB)

These require the full API stack running (Postgres + Valkey).

**File:** `api/src/backend/zuma/tests/test_integration.py`

Key scenarios to test:
1. GuardDuty finding → UBA entity created → risk score updated
2. Risk score > 80 → UBAAlert created → AI enrichment queued
3. CLI runner task → ProwlerScan executed → CLIRunLog updated
4. API endpoint auth — unauthenticated requests return 401
5. Tenant isolation — tenant A cannot see tenant B's alerts

Run command:
```bash
cd api && poetry run python manage.py test zuma --keepdb
```

### D.4 Frontend Unit Tests (vitest)

**File:** `ui/components/zuma/__tests__/`

Test each component in isolation using vitest + React Testing Library.

Key tests:
- `SeverityBadge` renders correct colour class per severity
- `RiskScoreGauge` clamps score to 0–100
- `CliRunner` shows terminal after form submit
- `LiveThreatFeed` renders empty state when no alerts
- `AIChatPanel` sends message on Enter key

Run command:
```bash
cd ui && pnpm run test
```

### D.5 E2E Tests (Playwright)

The existing Prowler UI already has Playwright configured at `ui/playwright.config.ts`.

**File:** `ui/tests/zuma/`

Key flows to test:
1. Navigate to `/dashboard` — stat cards render
2. Navigate to `/dashboard/uba` — entity table renders
3. Navigate to `/dashboard/cli-runner` — select provider, click Run, see terminal
4. Navigate to `/dashboard/ai-chat` — send message, receive response

Run command:
```bash
cd ui && pnpm run test:e2e
```

---

## Appendix E — Monitoring & Observability

### E.1 Stack

| Layer | Tool | Purpose |
|---|---|---|
| Metrics | Prometheus + Grafana | System metrics, custom ZUMA metrics |
| Logs | Existing Django logging (JSON) | Structured logs to stdout → collected by Docker |
| Tracing | OpenTelemetry (optional) | Request tracing across API + Celery |
| Alerting | Grafana Alerts | Notify on GuardDuty poller failures, high error rates |
| Error tracking | Sentry (already in Prowler) | Exception capture for API + UI |
| Uptime | Healthcheck endpoints | Docker healthchecks already configured |

### E.2 Custom ZUMA Metrics (Prometheus)

**File:** `api/src/backend/zuma/metrics.py`

```python
from prometheus_client import Counter, Gauge, Histogram

# GuardDuty pollers
guardduty_findings_ingested = Counter(
    "zuma_guardduty_findings_ingested_total",
    "Total GuardDuty findings ingested",
    ["provider"],
)
guardduty_poll_errors = Counter(
    "zuma_guardduty_poll_errors_total",
    "GuardDuty poll failures",
    ["provider"],
)

# UBA engine
uba_anomalies_created = Counter(
    "zuma_uba_anomalies_total",
    "UBA anomalies detected",
    ["anomaly_type"],
)
uba_alerts_fired = Counter(
    "zuma_uba_alerts_total",
    "UBA alerts fired",
    ["severity"],
)
uba_entities_at_risk = Gauge(
    "zuma_uba_entities_at_risk",
    "Entities with risk score >= 60",
)

# AI layer
ai_inference_latency = Histogram(
    "zuma_ai_inference_seconds",
    "AI inference latency",
    ["model", "used_fallback"],
)
ai_fallback_total = Counter(
    "zuma_ai_fallback_total",
    "Times Groq fallback was used",
)

# CLI runner
cli_runs_total = Counter(
    "zuma_cli_runs_total",
    "CLI scans triggered from dashboard",
    ["status"],
)
```

### E.3 Grafana Dashboard Panels

Add to `docker-compose.yml`:
```yaml
prometheus:
  image: prom/prometheus:latest
  volumes:
    - ./monitoring/prometheus.yml:/etc/prometheus/prometheus.yml
  ports:
    - "9090:9090"

grafana:
  image: grafana/grafana:latest
  ports:
    - "3001:3000"
  volumes:
    - grafana_data:/var/lib/grafana
  environment:
    - GF_SECURITY_ADMIN_PASSWORD=zuma_admin
```

Key dashboard panels:
1. **GuardDuty Ingestion Rate** — findings/min per provider
2. **UBA Alert Rate** — alerts/hour by severity
3. **Entities at Risk** — gauge showing count with risk ≥ 60
4. **AI Inference Latency** — p50/p95/p99 histogram
5. **AI Fallback Rate** — % of requests using Groq
6. **CLI Run Success Rate** — completed vs failed scans
7. **Celery Queue Depth** — pending tasks per queue

### E.4 Healthcheck Endpoints

Already configured in Docker:
- `GET /health` — MCP server
- `pg_isready` — Postgres
- `valkey-cli ping` — Valkey
- `curl http://localhost:11434/api/tags` — Ollama

Add ZUMA-specific health to Django:

**File:** `api/src/backend/zuma/views.py` (append):
```python
# GET /api/v1/zuma/health
class ZumaHealthViewSet(BaseRLSViewSet):
    def list(self, request, *args, **kwargs):
        from django.core.cache import cache
        checks = {
            "database": _check_db(),
            "cache": _check_cache(),
            "local_ai": _check_local_ai(),
        }
        healthy = all(checks.values())
        return Response(
            {"status": "healthy" if healthy else "degraded", "checks": checks},
            status=200 if healthy else 503,
        )
```

### E.5 Structured Logging

All ZUMA tasks already use Python's `logging` module. In production, Django is configured with `DJANGO_LOGGING_FORMATTER=ndjson` which outputs structured JSON logs:

```json
{
  "timestamp": "2025-01-01T12:00:00Z",
  "level": "INFO",
  "logger": "zuma.tasks.guardduty_aws",
  "message": "GuardDuty AWS: 3 new findings from 12 checked",
  "task_id": "abc-123",
  "provider_id": "uuid"
}
```

These are collected by Docker and can be shipped to any log aggregator (ELK, Loki, CloudWatch).

### E.6 Sentry Integration

Sentry is already configured in the existing Prowler API (`DJANGO_SENTRY_DSN` in `.env`). ZUMA tasks automatically benefit from this — any unhandled exception in a Celery task or API view is captured.

To add ZUMA-specific context:
```python
import sentry_sdk

with sentry_sdk.push_scope() as scope:
    scope.set_tag("zuma.component", "guardduty_poller")
    scope.set_tag("zuma.provider", "aws")
    sentry_sdk.capture_exception(e)
```

### E.7 Debug Mode

For local development, set in `.env`:
```bash
DJANGO_DEBUG=True
DJANGO_LOGGING_LEVEL=DEBUG
```

This enables:
- Django debug toolbar
- Verbose SQL query logging
- Full exception tracebacks in API responses
- Celery task verbose output

### E.8 Testing the Full Pipeline End-to-End

AWS provides a "generate sample findings" feature in GuardDuty:

```bash
# Generate test findings in AWS GuardDuty
aws guardduty create-sample-findings \
  --detector-id <your-detector-id> \
  --finding-types "UnauthorizedAccess:IAMUser/MaliciousIPCaller" \
                  "PrivilegeEscalation:IAMUser/AdministrativePermissions"
```

Then verify the full pipeline:
1. Wait up to 5 minutes for the Celery poller to pick them up
2. Check `GuardDutyFinding` table: `SELECT COUNT(*) FROM zuma_guardduty_findings;`
3. Check `UBAEntity` table: `SELECT entity_id, risk_score FROM zuma_uba_entities ORDER BY risk_score DESC;`
4. Check `UBAAlert` table: `SELECT severity, title FROM zuma_uba_alerts ORDER BY created_at DESC;`
5. Open `http://localhost:3000/dashboard` — alerts should appear in the live feed
6. Check `AIAuditLog` table: `SELECT model_used, latency_ms FROM zuma_ai_audit_log;`

For GCP and Azure, use their respective test alert features:
- GCP SCC: `gcloud scc findings create` with test data
- Azure Defender: Use the "Simulate alerts" feature in the Azure portal
