"""
Zuma Configuration.
Reads from environment variables or Prowler's .env file.
"""
import os
from pathlib import Path

PROWLER_ROOT = Path(__file__).parent.absolute()
ENV_FILE = PROWLER_ROOT / ".env"

# Load .env if present (robust parser: strips quotes, handles spaces)
if ENV_FILE.exists():
    for line in ENV_FILE.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            # Remove possible quotes
            v = v.strip().strip('"').strip("'")
            os.environ.setdefault(k.strip(), v)


def _env(key, default=""):
    return os.environ.get(key, default)


# ── Database ──────────────────────────────────────────────────────────────
# Use ZUMA_DATABASE_URL to override. Defaults to SQLite for local dev.
# For production with Postgres: ZUMA_DATABASE_URL=postgresql://user:pass@host:5432/prowler_db
POSTGRES_HOST = _env("POSTGRES_HOST", "localhost")
POSTGRES_PORT = _env("POSTGRES_PORT", "5432")
POSTGRES_USER = _env("POSTGRES_ADMIN_USER", "prowler_admin")
POSTGRES_PASSWORD = _env("POSTGRES_ADMIN_PASSWORD", "postgres")
POSTGRES_DB = _env("POSTGRES_DB", "prowler_db")

_pg_url = (
    f"postgresql://{POSTGRES_USER}:{POSTGRES_PASSWORD}"
    f"@{POSTGRES_HOST}:{POSTGRES_PORT}/{POSTGRES_DB}"
)
_sqlite_url = f"sqlite:///{Path(__file__).parent / 'zuma.db'}"

DATABASE_URL = _env("ZUMA_DATABASE_URL", "") or _sqlite_url

# ── AI ────────────────────────────────────────────────────────────────────
LOCAL_AI_URL = _env("LOCAL_AI_URL", "http://localhost:11434/v1")
LOCAL_AI_MODEL = _env("LOCAL_AI_MODEL", "llama3.2:3b")
LOCAL_AI_TIMEOUT = int(_env("LOCAL_AI_TIMEOUT", "30"))
GROQ_API_KEY = _env("GROQ_API_KEY", "")
GROQ_MODEL = _env("GROQ_MODEL", "llama-3.3-70b-versatile")
GROQ_FALLBACK_ENABLED = _env("GROQ_FALLBACK_ENABLED", "false").lower() == "true"

# ── GuardDuty ─────────────────────────────────────────────────────────────
GUARDDUTY_POLL_INTERVAL_MIN = int(_env("GUARDDUTY_POLL_INTERVAL_MINUTES", "5"))
GUARDDUTY_LOOKBACK_MIN = int(_env("GUARDDUTY_LOOKBACK_MINUTES", "10"))

# ── UBA ───────────────────────────────────────────────────────────────────
UBA_RISK_DECAY_HOURS = int(_env("UBA_RISK_DECAY_HOURS", "24"))
UBA_CRITICAL_THRESHOLD = int(_env("UBA_CRITICAL_THRESHOLD", "80"))
UBA_HIGH_THRESHOLD = int(_env("UBA_HIGH_THRESHOLD", "60"))

# ── App ───────────────────────────────────────────────────────────────────
SECRET_KEY = _env("ZUMA_SECRET_KEY", "zuma-dev-key-change-in-prod")
DEBUG = _env("ZUMA_DEBUG", "true").lower() == "true"
PORT = int(_env("ZUMA_PORT", "5000"))
SESSION_LIFETIME_DAYS = int(_env("SESSION_LIFETIME_DAYS", "30"))
SENTRY_DSN = _env("SENTRY_DSN", "")
CELERY_BROKER_URL = _env("CELERY_BROKER_URL", "redis://localhost:6379/0")

# --- Bootstrap Diagnostics ---
print("\n[Zuma Bootstrap] ---------------------------------")
print(f"  PROWLER_ROOT:   {PROWLER_ROOT}")
print(f"  DATABASE_URL:   {DATABASE_URL}")
print(f"  SECRET_KEY:     {SECRET_KEY[:4]}...{SECRET_KEY[-4:] if len(SECRET_KEY)>8 else ''} (stable)")
print(f"  DEBUG MODE:     {DEBUG}")
print("---------------------------------------------------\n")

import base64
import hashlib
_key_hash = hashlib.sha256(SECRET_KEY.encode()).digest()
ENCRYPTION_KEY = base64.urlsafe_b64encode(_key_hash)

# ── Compliance frameworks per provider ────────────────────────────────────
COMPLIANCE = {
    "aws": [
        ("nitda_cybersecurity_framework_aws", "🇳🇬 NITDA Cybersecurity Framework"),
        ("ndpa_2023_aws", "🇳🇬 NDPA 2023 — Nigeria Data Protection"),
        ("cis_6.0_aws", "CIS 6.0"), ("cis_5.0_aws", "CIS 5.0"), ("cis_4.0_aws", "CIS 4.0"),
        ("gdpr_aws", "GDPR"), ("hipaa_aws", "HIPAA"), ("iso27001_2022_aws", "ISO 27001:2022"),
        ("pci_4.0_aws", "PCI DSS 4.0"), ("soc2_aws", "SOC 2"), ("nist_csf_2.0_aws", "NIST CSF 2.0"),
        ("mitre_attack_aws", "MITRE ATT&CK"), ("prowler_threatscore_aws", "Prowler ThreatScore"),
    ],
    "gcp": [
        ("nitda_cybersecurity_framework_gcp", "🇳🇬 NITDA Cybersecurity Framework"),
        ("ndpa_2023_gcp", "🇳🇬 NDPA 2023"), ("cis_3.0_gcp", "CIS 3.0"), ("cis_4.0_gcp", "CIS 4.0"),
        ("hipaa_gcp", "HIPAA"), ("iso27001_2022_gcp", "ISO 27001:2022"), ("pci_4.0_gcp", "PCI DSS 4.0"),
        ("soc2_gcp", "SOC 2"), ("mitre_attack_gcp", "MITRE ATT&CK"),
    ],
    "azure": [
        ("nitda_cybersecurity_framework_azure", "🇳🇬 NITDA Cybersecurity Framework"),
        ("ndpa_2023_azure", "🇳🇬 NDPA 2023"), ("cis_5.0_azure", "CIS 5.0"), ("cis_4.0_azure", "CIS 4.0"),
        ("hipaa_azure", "HIPAA"), ("iso27001_2022_azure", "ISO 27001:2022"), ("pci_4.0_azure", "PCI DSS 4.0"),
        ("soc2_azure", "SOC 2"), ("mitre_attack_azure", "MITRE ATT&CK"),
    ],
    "kubernetes": [
        ("cis_1.12_kubernetes", "CIS 1.12"), ("cis_1.11_kubernetes", "CIS 1.11"),
        ("iso27001_2022_kubernetes", "ISO 27001:2022"), ("pci_4.0_kubernetes", "PCI DSS 4.0"),
    ],
    "m365": [("cis_6.0_m365", "CIS 6.0"), ("iso27001_2022_m365", "ISO 27001:2022")],
    "github": [("cis_1.0_github", "CIS 1.0")],
}

ALL_PROVIDERS = [
    {"id": "aws", "name": "Amazon Web Services", "icon": "🟠", "fields": [
        {"name": "access_key", "label": "Access Key ID", "placeholder": "AKIA...", "type": "text", "mono": True},
        {"name": "secret_key", "label": "Secret Access Key", "placeholder": "Secret", "type": "password", "mono": True},
        {"name": "region", "label": "Region", "placeholder": "us-east-1", "type": "text", "default": "us-east-1"},
        {"name": "account_id", "label": "Account ID", "placeholder": "123456789012", "type": "text"},
    ]},
    {"id": "gcp", "name": "Google Cloud Platform", "icon": "🔵", "fields": [
        {"name": "project_id", "label": "Project ID", "placeholder": "my-project", "type": "text"},
        {"name": "credentials_file", "label": "Service Account JSON", "placeholder": "Upload or drag JSON file", "type": "file", "accept": ".json"},
    ]},
    {"id": "azure", "name": "Microsoft Azure", "icon": "🔷", "fields": [
        {"name": "client_id", "label": "Client ID", "placeholder": "App ID", "type": "text", "mono": True},
        {"name": "client_secret", "label": "Client Secret", "placeholder": "Secret", "type": "password", "mono": True},
        {"name": "tenant_id", "label": "Tenant ID", "placeholder": "Tenant ID", "type": "text", "mono": True},
        {"name": "subscription_id", "label": "Subscription ID", "placeholder": "Sub ID", "type": "text", "mono": True},
    ]},
    {"id": "kubernetes", "name": "Kubernetes", "icon": "☸️", "fields": [
        {"name": "kubeconfig", "label": "Kubeconfig Path", "placeholder": "~/.kube/config", "type": "text"},
        {"name": "context", "label": "Context", "placeholder": "default", "type": "text"},
    ]},
    {"id": "m365", "name": "Microsoft 365", "icon": "📧", "fields": [
        {"name": "client_id", "label": "Client ID", "type": "text", "mono": True},
        {"name": "client_secret", "label": "Client Secret", "type": "password", "mono": True},
        {"name": "tenant_id", "label": "Tenant ID", "type": "text", "mono": True},
    ]},
    {"id": "github", "name": "GitHub", "icon": "🐙", "fields": [
        {"name": "token", "label": "Personal Access Token", "type": "password", "mono": True},
        {"name": "org", "label": "Organization", "placeholder": "my-org", "type": "text"},
    ]},
]
