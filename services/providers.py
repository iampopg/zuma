"""
Zuma Provider Service.
Manage cloud provider credentials in Postgres.
"""
import os
import subprocess
import sys

from db import Session, Provider
from services.encryption import encrypt_dict, decrypt_dict

def _clean_error(text):
    """Extract the actual error message from a Python traceback."""
    text = text.strip()
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line and not line.startswith("File ") and not line.startswith("Traceback"):
            return line[:150]
    return text[:150]


def get_all():
    """Get all saved provider credentials (as dict: id -> creds)."""
    db = Session()
    try:
        providers = db.query(Provider).all()
        res = {}
        for p in providers:
            if isinstance(p.credentials, dict) and "_encrypted" in p.credentials:
                res[p.id] = decrypt_dict(p.credentials["_encrypted"])
            else:
                res[p.id] = p.credentials
        return res
    finally:
        db.close()


def get(provider_id):
    """Get credentials for a single provider."""
    db = Session()
    try:
        p = db.query(Provider).get(provider_id)
        if not p:
            return None
        if isinstance(p.credentials, dict) and "_encrypted" in p.credentials:
            return decrypt_dict(p.credentials["_encrypted"])
        return p.credentials
    finally:
        db.close()


def save(provider_id, credentials):
    """Save or update provider credentials."""
    db = Session()
    try:
        safe_creds = {"_encrypted": encrypt_dict(credentials)}
        p = db.query(Provider).get(provider_id)
        if p:
            p.credentials = safe_creds
        else:
            db.add(Provider(id=provider_id, credentials=safe_creds))
        db.commit()
    finally:
        db.close()


def test_connection(provider_id):
    """Test connectivity for a provider."""
    creds = get(provider_id)
    if not creds:
        return {"success": False, "error": "Not configured"}

    env = {**os.environ}

    try:
        if provider_id == "aws":
            env["AWS_ACCESS_KEY_ID"] = creds.get("access_key", "")
            env["AWS_SECRET_ACCESS_KEY"] = creds.get("secret_key", "")
            env["AWS_DEFAULT_REGION"] = creds.get("region", "us-east-1")
            r = subprocess.run(
                [sys.executable, "-c", "import boto3; print(boto3.client('sts').get_caller_identity()['Arn'])"],
                capture_output=True, text=True, timeout=15, env=env,
            )
        elif provider_id == "gcp":
            cred_file = creds.get("credentials_file", "")
            project = creds.get("project_id", "")
            if not cred_file:
                return {"success": False, "error": "No credentials file uploaded. Upload a service account JSON file."}
            if not os.path.exists(cred_file):
                return {"success": False, "error": f"Credentials file not found: {cred_file}. Please re-upload."}
            env["GOOGLE_APPLICATION_CREDENTIALS"] = cred_file
            r = subprocess.run(
                [sys.executable, "-c",
                 "import os; "
                 "from google.oauth2 import service_account; "
                 "from googleapiclient.discovery import build; "
                 "c = service_account.Credentials.from_service_account_file("
                 "os.environ['GOOGLE_APPLICATION_CREDENTIALS'], "
                 "scopes=['https://www.googleapis.com/auth/cloud-platform']); "
                 "svc = build('cloudresourcemanager', 'v1', credentials=c); "
                 "proj = svc.projects().list().execute(); "
                 "names = [p['projectId'] for p in proj.get('projects',[])[:3]]; "
                 "print(f'Connected: {c.service_account_email} | Projects: {names}')"],
                capture_output=True, text=True, timeout=20, env=env,
            )
        elif provider_id == "azure":
            tid = creds.get("tenant_id", "")
            cid = creds.get("client_id", "")
            cs = creds.get("client_secret", "")
            r = subprocess.run(
                [sys.executable, "-c",
                 f"from azure.identity import ClientSecretCredential; "
                 f"c=ClientSecretCredential('{tid}','{cid}','{cs}'); "
                 f"t=c.get_token('https://management.azure.com/.default'); print('Connected')"],
                capture_output=True, text=True, timeout=15, env=env,
            )
        elif provider_id == "kubernetes":
            r = subprocess.run(
                ["kubectl", "cluster-info", "--short"],
                capture_output=True, text=True, timeout=10,
            )
        else:
            return {"success": False, "error": f"Test not implemented for {provider_id}"}

        if r.returncode == 0:
            return {"success": True, "identity": r.stdout.strip()[:150]}
        # Clean up error message
        err = (r.stderr or r.stdout or "").strip()
        # Extract the actual error, not the full traceback
        for line in reversed(err.splitlines()):
            line = line.strip()
            if line and not line.startswith("File ") and not line.startswith("Traceback"):
                return {"success": False, "error": line[:200]}
        return {"success": False, "error": err[:200]}
    except Exception as e:
        return {"success": False, "error": str(e)[:200]}


def check_permissions(provider_id):
    """Check permissions for key services."""
    creds = get(provider_id)
    if not creds:
        return {"error": "Not configured"}

    if provider_id == "aws":
        return _check_aws_permissions(creds)
    elif provider_id == "gcp":
        return _check_gcp_permissions(creds)
    elif provider_id == "azure":
        return _check_azure_permissions(creds)
    return {"checks": [], "note": f"Permission check not available for {provider_id}"}


def _check_aws_permissions(creds):
    env = {**os.environ}
    env["AWS_ACCESS_KEY_ID"] = creds.get("access_key", "")
    env["AWS_SECRET_ACCESS_KEY"] = creds.get("secret_key", "")
    env["AWS_DEFAULT_REGION"] = creds.get("region", "us-east-1")

    checks = [
        {"name": "SecurityAudit (Prowler scans)", "test": "import boto3; boto3.client('iam').list_users(MaxItems=1); print('ok')"},
        {"name": "GuardDuty (Cloud Detections)", "test": "import boto3; boto3.client('guardduty').list_detectors(); print('ok')"},
        {"name": "CloudTrail (Audit Logs)", "test": "import boto3; boto3.client('cloudtrail').describe_trails(); print('ok')"},
        {"name": "S3 (Storage & Reports)", "test": "import boto3; boto3.client('s3').list_buckets(); print('ok')"},
        {"name": "Config (Resource Tracking)", "test": "import boto3; boto3.client('config').describe_configuration_recorders(); print('ok')"},
        {"name": "SecurityHub (Findings)", "test": "import boto3; boto3.client('securityhub').describe_hub(); print('ok')"},
    ]

    results = []
    for c in checks:
        try:
            r = subprocess.run(
                [sys.executable, "-c", c["test"]],
                capture_output=True, text=True, timeout=10, env=env,
            )
            results.append({
                "name": c["name"],
                "ok": r.returncode == 0,
                "error": _clean_error(r.stderr or r.stdout or "") if r.returncode != 0 else "",
            })
        except Exception:
            results.append({"name": c["name"], "ok": False, "error": "Timeout"})

    return {"checks": results}


def _check_gcp_permissions(creds):
    cred_file = creds.get("credentials_file", "")
    if not cred_file or not os.path.exists(cred_file):
        return {"checks": [{"name": "Credentials File", "ok": False, "error": "File not found"}]}

    env = {**os.environ, "GOOGLE_APPLICATION_CREDENTIALS": cred_file}
    checks = [
        {"name": "Resource Manager (List Projects)", "test":
         "from google.oauth2 import service_account; import os; "
         "c=service_account.Credentials.from_service_account_file(os.environ['GOOGLE_APPLICATION_CREDENTIALS'],"
         "scopes=['https://www.googleapis.com/auth/cloud-platform']); "
         "from googleapiclient.discovery import build; "
         "build('cloudresourcemanager','v1',credentials=c).projects().list().execute(); print('ok')"},
        {"name": "Compute Engine (List Instances)", "test":
         "from google.oauth2 import service_account; import os,json; "
         "d=json.load(open(os.environ['GOOGLE_APPLICATION_CREDENTIALS'])); "
         "c=service_account.Credentials.from_service_account_file(os.environ['GOOGLE_APPLICATION_CREDENTIALS'],"
         "scopes=['https://www.googleapis.com/auth/cloud-platform']); "
         "from googleapiclient.discovery import build; "
         "build('compute','v1',credentials=c).instances().aggregatedList(project=d['project_id']).execute(); print('ok')"},
        {"name": "Storage (List Buckets)", "test":
         "from google.oauth2 import service_account; import os,json; "
         "d=json.load(open(os.environ['GOOGLE_APPLICATION_CREDENTIALS'])); "
         "c=service_account.Credentials.from_service_account_file(os.environ['GOOGLE_APPLICATION_CREDENTIALS'],"
         "scopes=['https://www.googleapis.com/auth/cloud-platform']); "
         "from googleapiclient.discovery import build; "
         "build('storage','v1',credentials=c).buckets().list(project=d['project_id']).execute(); print('ok')"},
        {"name": "IAM (List Service Accounts)", "test":
         "from google.oauth2 import service_account; import os,json; "
         "d=json.load(open(os.environ['GOOGLE_APPLICATION_CREDENTIALS'])); "
         "c=service_account.Credentials.from_service_account_file(os.environ['GOOGLE_APPLICATION_CREDENTIALS'],"
         "scopes=['https://www.googleapis.com/auth/cloud-platform']); "
         "from googleapiclient.discovery import build; "
         "build('iam','v1',credentials=c).projects().serviceAccounts().list("
         "name='projects/'+d['project_id']).execute(); print('ok')"},
    ]

    results = []
    for c in checks:
        try:
            r = subprocess.run(
                [sys.executable, "-c", c["test"]],
                capture_output=True, text=True, timeout=15, env=env,
            )
            results.append({
                "name": c["name"],
                "ok": r.returncode == 0,
                "error": _clean_error(r.stderr or r.stdout or "") if r.returncode != 0 else "",
            })
        except Exception:
            results.append({"name": c["name"], "ok": False, "error": "Timeout"})
    return {"checks": results}


def _check_azure_permissions(creds):
    tid = creds.get("tenant_id", "")
    cid = creds.get("client_id", "")
    cs = creds.get("client_secret", "")
    sub = creds.get("subscription_id", "")
    if not all([tid, cid, cs, sub]):
        return {"checks": [{"name": "Credentials", "ok": False, "error": "Missing tenant_id, client_id, client_secret, or subscription_id"}]}

    checks = [
        {"name": "Authentication (Get Token)", "test":
         f"from azure.identity import ClientSecretCredential; "
         f"c=ClientSecretCredential('{tid}','{cid}','{cs}'); "
         f"t=c.get_token('https://management.azure.com/.default'); print('ok')"},
        {"name": "Resource Manager (List Resources)", "test":
         f"from azure.identity import ClientSecretCredential; "
         f"from azure.mgmt.resource import ResourceManagementClient; "
         f"c=ClientSecretCredential('{tid}','{cid}','{cs}'); "
         f"r=ResourceManagementClient(c,'{sub}'); "
         f"list(r.resources.list(top=1)); print('ok')"},
        {"name": "Security Center (List Alerts)", "test":
         f"from azure.identity import ClientSecretCredential; "
         f"from azure.mgmt.security import SecurityCenter; "
         f"c=ClientSecretCredential('{tid}','{cid}','{cs}'); "
         f"s=SecurityCenter(c,'{sub}'); "
         f"list(s.alerts.list(top=1)); print('ok')"},
    ]

    results = []
    for c in checks:
        try:
            r = subprocess.run(
                [sys.executable, "-c", c["test"]],
                capture_output=True, text=True, timeout=15,
            )
            results.append({
                "name": c["name"],
                "ok": r.returncode == 0,
                "error": _clean_error(r.stderr or r.stdout or "") if r.returncode != 0 else "",
            })
        except Exception:
            results.append({"name": c["name"], "ok": False, "error": "Timeout"})
    return {"checks": results}
