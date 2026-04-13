import json as _json
import logging
import os
from datetime import datetime, timezone, timedelta

from db import Session, GuardDutyFinding, Provider
from services import providers
from services.uba import ingest_finding

log = logging.getLogger("zuma.gcp_scc")


def _get_gcp_creds():
    """Get GCP credentials and project_id (from DB or JSON file)."""
    try:
        creds = providers.get("gcp")
        if not creds:
            return None, None
    except Exception:
        return None, None

    cred_file = creds.get("credentials_file", "")
    if not cred_file or not os.path.exists(cred_file):
        return None, None

    # Always read project_id from JSON file (authoritative)
    project_id = ""
    try:
        sa_data = _json.load(open(cred_file))
        project_id = sa_data.get("project_id", "")
    except Exception:
        pass
    if not project_id:
        project_id = creds.get("project_id", "")

    os.environ["GOOGLE_APPLICATION_CREDENTIALS"] = cred_file
    return cred_file, project_id


def poll_gcp_scc():
    """Poll GCP SCC for findings. Returns count of new findings."""
    cred_file, project_id = _get_gcp_creds()
    if not cred_file or not project_id:
        return 0

    try:
        from google.cloud import securitycenter
        client = securitycenter.SecurityCenterClient()

        parent = f"projects/{project_id}/sources/-"

        # First poll: get all. Subsequent: last 10 min.
        db = Session()
        has_existing = db.query(GuardDutyFinding).filter_by(provider="gcp").count() > 0
        db.close()

        if has_existing:
            ten_min_ago = (datetime.now(timezone.utc) - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
            filter_str = f'state="ACTIVE" AND eventTime>"{ten_min_ago}"'
        else:
            filter_str = 'state="ACTIVE"'

        log.info(f"Polling GCP SCC: {parent} filter={filter_str}")

        results = client.list_findings(request={"parent": parent, "filter": filter_str})

        new_count = 0
        for result in results:
            f = result.finding
            native_id = f.name

            db = Session()
            try:
                if db.query(GuardDutyFinding).filter_by(native_id=native_id).first():
                    continue

                severity = _map_severity(f.severity.name if hasattr(f.severity, "name") else str(f.severity))
                category = f.category or f.name.split("/")[-1]
                resource_name = getattr(f.resource, "name", "") if hasattr(f, "resource") else ""
                event_time = f.event_time if hasattr(f, "event_time") and f.event_time else datetime.now(timezone.utc)
                # event_time from protobuf might need conversion
                if hasattr(event_time, "timestamp"):
                    event_time = datetime.fromtimestamp(event_time.timestamp(), tz=timezone.utc)

                gdf = GuardDutyFinding(
                    native_id=native_id,
                    provider="gcp",
                    account_id=project_id,
                    region="global",
                    severity=severity,
                    finding_type=category,
                    title=category,
                    description=(getattr(f, "description", "") or "")[:500],
                    resource_type=getattr(f.resource, "type_", "") if hasattr(f, "resource") else "",
                    resource_id=resource_name,
                    entity_id=resource_name or native_id[:50],
                    entity_type="resource",
                    raw={},
                    detected_at=event_time,
                )
                db.add(gdf)
                db.commit()
                new_count += 1
            except Exception as e:
                log.error(f"GCP SCC insert error: {e}")
                db.rollback()
            finally:
                db.close()

            ingest_finding({
                "id": native_id,
                "type": category,
                "title": category,
                "severity": severity,
                "region": "global",
                "description": (getattr(f, "description", "") or "")[:200],
                "detected_at": datetime.now(timezone.utc).isoformat(),
            }, provider="gcp")

        log.info(f"GCP SCC: {new_count} new findings")
        return new_count

    except ImportError:
        log.warning("google-cloud-securitycenter not installed")
        return 0
    except Exception as e:
        log.error(f"GCP SCC poll error: {e}")
        return 0


def _map_severity(sev_str):
    sev_str = str(sev_str).upper()
    if "CRITICAL" in sev_str:
        return "critical"
    if "HIGH" in sev_str:
        return "high"
    if "MEDIUM" in sev_str:
        return "medium"
    return "low"


def check_status():
    """Check if GCP SCC is accessible and working."""
    cred_file, project_id = _get_gcp_creds()
    if not cred_file:
        return {"status": "no_creds", "msg": "GCP not configured"}
    if not project_id:
        return {"status": "no_project", "msg": "No project ID found in credentials"}

    try:
        from google.cloud import securitycenter
        client = securitycenter.SecurityCenterClient()
        parent = f"projects/{project_id}/sources/-"
        # Try listing with limit 1 to test access
        results = list(client.list_findings(request={"parent": parent, "filter": 'state="ACTIVE"', "page_size": 1}))
        count = len(results)
        return {
            "status": "active",
            "msg": f"SCC active — project {project_id} ({count}+ findings)",
        }
    except ImportError:
        return {"status": "error", "msg": "google-cloud-securitycenter package not installed"}
    except Exception as e:
        err = str(e)[:200]
        if "403" in err and "disabled" in err.lower():
            return {"status": "disabled", "msg": f"SCC API not enabled. Enable it at: https://console.cloud.google.com/apis/library/securitycenter.googleapis.com?project={project_id}"}
        if "404" in err:
            return {"status": "not_activated", "msg": f"SCC not activated. Go to: https://console.cloud.google.com/security/command-center?project={project_id}"}
        if "403" in err:
            return {"status": "no_perms", "msg": "Missing Security Center permissions. Add 'Security Center Admin' role."}
        return {"status": "error", "msg": err}
