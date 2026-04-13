import logging
log = logging.getLogger("zuma.azure")
"""
Zuma Azure Defender for Cloud Poller.
Polls Azure Security Center alerts, stores to DB, feeds UBA.
"""
from datetime import datetime, timezone, timedelta

from db import Session, GuardDutyFinding, Provider
from services import providers
from services.uba import ingest_finding


def poll_azure_defender():
    """Poll Azure Defender for recent alerts. Returns count of new findings."""
    try:
        creds = providers.get("azure")
        if not creds:
            return 0
    except Exception:
        return 0

    try:
        from azure.identity import ClientSecretCredential
        from azure.mgmt.security import SecurityCenter

        credential = ClientSecretCredential(
            tenant_id=creds.get("tenant_id", ""),
            client_id=creds.get("client_id", ""),
            client_secret=creds.get("client_secret", ""),
        )

        subscription_id = creds.get("subscription_id", "")
        if not subscription_id:
            return 0

        client = SecurityCenter(credential, subscription_id)
        five_min_ago = datetime.now(timezone.utc) - timedelta(minutes=10)

        new_count = 0
        for alert in client.alerts.list():
            native_id = alert.id or alert.name
            if not native_id:
                continue

            # Filter by time
            generated = getattr(alert.properties, "time_generated_utc", None) if hasattr(alert, "properties") else None
            if generated and generated < five_min_ago:
                continue

            db = Session()
            try:
                exists = db.query(GuardDutyFinding).filter_by(native_id=native_id).first()
                if exists:
                    continue

                severity = _map_azure_severity(
                    getattr(alert.properties, "severity", "Medium") if hasattr(alert, "properties") else "Medium"
                )

                title = getattr(alert.properties, "alert_display_name", "") if hasattr(alert, "properties") else alert.name or ""
                description = getattr(alert.properties, "description", "") if hasattr(alert, "properties") else ""
                resource_id = getattr(alert.properties, "compromised_entity", "") if hasattr(alert, "properties") else ""

                gdf = GuardDutyFinding(
                    native_id=native_id,
                    provider="azure",
                    account_id=subscription_id,
                    region="global",
                    severity=severity,
                    finding_type=getattr(alert.properties, "alert_type", "") if hasattr(alert, "properties") else "",
                    title=title[:512],
                    description=description[:500],
                    resource_type="",
                    resource_id=resource_id[:512],
                    entity_id=resource_id[:512] or native_id[:50],
                    entity_type="resource",
                    raw={},
                    detected_at=generated or datetime.now(timezone.utc),
                )
                db.add(gdf)
                db.commit()
                new_count += 1
            except Exception:
                db.rollback()
            finally:
                db.close()

            ingest_finding({
                "id": native_id,
                "type": getattr(alert.properties, "alert_type", "") if hasattr(alert, "properties") else "",
                "title": title[:200],
                "severity": severity,
                "region": "global",
                "description": description[:200],
                "detected_at": datetime.now(timezone.utc).isoformat(),
            }, provider="azure")

        return new_count
    except ImportError:
        log.warning(" azure-mgmt-security not installed, skipping")
        return 0
    except Exception as e:
        log.error(f" poll error: {e}")
        return 0


def _map_azure_severity(sev):
    sev = str(sev).lower()
    if "high" in sev:
        return "high"
    if "medium" in sev:
        return "medium"
    if "low" in sev or "informational" in sev:
        return "low"
    return "medium"


def check_status():
    """Check if Azure Defender is accessible."""
    try:
        creds = providers.get("azure")
        if not creds:
            return {"status": "no_creds", "msg": "Azure not configured"}
    except Exception:
        return {"status": "error", "msg": "Failed to retrieve credentials"}

    try:
        from azure.identity import ClientSecretCredential
        from azure.mgmt.security import SecurityCenter

        credential = ClientSecretCredential(
            tenant_id=creds.get("tenant_id", ""),
            client_id=creds.get("client_id", ""),
            client_secret=creds.get("client_secret", ""),
        )
        sub = creds.get("subscription_id", "")
        if not sub:
            return {"status": "error", "msg": "No subscription ID configured"}

        client = SecurityCenter(credential, sub)
        alerts = list(client.alerts.list())
        return {"status": "active", "msg": f"Defender active — {len(alerts)} alerts in subscription"}
    except ImportError:
        return {"status": "error", "msg": "azure-mgmt-security package not installed"}
    except Exception as e:
        err = str(e)[:200]
        if "401" in err or "403" in err:
            return {"status": "no_perms", "msg": "Missing Defender permissions. Add 'Security Reader' role."}
        return {"status": "error", "msg": err}
