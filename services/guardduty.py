import logging
log = logging.getLogger("zuma.guardduty")
"""
Zuma GuardDuty Service.
Polls AWS GuardDuty, stores findings in Postgres, feeds into UBA.
"""
from datetime import datetime, timezone, timedelta

from db import Session, GuardDutyFinding, Provider
from services import providers
from services.uba import ingest_finding


def poll_guardduty():
    """Poll AWS GuardDuty for recent findings. Returns count of new findings."""
    try:
        creds = providers.get("aws")
        if not creds:
            return 0
    except Exception:
        return 0

    try:
        import boto3
        session = boto3.Session(
            aws_access_key_id=creds.get("access_key", ""),
            aws_secret_access_key=creds.get("secret_key", ""),
            region_name=creds.get("region", "us-east-1"),
        )
        gd = session.client("guardduty")
        detectors = gd.list_detectors().get("DetectorIds", [])
        if not detectors:
            return 0

        new_count = 0
        # First poll: get ALL findings. Subsequent: only recent.
        from db import GuardDutyFinding as GDF
        db2 = __import__("db").Session()
        has_existing = db2.query(GDF).filter_by(provider="aws").count() > 0
        db2.close()

        for det_id in detectors:
            if has_existing:
                lookback = timedelta(minutes=60)
                cutoff = int((datetime.now(timezone.utc) - lookback).timestamp() * 1000)
                finding_ids = gd.list_findings(
                    DetectorId=det_id,
                    FindingCriteria={"Criterion": {"updatedAt": {"GreaterThanOrEqual": cutoff}}},
                ).get("FindingIds", [])
            else:
                finding_ids = gd.list_findings(
                    DetectorId=det_id, MaxResults=50,
                ).get("FindingIds", [])

            for i in range(0, len(finding_ids), 50):
                batch = gd.get_findings(
                    DetectorId=det_id,
                    FindingIds=finding_ids[i:i + 50],
                ).get("Findings", [])

                for f in batch:
                    native_id = f["Id"]

                    # Dedup
                    db = Session()
                    try:
                        exists = db.query(GuardDutyFinding).filter_by(native_id=native_id).first()
                        if exists:
                            continue

                        sev_num = f.get("Severity", 0)
                        severity = "high" if sev_num >= 7 else "medium" if sev_num >= 4 else "low"

                        gdf = GuardDutyFinding(
                            native_id=native_id,
                            provider="aws",
                            account_id=f.get("AccountId", ""),
                            region=f.get("Region", ""),
                            severity=severity,
                            finding_type=f.get("Type", ""),
                            title=f.get("Title", ""),
                            description=(f.get("Description") or "")[:500],
                            resource_type=f.get("Resource", {}).get("ResourceType", ""),
                            resource_id=f.get("Resource", {}).get("InstanceDetails", {}).get("InstanceId", ""),
                            entity_id=f.get("Resource", {}).get("AccessKeyDetails", {}).get("UserName", "")
                                      or f.get("Resource", {}).get("InstanceDetails", {}).get("InstanceId", "")
                                      or native_id[:20],
                            entity_type=_detect_entity_type(f),
                            raw={},
                            detected_at=_parse_dt(f.get("UpdatedAt")),
                        )
                        db.add(gdf)
                        db.commit()
                        new_count += 1
                    except Exception as e:
                        log.error(f"insert error for {native_id[:20]}: {e}")
                        db.rollback()
                    finally:
                        db.close()

                    # Feed to UBA
                    ingest_finding({
                        "id": native_id,
                        "type": f.get("Type", ""),
                        "title": f.get("Title", ""),
                        "severity": severity,
                        "region": f.get("Region", ""),
                        "description": (f.get("Description") or "")[:200],
                        "detected_at": str(f.get("UpdatedAt", "")),
                        "provider": "aws",
                    }, provider="aws")

        return new_count
    except Exception as e:
        log.error(f" poll error: {e}")
        return 0


def get_status():
    """Check GuardDuty status for the configured AWS account."""
    try:
        creds = providers.get("aws")
        if not creds:
            return {"status": "no_creds", "msg": "AWS not configured"}
    except Exception:
        return {"status": "error", "msg": "Failed to retrieve credentials"}

    try:
        import boto3
        session = boto3.Session(
            aws_access_key_id=creds.get("access_key", ""),
            aws_secret_access_key=creds.get("secret_key", ""),
            region_name=creds.get("region", "us-east-1"),
        )
        gd = session.client("guardduty")
        dets = gd.list_detectors().get("DetectorIds", [])
        if not dets:
            return {"status": "inactive", "msg": "GuardDuty is not enabled in this region"}
        det = gd.get_detector(DetectorId=dets[0])
        enabled = det.get("Status") == "ENABLED"
        return {
            "status": "active" if enabled else "suspended",
            "msg": f"GuardDuty {'active' if enabled else 'suspended'} — Detector {dets[0][:12]}...",
            "detector_id": dets[0],
        }
    except Exception as e:
        err = str(e)[:200]
        if "AccessDenied" in err or "not authorized" in err:
            return {"status": "no_perms", "msg": "Missing GuardDuty permissions."}
        return {"status": "error", "msg": err}


def toggle(action="enable"):
    """Enable or disable GuardDuty."""
    try:
        creds = providers.get("aws")
        if not creds:
            return {"error": "AWS not configured"}
    except Exception:
        return {"error": "Failed to retrieve credentials"}

    try:
        import boto3
        session = boto3.Session(
            aws_access_key_id=creds.get("access_key", ""),
            aws_secret_access_key=creds.get("secret_key", ""),
            region_name=creds.get("region", "us-east-1"),
        )
        gd = session.client("guardduty")
        dets = gd.list_detectors().get("DetectorIds", [])

        if action == "enable":
            if not dets:
                r = gd.create_detector(Enable=True, FindingPublishingFrequency="FIFTEEN_MINUTES")
                return {"ok": True, "msg": f"GuardDuty enabled. Detector: {r['DetectorId']}"}
            gd.update_detector(DetectorId=dets[0], Enable=True)
            return {"ok": True, "msg": f"GuardDuty re-enabled on {dets[0]}"}
        else:
            if dets:
                gd.update_detector(DetectorId=dets[0], Enable=False)
                return {"ok": True, "msg": "GuardDuty disabled"}
            return {"ok": True, "msg": "No detector found"}
    except Exception as e:
        return {"error": str(e)[:300]}


def get_findings(limit=100):
    """Get stored GuardDuty findings."""
    db = Session()
    try:
        findings = (
            db.query(GuardDutyFinding)
            .order_by(GuardDutyFinding.detected_at.desc())
            .limit(limit)
            .all()
        )
        return [
            {
                "id": str(f.id),
                "type": f.finding_type,
                "title": f.title,
                "severity": f.severity,
                "region": f.region,
                "description": f.description,
                "detected_at": f.detected_at.isoformat() if f.detected_at else "",
                "provider": f.provider,
            }
            for f in findings
        ]
    finally:
        db.close()


def _detect_entity_type(finding):
    """Detect entity type from GuardDuty finding."""
    resource = finding.get("Resource", {})
    if resource.get("AccessKeyDetails"):
        return "user"
    if resource.get("InstanceDetails"):
        return "instance"
    if resource.get("S3BucketDetails"):
        return "bucket"
    return "unknown"


def _parse_dt(val):
    """Parse a datetime from boto3 (could be string or datetime object)."""
    if val is None:
        return datetime.now(timezone.utc)
    if isinstance(val, datetime):
        return val
    try:
        return datetime.fromisoformat(str(val).replace("Z", "+00:00"))
    except Exception:
        return datetime.now(timezone.utc)
