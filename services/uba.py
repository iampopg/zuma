import logging
log = logging.getLogger("zuma.uba")
"""
Zuma UBA Service.
Entity risk scoring, baseline learning, anomaly detection, alerts.
All backed by Postgres.
"""
import uuid
from datetime import datetime, timezone, timedelta

from db import Session, UBAEntity, UBAAlert, UBAHistory, ScanFinding, UBARule

# Attack-type bonuses from Zuma plan §6.3
ATTACK_TYPE_BONUS = {
    "PrivilegeEscalation": 20,
    "Exfiltration": 20,
    "LateralMovement": 15,
    "Persistence": 15,
    "UnauthorizedAccess": 10,
    "Recon": 5,
    "CryptoCurrency": 10,
    "Trojan": 15,
    "Backdoor": 15,
    "Impact": 10,
}

SEV_RISK = {"critical": 40, "high": 25, "medium": 10, "low": 3}
SEV_SCORE = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def ingest_finding(finding_dict, provider="aws"):
    """
    Main UBA entry point. Called after each GuardDuty finding or scan failure.
    finding_dict keys: id, type, title, severity, region, description, detected_at
    """
    db = Session()
    try:
        entity_key = finding_dict.get("type", "unknown").split("/")[0]
        sev = finding_dict.get("severity", "low").lower()
        region = finding_dict.get("region", "")
        ftype = finding_dict.get("title", "unknown")
        now = datetime.now(timezone.utc)

        # Upsert entity
        entity = db.query(UBAEntity).filter_by(entity_id=entity_key, provider=provider).first()
        if not entity:
            entity = UBAEntity(
                entity_id=entity_key,
                entity_type="finding",
                provider=provider,
                baseline_learning_started=now,
            )
            db.add(entity)
            db.flush()

        entity.finding_count += 1
        entity.last_seen = now

        # Update baseline
        _update_baseline(entity, sev, ftype, region, now)

        # Score risk
        anomaly_type = _score_risk(entity, sev, ftype, region)

        # Add history
        db.add(UBAHistory(
            entity_id=entity.id,
            title=ftype,
            severity=sev,
            region=region,
            anomaly_type=anomaly_type,
        ))

        # Trim history to 50
        count = db.query(UBAHistory).filter_by(entity_id=entity.id).count()
        if count > 50:
            oldest = (
                db.query(UBAHistory)
                .filter_by(entity_id=entity.id)
                .order_by(UBAHistory.created_at.asc())
                .limit(count - 50)
                .all()
            )
            for h in oldest:
                db.delete(h)

        # Fire alert if needed
        if sev in ("high", "critical") or anomaly_type:
            _maybe_fire_alert(db, entity, finding_dict, anomaly_type)

        db.commit()
    except Exception as e:
        db.rollback()
        log.error(f" ingest error: {e}")
    finally:
        db.close()


def _update_baseline(entity, severity, ftype, region, now):
    """Update entity baseline with exponential moving average."""
    entity.baseline_observations += 1
    alpha = 0.1

    sev_score = SEV_SCORE.get(severity, 1)
    if entity.baseline_avg_severity:
        entity.baseline_avg_severity = alpha * sev_score + (1 - alpha) * entity.baseline_avg_severity
    else:
        entity.baseline_avg_severity = float(sev_score)

    # Type distribution
    types = entity.baseline_finding_types or {}
    types[ftype] = types.get(ftype, 0) + 1
    entity.baseline_finding_types = types

    # Hour distribution
    hours = entity.baseline_hours or {}
    h = str(now.hour)
    hours[h] = hours.get(h, 0) + 1
    entity.baseline_hours = hours

    # Region distribution
    if region:
        regions = entity.baseline_regions or {}
        regions[region] = regions.get(region, 0) + 1
        entity.baseline_regions = regions

    # Check learning phase (7 days + 10 observations)
    if not entity.baseline_learning_complete and entity.baseline_learning_started:
        try:
            started = entity.baseline_learning_started
            if started and started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            age_days = (now - started).total_seconds() / 86400
        except Exception:
            age_days = 0
        if age_days >= 7 and entity.baseline_observations >= 10:
            entity.baseline_learning_complete = True


def _score_risk(entity, severity, ftype, region):
    """Calculate risk score with attack-type bonuses and anomaly detection."""
    base_risk = SEV_RISK.get(severity, 3)

    # Attack-type bonus
    attack_bonus = 0
    for pattern, bonus in ATTACK_TYPE_BONUS.items():
        if pattern.lower() in ftype.lower():
            attack_bonus = max(attack_bonus, bonus)

    # Anomaly detection (only after baseline learning)
    deviation_bonus = 0
    anomaly_type = None

    if entity.baseline_learning_complete:
        types = entity.baseline_finding_types or {}
        total_types = sum(types.values()) or 1
        type_freq = types.get(ftype, 0) / total_types
        if type_freq < 0.05:
            deviation_bonus += 15
            anomaly_type = "rare_finding_type"

        hours = entity.baseline_hours or {}
        total_hours = sum(hours.values()) or 1
        h = str(datetime.now(timezone.utc).hour)
        hour_freq = hours.get(h, 0) / total_hours
        if hour_freq < 0.02:
            deviation_bonus += 10
            anomaly_type = anomaly_type or "unusual_hour"

        regions = entity.baseline_regions or {}
        if region and region not in regions:
            deviation_bonus += 10
            anomaly_type = anomaly_type or "new_region"

    # Diminishing returns
    headroom = 100 - entity.risk_score
    increment = (base_risk + attack_bonus + deviation_bonus) * (headroom / 100)
    entity.risk_score = min(100, round(entity.risk_score + increment, 2))

    return anomaly_type


def _maybe_fire_alert(db, entity, finding_dict, anomaly_type):
    """Evaluate UBA rules and fire alerts if conditions match."""
    title = finding_dict.get("title", "")
    sev = finding_dict.get("severity", "low")

    # Dedup check
    existing = db.query(UBAAlert).filter_by(entity_id=entity.id, title=title).first()
    if existing:
        return

    # Load enabled rules
    rules = db.query(UBARule).filter_by(enabled=True).all()
    fired = False

    for rule in rules:
        cond = rule.conditions or {}
        match = True

        # Check severity condition
        if "severity" in cond:
            if sev not in cond["severity"]:
                match = False

        # Check anomaly type condition
        if "anomaly_types" in cond and match:
            if not anomaly_type:
                match = False
            else:
                type_match = any(at.lower() in (anomaly_type or "").lower() for at in cond["anomaly_types"])
                if not type_match:
                    # Also check finding type/title
                    type_match = any(at.lower() in title.lower() for at in cond["anomaly_types"])
                if not type_match:
                    match = False

        # Check min risk condition
        if "min_risk" in cond and match:
            if entity.risk_score < cond["min_risk"]:
                match = False

        if match:
            alert_title = rule.alert_title_template.format(
                title=title, entity_id=entity.entity_id,
                severity=sev, provider=entity.provider,
            ) if rule.alert_title_template else title

            alert = UBAAlert(
                id=str(uuid.uuid4())[:8],
                entity_id=entity.id,
                severity=rule.alert_severity,
                title=alert_title,
                description=finding_dict.get("description", ""),
                region=finding_dict.get("region", ""),
                provider=entity.provider,
                anomaly_type=anomaly_type,
            )
            db.add(alert)
            db.flush()
            fired = True

            # Queue AI enrichment
            import threading
            threading.Thread(
                target=_enrich_alert_with_ai,
                args=(alert.id, entity.entity_id, alert_title, rule.alert_severity,
                      entity.risk_score, finding_dict.get("description", "")),
                daemon=True,
            ).start()
            break  # One alert per finding

    # Fallback: if no rule matched but severity is high/critical, still alert
    if not fired and sev in ("high", "critical"):
        alert = UBAAlert(
            id=str(uuid.uuid4())[:8],
            entity_id=entity.id,
            severity=sev,
            title=title,
            description=finding_dict.get("description", ""),
            region=finding_dict.get("region", ""),
            provider=entity.provider,
            anomaly_type=anomaly_type,
        )
        db.add(alert)
        db.flush()

        import threading
        threading.Thread(
            target=_enrich_alert_with_ai,
            args=(alert.id, entity.entity_id, title, sev,
                  entity.risk_score, finding_dict.get("description", "")),
            daemon=True,
        ).start()


def ingest_scan_failures(scan_id, provider):
    """Process FAIL findings from a completed scan into UBA."""
    db = Session()
    try:
        fails = db.query(ScanFinding).filter_by(scan_id=scan_id, status="FAIL").all()
        for f in fails:
            entity_key = f.resource_uid or f.check_id or "unknown"
            finding = {
                "id": f"{f.check_id}-{entity_key[:20]}",
                "type": f.service_name or "",
                "title": f.check_id or "",
                "severity": f.severity or "low",
                "region": f.region or "",
                "description": (f.status_extended or "")[:200],
                "detected_at": datetime.now(timezone.utc).isoformat(),
            }
            # Close this session before calling ingest (it opens its own)
            db.close()
            ingest_finding(finding, provider)
            db = Session()
    except Exception as e:
        log.error(f" scan ingest error: {e}")
    finally:
        db.close()


def decay_risk_scores(pct=0.05):
    """Decay all entity risk scores. Call daily."""
    db = Session()
    try:
        entities = db.query(UBAEntity).filter(UBAEntity.risk_score > 0).all()
        for e in entities:
            e.risk_score = round(e.risk_score * (1 - pct), 2)
            if e.risk_score < 1:
                e.risk_score = 0
        db.commit()
    finally:
        db.close()


def reset_uba():
    """Reset all UBA data and re-learn from existing scans."""
    db = Session()
    try:
        db.query(UBAHistory).delete()
        db.query(UBAAlert).delete()
        db.query(UBAEntity).delete()
        db.commit()
    finally:
        db.close()

    # Re-ingest from all completed scans
    from db import Scan
    db = Session()
    try:
        scans = db.query(Scan).filter_by(status="completed").all()
        scan_ids = [(s.id, s.provider) for s in scans]
    finally:
        db.close()

    for sid, prov in scan_ids:
        ingest_scan_failures(sid, prov)


def force_baseline_completion(entity_id=None):
    """Manually end the learning phase and start detection mode for one or all entities."""
    db = Session()
    try:
        query = db.query(UBAEntity)
        if entity_id:
            query = query.filter_by(entity_id=entity_id)
        
        entities = query.all()
        for e in entities:
            e.baseline_learning_complete = True
            e.baseline_observations = max(e.baseline_observations, 10)
        
        db.commit()
        return len(entities)
    except Exception as e:
        db.rollback()
        log.error(f"Force baseline error: {e}")
        return 0
    finally:
        db.close()


def get_entities(limit=100):
    """Get all entities sorted by risk score."""
    db = Session()
    try:
        entities = (
            db.query(UBAEntity)
            .order_by(UBAEntity.risk_score.desc())
            .limit(limit)
            .all()
        )
        return [
            {
                "entity_id": e.entity_id,
                "entity_type": e.entity_type,
                "provider": e.provider,
                "risk_score": e.risk_score,
                "finding_count": e.finding_count,
                "first_seen": e.first_seen.isoformat() if e.first_seen else "",
                "last_seen": e.last_seen.isoformat() if e.last_seen else "",
                "baseline_phase": "detecting" if e.baseline_learning_complete else "learning",
                "observations": e.baseline_observations,
            }
            for e in entities
        ]
    finally:
        db.close()


def get_alerts(limit=100):
    """Get all alerts sorted by newest first."""
    db = Session()
    try:
        alerts = (
            db.query(UBAAlert)
            .order_by(UBAAlert.created_at.desc())
            .limit(limit)
            .all()
        )
        return [
            {
                "id": a.id,
                "severity": a.severity,
                "title": a.title,
                "description": a.description,
                "region": a.region,
                "provider": a.provider,
                "anomaly_type": a.anomaly_type,
                "acknowledged": a.acknowledged,
                "entity_id": str(a.entity_id),
                "created_at": a.created_at.isoformat() if a.created_at else "",
            }
            for a in alerts
        ]
    finally:
        db.close()


def get_alert(alert_id):
    """Get a single alert."""
    db = Session()
    try:
        a = db.query(UBAAlert).get(alert_id)
        if not a:
            return None
        entity = db.query(UBAEntity).get(a.entity_id)
        return {
            "id": a.id,
            "severity": a.severity,
            "title": a.title,
            "description": a.description,
            "region": a.region,
            "provider": a.provider,
            "anomaly_type": a.anomaly_type,
            "acknowledged": a.acknowledged,
            "created_at": a.created_at.isoformat() if a.created_at else "",
            "entity": {
                "entity_id": entity.entity_id if entity else "",
                "risk_score": entity.risk_score if entity else 0,
                "finding_count": entity.finding_count if entity else 0,
                "baseline_phase": "detecting" if entity and entity.baseline_learning_complete else "learning",
            } if entity else {},
        }
    finally:
        db.close()


def get_dashboard_stats():
    """Get stats for the dashboard overview."""
    db = Session()
    try:
        total_alerts = db.query(UBAAlert).count()
        critical = db.query(UBAAlert).filter_by(severity="critical").count()
        high = db.query(UBAAlert).filter_by(severity="high").count()
        entities_at_risk = db.query(UBAEntity).filter(UBAEntity.risk_score >= 60).count()
        total_entities = db.query(UBAEntity).count()

        return {
            "total_alerts": total_alerts,
            "critical": critical,
            "high": high,
            "entities_at_risk": entities_at_risk,
            "total_entities": total_entities,
        }
    finally:
        db.close()


def get_entity_deep_dive(entity_id_str):
    """Get full entity data for the deep-dive page."""
    db = Session()
    try:
        entity = db.query(UBAEntity).filter_by(entity_id=entity_id_str).first()
        if not entity:
            return None

        # Alerts for this entity
        alerts = (
            db.query(UBAAlert)
            .filter_by(entity_id=entity.id)
            .order_by(UBAAlert.created_at.desc())
            .limit(20)
            .all()
        )
        alerts_list = [
            {
                "id": a.id,
                "severity": a.severity,
                "title": a.title,
                "description": a.description,
                "region": a.region,
                "anomaly_type": a.anomaly_type,
                "ai_explanation": a.ai_explanation,
                "created_at": a.created_at.isoformat() if a.created_at else "",
            }
            for a in alerts
        ]

        # History
        history = (
            db.query(UBAHistory)
            .filter_by(entity_id=entity.id)
            .order_by(UBAHistory.created_at.desc())
            .limit(50)
            .all()
        )
        history_list = [
            {
                "title": h.title,
                "severity": h.severity,
                "region": h.region,
                "anomaly_type": h.anomaly_type,
                "created_at": h.created_at.isoformat() if h.created_at else "",
            }
            for h in history
        ]

        # Baseline data for charts
        finding_types = sorted(
            (entity.baseline_finding_types or {}).items(),
            key=lambda x: x[1], reverse=True
        )[:10]
        finding_types_max = finding_types[0][1] if finding_types else 1

        regions = sorted(
            (entity.baseline_regions or {}).items(),
            key=lambda x: x[1], reverse=True
        )
        regions_max = regions[0][1] if regions else 1

        hours = entity.baseline_hours or {}
        hours_max = max(hours.values()) if hours else 1

        return {
            "entity": {
                "entity_id": entity.entity_id,
                "entity_type": entity.entity_type,
                "provider": entity.provider,
                "risk_score": entity.risk_score,
                "finding_count": entity.finding_count,
                "first_seen": entity.first_seen.isoformat() if entity.first_seen else "",
                "last_seen": entity.last_seen.isoformat() if entity.last_seen else "",
                "baseline_phase": "detecting" if entity.baseline_learning_complete else "learning",
                "observations": entity.baseline_observations,
                "avg_severity": entity.baseline_avg_severity or 0,
            },
            "alerts": alerts_list,
            "history": history_list,
            "finding_types": finding_types,
            "finding_types_max": finding_types_max,
            "regions": regions,
            "regions_max": regions_max,
            "hours": hours,
            "hours_max": hours_max,
        }
    finally:
        db.close()


def _enrich_alert_with_ai(alert_id, entity_id_str, title, severity, risk_score, description):
    """Background: call AI to explain an alert, save to DB."""
    try:
        from services.ai import chat
        msg = (
            f"Explain this security alert concisely (3 sentences max):\n"
            f"Entity: {entity_id_str}\n"
            f"Alert: {title}\n"
            f"Severity: {severity}\n"
            f"Risk Score: {risk_score:.0f}/100\n"
            f"Description: {description[:200]}\n"
            f"What is the threat? What should the team do immediately?"
        )
        result = chat(msg)
        explanation = result.get("response", "")
        if not explanation:
            return

        db = Session()
        try:
            alert = db.query(UBAAlert).get(alert_id)
            if alert:
                alert.ai_explanation = explanation
                db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()
    except Exception as e:
        log.error(f" AI enrichment failed for alert {alert_id}: {e}")
