"""
Zuma MCP Tools — Local Implementation.

Same 5 tools as the Prowler MCP server's zuma_uba_tools.py,
but executed locally against the Flask DB.

AI calls these via function-calling (tool_use). When the AI returns
a tool_call, we execute the matching function and feed results back.
"""
import json
from datetime import datetime, timezone, timedelta

from db import Session, UBAAlert, UBAEntity, UBAHistory, GuardDutyFinding, Scan, ScanFinding

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "get_uba_alerts",
            "description": "Get recent UBA security alerts. Use for 'What are the current threats?' or 'Show critical alerts'.",
            "parameters": {
                "type": "object",
                "properties": {
                    "severity": {"type": "string", "enum": ["all", "critical", "high", "medium", "low"]},
                    "limit": {"type": "integer", "default": 10},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_entity_risk_profile",
            "description": "Get full risk profile for a cloud entity. Use to investigate a specific user, role, IP, or instance.",
            "parameters": {
                "type": "object",
                "properties": {
                    "entity_id": {"type": "string", "description": "Entity identifier"},
                },
                "required": ["entity_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_threat_summary",
            "description": "Get overall threat landscape summary. Use for 'What is the threat level?' or 'Security overview'.",
            "parameters": {
                "type": "object",
                "properties": {
                    "hours": {"type": "integer", "default": 24},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_cloud_detections",
            "description": "Get GuardDuty/GCP SCC/Azure Defender findings. Use for 'What GuardDuty findings?' or 'Show AWS findings'.",
            "parameters": {
                "type": "object",
                "properties": {
                    "provider": {"type": "string", "enum": ["all", "aws", "gcp", "azure"]},
                    "severity": {"type": "string", "enum": ["all", "critical", "high", "medium", "low"]},
                    "limit": {"type": "integer", "default": 10},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_scan_results",
            "description": "Get Prowler scan results. Leave scan_id empty for latest scan.",
            "parameters": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string", "default": ""},
                },
            },
        },
    },
]


# ── Tool Implementations ──────────────────────────────────────────────────

def get_uba_alerts(severity="all", limit=10):
    db = Session()
    try:
        q = db.query(UBAAlert).order_by(UBAAlert.created_at.desc())
        if severity != "all":
            q = q.filter_by(severity=severity)
        alerts = q.limit(min(limit, 20)).all()
        results = []
        for a in alerts:
            entity = db.query(UBAEntity).get(a.entity_id) if a.entity_id else None
            results.append({
                "id": a.id, "severity": a.severity, "title": a.title,
                "description": a.description[:200], "region": a.region,
                "provider": a.provider, "anomaly_type": a.anomaly_type,
                "entity_id": entity.entity_id if entity else "",
                "entity_risk_score": entity.risk_score if entity else 0,
                "created_at": a.created_at.isoformat() if a.created_at else "",
            })
        return results
    finally:
        db.close()


def get_entity_risk_profile(entity_id):
    db = Session()
    try:
        entity = db.query(UBAEntity).filter_by(entity_id=entity_id).first()
        if not entity:
            return {"error": f"Entity '{entity_id}' not found"}
        alerts = db.query(UBAAlert).filter_by(entity_id=entity.id).order_by(UBAAlert.created_at.desc()).limit(5).all()
        history = db.query(UBAHistory).filter_by(entity_id=entity.id).order_by(UBAHistory.created_at.desc()).limit(10).all()
        return {
            "entity_id": entity.entity_id, "entity_type": entity.entity_type,
            "provider": entity.provider, "risk_score": entity.risk_score,
            "finding_count": entity.finding_count,
            "baseline_phase": "detecting" if entity.baseline_learning_complete else "learning",
            "observations": entity.baseline_observations,
            "avg_severity": entity.baseline_avg_severity,
            "top_finding_types": dict(sorted((entity.baseline_finding_types or {}).items(), key=lambda x: x[1], reverse=True)[:5]),
            "regions": entity.baseline_regions or {},
            "recent_alerts": [{"severity": a.severity, "title": a.title, "anomaly": a.anomaly_type} for a in alerts],
            "recent_history": [{"title": h.title, "severity": h.severity, "region": h.region} for h in history],
        }
    finally:
        db.close()


def get_threat_summary(hours=24):
    hours = min(hours, 168)
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    db = Session()
    try:
        alerts = db.query(UBAAlert).filter(UBAAlert.created_at >= since).all()
        sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for a in alerts:
            if a.severity in sev:
                sev[a.severity] += 1
        top = db.query(UBAEntity).order_by(UBAEntity.risk_score.desc()).limit(5).all()
        providers = {}
        for f in db.query(GuardDutyFinding).filter(GuardDutyFinding.ingested_at >= since).all():
            providers[f.provider] = providers.get(f.provider, 0) + 1
        return {
            "hours": hours, "total_alerts": len(alerts), "severity": sev,
            "cloud_detections": sum(providers.values()),
            "providers_affected": providers,
            "top_risky_entities": [{"entity_id": e.entity_id, "risk_score": e.risk_score, "provider": e.provider} for e in top],
            "entities_at_risk": db.query(UBAEntity).filter(UBAEntity.risk_score >= 60).count(),
        }
    finally:
        db.close()


def get_cloud_detections(provider="all", severity="all", limit=10):
    db = Session()
    try:
        q = db.query(GuardDutyFinding).order_by(GuardDutyFinding.detected_at.desc())
        if provider != "all":
            q = q.filter_by(provider=provider)
        if severity != "all":
            q = q.filter_by(severity=severity)
        return [
            {"provider": f.provider, "severity": f.severity, "type": f.finding_type,
             "title": f.title, "entity_id": f.entity_id, "region": f.region,
             "detected_at": f.detected_at.isoformat() if f.detected_at else ""}
            for f in q.limit(min(limit, 20)).all()
        ]
    finally:
        db.close()


def get_scan_results(scan_id=""):
    db = Session()
    try:
        scan = db.query(Scan).get(scan_id) if scan_id else db.query(Scan).filter_by(status="completed").order_by(Scan.started_at.desc()).first()
        if not scan:
            return {"error": "No scan found"}
        fails = db.query(ScanFinding).filter_by(scan_id=scan.id, status="FAIL").all()
        sev, svc = {}, {}
        for f in fails:
            s = (f.severity or "low").lower()
            sev[s] = sev.get(s, 0) + 1
            sv = f.service_name or "other"
            svc[sv] = svc.get(sv, 0) + 1
        return {
            "scan_id": scan.id, "provider": scan.provider, "compliance": scan.compliance,
            "total": scan.total_count, "passed": scan.pass_count, "failed": scan.fail_count,
            "pass_rate": f"{(scan.pass_count / max(scan.total_count, 1) * 100):.0f}%",
            "severity": sev,
            "top_failing_services": dict(sorted(svc.items(), key=lambda x: x[1], reverse=True)[:8]),
            "sample_failures": [
                {"check_id": f.check_id, "service": f.service_name, "severity": f.severity,
                 "region": f.region, "description": (f.status_extended or "")[:150]}
                for f in fails[:15]
            ],
        }
    finally:
        db.close()


# ── Dispatcher ────────────────────────────────────────────────────────────

TOOL_FUNCTIONS = {
    "get_uba_alerts": get_uba_alerts,
    "get_entity_risk_profile": get_entity_risk_profile,
    "get_threat_summary": get_threat_summary,
    "get_cloud_detections": get_cloud_detections,
    "get_scan_results": get_scan_results,
}


def execute_tool(name, arguments):
    """Execute a tool by name. Returns JSON string."""
    fn = TOOL_FUNCTIONS.get(name)
    if not fn:
        return json.dumps({"error": f"Unknown tool: {name}"})
    try:
        return json.dumps(fn(**arguments), default=str)
    except Exception as e:
        return json.dumps({"error": str(e)[:300]})
