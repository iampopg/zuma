"""
Zuma Metrics endpoint.
Exposes Prometheus-compatible metrics from the Flask dashboard DB.
"""
from flask import Blueprint, Response

from db import Session, UBAEntity, UBAAlert, GuardDutyFinding, Scan, ScanFinding, AIAuditLog

metrics_bp = Blueprint("metrics", __name__)


@metrics_bp.route("/metrics")
def prometheus_metrics():
    db = Session()
    try:
        lines = []
        lines.append("# HELP zuma_uba_entities_total Total UBA entities tracked")
        lines.append("# TYPE zuma_uba_entities_total gauge")
        lines.append(f"zuma_uba_entities_total {db.query(UBAEntity).count()}")

        lines.append("# HELP zuma_uba_entities_at_risk Entities with risk >= 60")
        lines.append("# TYPE zuma_uba_entities_at_risk gauge")
        lines.append(f"zuma_uba_entities_at_risk {db.query(UBAEntity).filter(UBAEntity.risk_score >= 60).count()}")

        lines.append("# HELP zuma_uba_entities_learning Entities in learning phase")
        lines.append("# TYPE zuma_uba_entities_learning gauge")
        lines.append(f"zuma_uba_entities_learning {db.query(UBAEntity).filter_by(baseline_learning_complete=False).count()}")

        lines.append("# HELP zuma_uba_alerts_total Total UBA alerts")
        lines.append("# TYPE zuma_uba_alerts_total gauge")
        total_alerts = db.query(UBAAlert).count()
        lines.append(f"zuma_uba_alerts_total {total_alerts}")

        for sev in ("critical", "high", "medium", "low"):
            c = db.query(UBAAlert).filter_by(severity=sev).count()
            lines.append(f'zuma_uba_alerts_by_severity{{severity="{sev}"}} {c}')

        lines.append("# HELP zuma_guardduty_findings_total Total cloud detection findings")
        lines.append("# TYPE zuma_guardduty_findings_total gauge")
        lines.append(f"zuma_guardduty_findings_total {db.query(GuardDutyFinding).count()}")

        for prov in ("aws", "gcp", "azure"):
            c = db.query(GuardDutyFinding).filter_by(provider=prov).count()
            lines.append(f'zuma_guardduty_findings_by_provider{{provider="{prov}"}} {c}')

        lines.append("# HELP zuma_scans_total Total completed scans")
        lines.append("# TYPE zuma_scans_total gauge")
        lines.append(f"zuma_scans_total {db.query(Scan).filter_by(status='completed').count()}")

        lines.append("# HELP zuma_scan_findings_total Total scan findings")
        lines.append("# TYPE zuma_scan_findings_total gauge")
        lines.append(f"zuma_scan_findings_total {db.query(ScanFinding).count()}")

        for st in ("PASS", "FAIL"):
            c = db.query(ScanFinding).filter_by(status=st).count()
            lines.append(f'zuma_scan_findings_by_status{{status="{st}"}} {c}')

        lines.append("# HELP zuma_ai_calls_total Total AI inference calls")
        lines.append("# TYPE zuma_ai_calls_total gauge")
        lines.append(f"zuma_ai_calls_total {db.query(AIAuditLog).count()}")

        return Response("\n".join(lines) + "\n", mimetype="text/plain; charset=utf-8")
    finally:
        db.close()
