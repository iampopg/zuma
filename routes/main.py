"""
Zuma Routes.
All Flask routes using the service layer. No business logic here.
"""
import io
import csv as _csv

from flask import Blueprint, jsonify, redirect, render_template, request, Response, session

from config import COMPLIANCE, ALL_PROVIDERS
from services import scanner, uba, guardduty, ai, providers
from services.auth import login_required, admin_required, get_current_user, needs_setup
from services import compliance as compliance_svc
import json

pages = Blueprint("pages", __name__)
api = Blueprint("api", __name__, url_prefix="/api")


# ── Setup + Auth Routes ───────────────────────────────────────────────────

@pages.route("/setup", methods=["GET", "POST"])
def setup_page():
    if not needs_setup():
        return redirect("/login")
    if request.method == "POST":
        from services.auth import create_first_user
        name = request.form.get("name", "")
        email = request.form.get("email", "")
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if password != confirm:
            return render_template("setup.html", error="Passwords do not match")
        ok, error = create_first_user(email, password, name)
        if ok:
            return redirect("/login")
        return render_template("setup.html", error=error)
    return render_template("setup.html", error=None)


@pages.route("/login", methods=["GET", "POST"])
def login_page():
    if needs_setup():
        return redirect("/setup")
    from services.auth import login
    if request.method == "POST":
        email = request.form.get("email", "")
        password = request.form.get("password", "")
        ok, error = login(email, password)
        if ok:
            from flask import session
            session.permanent = True
            return redirect(request.args.get("next", "/"))
        return render_template("login.html", error=error, success=None)
    return render_template("login.html", error=None, success=None)


@pages.route("/logout")
def logout_page():
    from services.auth import logout
    logout()
    return redirect("/login")


# ── Page Routes ───────────────────────────────────────────────────────────

@pages.route("/")
@login_required
def dashboard():
    saved_providers = providers.get_all()
    stats = uba.get_dashboard_stats()
    alerts = uba.get_alerts(limit=10)
    entities = uba.get_entities(limit=8)

    latest = scanner.get_latest_completed_scan()
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    pass_fail = {"pass": 0, "fail": 0}
    svc_sorted = []
    top_checks = []
    if latest:
        check_fails = {}
        for r in latest.get("csv_rows", []):
            st = r.get("STATUS", "").upper()
            if st == "PASS":
                pass_fail["pass"] += 1
            elif st == "FAIL":
                pass_fail["fail"] += 1
                sv = (r.get("SEVERITY") or "low").lower()
                if sv in sev_counts:
                    sev_counts[sv] += 1
                cid = r.get("CHECK_ID", "")
                if cid:
                    check_fails[cid] = check_fails.get(cid, 0) + 1
        svc_counts = {}
        for r in latest.get("csv_rows", []):
            if r.get("STATUS") == "FAIL":
                svc = r.get("SERVICE_NAME", "other")
                svc_counts[svc] = svc_counts.get(svc, 0) + 1
        svc_sorted = sorted(svc_counts.items(), key=lambda x: x[1], reverse=True)[:8]
        top_checks = sorted(check_fails.items(), key=lambda x: x[1], reverse=True)[:10]

    scans_run = len(scanner.get_scan_history(limit=1000))

    # Severity over time
    sev_trend = compliance_svc.get_severity_over_time()

    # Compliance watchlist (top 5 frameworks)
    comp_watchlist = compliance_svc.get_frameworks_from_scans()[:6]

    return render_template("dashboard.html",
        stats={**stats, "scans_run": scans_run, "providers_configured": len(saved_providers),
               "total_findings": len(guardduty.get_findings(limit=1000))},
        alerts=alerts, entities=entities,
        aws_configured=bool(saved_providers),
        sev_counts=sev_counts, pass_fail=pass_fail, svc_sorted=svc_sorted,
        latest_scan=latest, sev_trend=json.dumps(sev_trend),
        comp_watchlist=comp_watchlist, top_checks=top_checks,
        active="dashboard")


@pages.route("/providers")
@login_required
def providers_page():
    return render_template("providers.html",
        all_providers=ALL_PROVIDERS, saved=providers.get_all(), active="aws")


@pages.route("/scan")
@login_required
def scan_page():
    saved = providers.get_all()
    if not saved:
        return redirect("/providers")
    history = scanner.get_scan_history(limit=10)
    return render_template("scan.html",
        configured_providers=list(saved.keys()),
        compliance=COMPLIANCE, history=history, active="scan")


@pages.route("/scan/<scan_id>")
@login_required
def scan_report(scan_id):
    scan = scanner.get_scan(scan_id)
    if not scan:
        return redirect("/scan")
    rows = scan.get("csv_rows", [])
    if not rows:
        return render_template("scan_report_nocsv.html", scan=scan, scan_id=scan_id, active="scan")

    fails = [r for r in rows if r.get("STATUS") == "FAIL"]
    passes = [r for r in rows if r.get("STATUS") == "PASS"]
    sev_counts = {}
    for r in fails:
        s = (r.get("SEVERITY") or "low").lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1
    svc_counts = {}
    for r in fails:
        s = r.get("SERVICE_NAME") or "other"
        svc_counts[s] = svc_counts.get(s, 0) + 1
    svc_sorted = sorted(svc_counts.items(), key=lambda x: x[1], reverse=True)
    region_counts = {}
    for r in fails:
        reg = r.get("REGION") or "global"
        region_counts[reg] = region_counts.get(reg, 0) + 1
    region_sorted = sorted(region_counts.items(), key=lambda x: x[1], reverse=True)
    region_max = region_sorted[0][1] if region_sorted else 1
    unique_services = len(set(r.get("SERVICE_NAME", "") for r in rows if r.get("SERVICE_NAME")))

    safe_fields = ["STATUS", "SEVERITY", "SERVICE_NAME", "REGION", "CHECK_ID", "CHECK_TITLE",
                    "RESOURCE_UID", "STATUS_EXTENDED", "RISK", "REMEDIATION_RECOMMENDATION_TEXT", "DESCRIPTION", "COMPLIANCE"]
    safe_rows = [{k: (r.get(k, "") or "")[:500] for k in safe_fields} for r in rows]
    all_rows_json = json.dumps(safe_rows)

    return render_template("scan_report.html", scan=scan, scan_id=scan_id,
        fails=fails, passes=passes, sev_counts=sev_counts,
        svc_sorted=svc_sorted, total=len(rows),
        region_counts=region_counts, region_sorted=region_sorted, region_max=region_max,
        unique_services=unique_services, all_rows_json=all_rows_json, active="scan")


@pages.route("/scan/<scan_id>/pdf")
@login_required
def scan_report_pdf(scan_id):
    import os
    from pathlib import Path
    scan = scanner.get_scan(scan_id)
    if not scan:
        return redirect("/scan")
    rows = scan.get("csv_rows", [])
    fails = [r for r in rows if r.get("STATUS") == "FAIL"]
    passes = [r for r in rows if r.get("STATUS") == "PASS"]
    sev_counts = {}
    for r in fails:
        s = (r.get("SEVERITY") or "low").lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1
    svc_counts = {}
    for r in fails:
        s = r.get("SERVICE_NAME") or "other"
        svc_counts[s] = svc_counts.get(s, 0) + 1
    svc_sorted = sorted(svc_counts.items(), key=lambda x: x[1], reverse=True)
    logo_path = Path(__file__).parent.parent / "static" / "uploads" / "custom_logo.png"
    has_custom_logo = logo_path.exists()
    return render_template("scan_report_pdf.html", scan=scan, scan_id=scan_id,
        fails=fails, passes=passes, sev_counts=sev_counts,
        svc_sorted=svc_sorted, total=len(rows), active="scan", has_custom_logo=has_custom_logo)


@pages.route("/report")
@login_required
def reports_page():
    history = scanner.get_scan_history(limit=100)
    reports = []
    for s in history:
        scan = scanner.get_scan(s["scan_id"])
        if not scan:
            continue
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for r in scan.get("csv_rows", []):
            if r.get("STATUS") == "FAIL":
                sv = (r.get("SEVERITY") or "low").lower()
                if sv in sev_counts:
                    sev_counts[sv] += 1
        reports.append({**s, "severity_counts": sev_counts})
    return render_template("report.html", reports=reports, active="report")


@pages.route("/threats")
@login_required
def threats():
    alerts = uba.get_alerts(limit=200)
    return render_template("threats.html", alerts=alerts, active="threats")


@pages.route("/threats/<alert_id>")
@login_required
def threat_detail(alert_id):
    alert = uba.get_alert(alert_id)
    if not alert:
        return redirect("/threats")
    return render_template("threat_detail.html",
        alert=alert, entity=alert.get("entity", {}), active="threats")


@pages.route("/threats/<alert_id>/pdf")
@login_required
def threat_pdf(alert_id):
    alert = uba.get_alert(alert_id)
    if not alert:
        return redirect("/threats")
    return render_template("threat_pdf.html",
        alert=alert, entity=alert.get("entity", {}), active="threats")


@pages.route("/uba")
@login_required
def uba_page():
    entities = uba.get_entities(limit=200)
    return render_template("uba.html", entities=entities, active="uba")


@pages.route("/uba/<path:entity_id>")
@login_required
def uba_entity_page(entity_id):
    data = uba.get_entity_deep_dive(entity_id)
    if not data:
        return redirect("/uba")
    return render_template("uba_entity.html", **data, active="uba")


@pages.route("/guardduty")
@login_required
def guardduty_page():
    findings = guardduty.get_findings(limit=200)
    configured = list(providers.get_all().keys())
    return render_template("guardduty.html", findings=findings, configured=configured, active="guardduty")


@pages.route("/compliance")
@login_required
def compliance_page():
    scan_id = request.args.get("scan_id")
    frameworks = compliance_svc.get_frameworks_from_scans(scan_id)
    history = scanner.get_scan_history(limit=50)
    
    # Get current scan info if we have frameworks
    current_scan = None
    if frameworks:
        # The service gets scan inside, but we need it for the UI info
        db = __import__("db").Session()
        try:
            from db import Scan
            if scan_id:
                current_scan = db.query(Scan).get(scan_id)
            else:
                current_scan = db.query(Scan).filter_by(status="completed").order_by(Scan.started_at.desc()).first()
        finally:
            db.close()

    return render_template("compliance.html", 
        frameworks=frameworks, 
        all_scans=history,
        current_scan=current_scan,
        active="compliance")


@pages.route("/compliance/<path:framework_id>")
@login_required
def compliance_detail(framework_id):
    fw = compliance_svc.get_framework_detail(framework_id)
    if not fw:
        return redirect("/compliance")
    return render_template("compliance_detail.html", fw=fw, active="compliance")


@pages.route("/resources")
@login_required
def resources_page():
    resources, services = compliance_svc.get_resources_inventory()
    return render_template("resources.html", resources=resources, services=services, active="resources")


@pages.route("/services")
@login_required
def services_page():
    _, services = compliance_svc.get_resources_inventory()
    return render_template("services.html", services=services, active="services")


@pages.route("/profile")
@login_required
def profile_page():
    user = get_current_user()
    return render_template("profile.html", user=user, active="profile")


@pages.route("/ai")
@login_required
def ai_page():
    cfg = ai.get_config()
    completed_scans = scanner.get_scan_history(limit=10)
    alerts = uba.get_alerts(limit=5)
    entities = uba.get_entities(limit=5)
    return render_template("ai.html",
        alerts=alerts, entities=entities,
        ai_configured=bool(cfg.get("groq_key") or cfg.get("local_url")),
        completed_scans=[{"id": s["scan_id"], **s} for s in completed_scans],
        active="ai")


@pages.route("/aws-setup")
def aws_redir():
    return redirect("/providers")


@pages.route("/help")
@login_required
def help_page():
    return render_template("help.html", active="help")


# ── API Routes ────────────────────────────────────────────────────────────

@api.route("/providers/save", methods=["POST"])
def save_provider():
    d = request.json
    pid = d.pop("provider")
    providers.save(pid, d)
    return jsonify({"ok": True})


@api.route("/providers/upload-credentials", methods=["POST"])
def upload_credentials():
    """Upload a credentials file (e.g. GCP service account JSON). Saves to disk, returns path."""
    import os
    from pathlib import Path
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "No file uploaded"}), 400
    upload_dir = Path(__file__).parent.parent / ".credentials"
    upload_dir.mkdir(exist_ok=True)
    safe_name = f.filename.replace("/", "_").replace("..", "_")
    dest = upload_dir / safe_name
    f.save(str(dest))
    return jsonify({"ok": True, "path": str(dest)})


@api.route("/providers/test", methods=["POST"])
def test_provider():
    pid = request.json.get("provider")
    return jsonify(providers.test_connection(pid))


@api.route("/providers/check-permissions", methods=["POST"])
def check_perms():
    pid = request.json.get("provider")
    return jsonify(providers.check_permissions(pid))


@api.route("/scan/start", methods=["POST"])
@admin_required
def start_scan():
    print("\n[GOD_DEBUG] /api/scan/start triggered!")
    d = request.json
    print(f"[GOD_DEBUG] Payload: {d}")
    pid = d.get("provider", "aws")
    
    print(f"[GOD_DEBUG] Fetching credentials for {pid}...")
    creds = providers.get(pid)
    if not creds:
        print(f"[GOD_DEBUG] ERROR: {pid} not configured in DB")
        return jsonify({"error": f"{pid} not configured"}), 400

    # RBAC: check concurrent scan limit (max 1 running at a time)
    from db import Scan as ScanModel
    db = __import__("db").Session()
    try:
        print("[GOD_DEBUG] Checking if another scan is already running...")
        running = db.query(ScanModel).filter_by(status="running").count()
        if running >= 1:
            print("[GOD_DEBUG] REJECTED: Scan already in progress")
            return jsonify({"error": "A scan is already running. Wait for it to finish."}), 429
    finally:
        db.close()

    print(f"[GOD_DEBUG] Relaying to scanner logic for {pid}...")
    scan_id = scanner.start_scan(
        pid, creds,
        compliance=d.get("compliance", ""),
        severity=d.get("severity", ""),
    )
    print(f"[GOD_DEBUG] SUCCESS: Scan started with ID {scan_id}")
    return jsonify({"scan_id": scan_id})


@api.route("/scan/status/<scan_id>")
def scan_status(scan_id):
    status = scanner.get_live_status(scan_id)
    if status.get("status") == "not_found":
        return jsonify(status), 404
    return jsonify(status)


@api.route("/scan/stop/<scan_id>", methods=["POST"])
def stop_scan(scan_id):
    scanner.stop_scan(scan_id)
    return jsonify({"ok": True})


@api.route("/scan/download/<scan_id>")
def download_scan(scan_id):
    scan = scanner.get_scan(scan_id)
    if not scan:
        return "Not found", 404
    rows = scan.get("csv_rows", [])
    if not rows:
        return "No data", 404
    si = io.StringIO()
    w = _csv.DictWriter(si, fieldnames=rows[0].keys(), delimiter=";")
    w.writeheader()
    w.writerows(rows)
    return Response(si.getvalue(), mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename=zuma-scan-{scan_id}.csv"})


@api.route("/guardduty/status")
def gd_status():
    return jsonify(guardduty.get_status())


@api.route("/guardduty/gcp-status")
def gcp_status():
    """Check GCP SCC status."""
    from services.gcp_scc import check_status
    return jsonify(check_status())


@api.route("/guardduty/azure-status")
def azure_status():
    """Check Azure Defender status."""
    from services.azure_defender import check_status as az_check
    return jsonify(az_check())


@api.route("/guardduty/toggle", methods=["POST"])
def gd_toggle():
    action = request.json.get("action", "enable")
    return jsonify(guardduty.toggle(action))


@api.route("/guardduty/poll", methods=["POST"])
def gd_poll():
    """Poll all configured cloud detection services."""
    from services.gcp_scc import poll_gcp_scc
    from services.azure_defender import poll_azure_defender

    results = {}
    results["aws"] = guardduty.poll_guardduty()
    results["gcp"] = poll_gcp_scc()
    results["azure"] = poll_azure_defender()
    total_new = sum(results.values())
    total = len(guardduty.get_findings(limit=10000))
    return jsonify({"new_findings": total_new, "total": total, "by_provider": results})


@api.route("/uba/entity/<entity_id>")
def uba_entity_detail(entity_id):
    # entity_id here is the string entity_id, not the UUID
    from db import UBAEntity as UBAEntityModel
    db = __import__("db").Session()
    try:
        e = db.query(UBAEntityModel).filter_by(entity_id=entity_id).first()
        if not e:
            return jsonify({"error": "not found"}), 404
        return jsonify({
            "entity_id": e.entity_id,
            "entity_type": e.entity_type,
            "provider": e.provider,
            "risk_score": e.risk_score,
            "finding_count": e.finding_count,
            "first_seen": e.first_seen.isoformat() if e.first_seen else "",
            "last_seen": e.last_seen.isoformat() if e.last_seen else "",
            "baseline": {
                "observations": e.baseline_observations,
                "learning_complete": e.baseline_learning_complete,
                "avg_severity": e.baseline_avg_severity,
                "finding_types": e.baseline_finding_types,
                "hours": e.baseline_hours,
                "regions": e.baseline_regions,
            },
        })
    finally:
        db.close()


@api.route("/uba/decay", methods=["POST"])
def uba_decay():
    uba.decay_risk_scores()
    return jsonify({"ok": True})


@api.route("/uba/reset", methods=["POST"])
def uba_reset():
    uba.reset_uba()
    entities = uba.get_entities()
    alerts = uba.get_alerts()
    return jsonify({"ok": True, "entities": len(entities), "alerts": len(alerts)})


@api.route("/uba/force-detection", methods=["POST"])
@admin_required
def uba_force_detection():
    """Force all entities into detecting mode (skip learning phase)."""
    from db import UBAEntity
    db = __import__("db").Session()
    try:
        entities = db.query(UBAEntity).filter_by(baseline_learning_complete=False).all()
        for e in entities:
            e.baseline_learning_complete = True
        db.commit()
        return jsonify({"ok": True, "affected": len(entities)})
    finally:
        db.close()


@api.route("/ai/save", methods=["POST"])
@login_required
def save_ai_config():
    ai.save_config(request.json)
    return jsonify({"ok": True})


@api.route("/ai/chat", methods=["POST"])
@login_required
def ai_chat():
    msg = request.json.get("message", "")
    scan_id = request.json.get("scan_id", "")
    history = request.json.get("history", [])
    result = ai.chat(msg, scan_id=scan_id, history=history)
    if "error" in result:
        status_code = 401 if "401" in result["error"] or "Unauthorized" in result["error"] else 500
        return jsonify(result), status_code
    return jsonify(result)


@api.route("/health")
def health():
    from db import engine
    from sqlalchemy import text
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return jsonify({"status": "healthy", "db": True})
    except Exception as e:
        return jsonify({"status": "unhealthy", "db": False, "error": str(e)[:100]}), 503


@api.route("/uba/rules")
@login_required
def list_rules():
    from db import UBARule
    db = __import__("db").Session()
    try:
        rules = db.query(UBARule).order_by(UBARule.created_at).all()
        return jsonify([{
            "id": r.id, "name": r.name, "description": r.description,
            "enabled": r.enabled, "conditions": r.conditions,
            "alert_severity": r.alert_severity,
            "alert_title_template": r.alert_title_template,
        } for r in rules])
    finally:
        db.close()


@api.route("/uba/rules", methods=["POST"])
@admin_required
def create_rule():
    from db import UBARule
    d = request.json
    db = __import__("db").Session()
    try:
        rule = UBARule(
            name=d.get("name", ""),
            description=d.get("description", ""),
            enabled=d.get("enabled", True),
            conditions=d.get("conditions", {}),
            alert_severity=d.get("alert_severity", "high"),
            alert_title_template=d.get("alert_title_template", ""),
        )
        db.add(rule)
        db.commit()
        return jsonify({"ok": True, "id": rule.id})
    finally:
        db.close()


@api.route("/uba/rules/<rule_id>", methods=["PATCH"])
@admin_required
def update_rule(rule_id):
    from db import UBARule
    d = request.json
    db = __import__("db").Session()
    try:
        rule = db.query(UBARule).get(rule_id)
        if not rule:
            return jsonify({"error": "Not found"}), 404
        for field in ("name", "description", "enabled", "conditions", "alert_severity", "alert_title_template"):
            if field in d:
                setattr(rule, field, d[field])
        db.commit()
        return jsonify({"ok": True})
    finally:
        db.close()


@api.route("/uba/rules/<rule_id>", methods=["DELETE"])
@admin_required
def delete_rule(rule_id):
    from db import UBARule
    db = __import__("db").Session()
    try:
        rule = db.query(UBARule).get(rule_id)
        if rule:
            db.delete(rule)
            db.commit()
        return jsonify({"ok": True})
    finally:
        db.close()


@api.route("/auth/change-password", methods=["POST"])
@login_required
def change_password():
    from services.auth import change_password as _change
    d = request.json
    ok, error = _change(
        session["user_id"],
        d.get("current_password", ""),
        d.get("new_password", ""),
    )
    if ok:
        return jsonify({"ok": True})
    return jsonify({"error": error}), 400


@api.route("/auth/reset-password", methods=["POST"])
@admin_required
def admin_reset_pw():
    from services.auth import admin_reset_password
    d = request.json
    ok, error = admin_reset_password(d.get("user_id", ""), d.get("new_password", ""))
    if ok:
        return jsonify({"ok": True})
    return jsonify({"error": error}), 400


@api.route("/data/reset-uba", methods=["POST"])
@admin_required
def reset_uba_data():
    """Clear all UBA entities, alerts, history and re-ingest from scans."""
    uba.reset_uba()
    entities = uba.get_entities()
    alerts = uba.get_alerts()
    return jsonify({"ok": True, "entities": len(entities), "alerts": len(alerts)})


@api.route("/data/reset-detections", methods=["POST"])
@admin_required
def reset_detections():
    """Clear all GuardDuty/SCC/Defender findings."""
    from db import GuardDutyFinding
    db = __import__("db").Session()
    try:
        count = db.query(GuardDutyFinding).count()
        db.query(GuardDutyFinding).delete()
        db.commit()
        return jsonify({"ok": True, "deleted": count})
    finally:
        db.close()


@api.route("/data/reset-scans", methods=["POST"])
@admin_required
def reset_scans():
    """Clear all scan data (scans + findings + lines)."""
    from db import Scan as ScanModel, ScanFinding, ScanLine
    db = __import__("db").Session()
    try:
        db.query(ScanLine).delete()
        db.query(ScanFinding).delete()
        count = db.query(ScanModel).count()
        db.query(ScanModel).delete()
        db.commit()
        return jsonify({"ok": True, "deleted": count})
    finally:
        db.close()


@api.route("/data/reset-all", methods=["POST"])
@admin_required
def reset_all_data():
    """Nuclear option — clear everything except users and AI config."""
    from db import (Scan as ScanModel, ScanFinding, ScanLine,
                    GuardDutyFinding, UBAEntity, UBAAlert, UBAHistory, AIAuditLog)
    db = __import__("db").Session()
    try:
        for model in [ScanLine, ScanFinding, ScanModel, AIAuditLog, UBAHistory, UBAAlert, UBAEntity, GuardDutyFinding]:
            db.query(model).delete()
        db.commit()
        return jsonify({"ok": True})
    finally:
        db.close()
