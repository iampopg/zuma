"""
Zuma Compliance Service.
Parses compliance data from scan findings for framework drill-down.
"""
from collections import defaultdict
from db import Session, ScanFinding, Scan


def get_frameworks_from_scans(scan_id=None):
    """Get all compliance frameworks with pass/fail stats from a specific or latest scan."""
    db = Session()
    try:
        if scan_id:
            scan = db.query(Scan).get(scan_id)
        else:
            scan = db.query(Scan).filter_by(status="completed").order_by(Scan.started_at.desc()).first()
            
        if not scan:
            return []

        findings = db.query(ScanFinding).filter_by(scan_id=scan.id).all()
        fw_stats = defaultdict(lambda: {"pass": 0, "fail": 0, "total": 0, "requirements": set()})

        for f in findings:
            for part in (f.compliance_info or "").split(" | "):
                part = part.strip()
                if ":" not in part:
                    continue
                fw_name = part.split(":")[0].strip()
                refs = part.split(":", 1)[1].strip()
                if not fw_name:
                    continue
                stat = fw_stats[fw_name]
                if f.status == "PASS":
                    stat["pass"] += 1
                elif f.status == "FAIL":
                    stat["fail"] += 1
                stat["total"] += 1
                for ref in refs.split(","):
                    ref = ref.strip()
                    if ref:
                        stat["requirements"].add(ref)

        result = []
        for fw_name, stat in sorted(fw_stats.items()):
            total = stat["pass"] + stat["fail"]
            pct = round(stat["pass"] / total * 100) if total > 0 else 0
            result.append({
                "id": fw_name,
                "name": fw_name,
                "pass": stat["pass"],
                "fail": stat["fail"],
                "total": total,
                "pass_rate": pct,
                "requirements_count": len(stat["requirements"]),
            })
        return result
    finally:
        db.close()


def get_framework_detail(framework_id):
    """Get detailed drill-down for a specific framework."""
    db = Session()
    try:
        scan = db.query(Scan).filter_by(status="completed").order_by(Scan.started_at.desc()).first()
        if not scan:
            return None

        findings = db.query(ScanFinding).filter_by(scan_id=scan.id).all()

        # Group by requirement
        requirements = defaultdict(lambda: {"checks": [], "pass": 0, "fail": 0})
        fw_pass = 0
        fw_fail = 0
        matched_findings = []

        for f in findings:
            for part in (f.compliance_info or "").split(" | "):
                part = part.strip()
                if ":" not in part:
                    continue
                fw_name = part.split(":")[0].strip()
                if fw_name != framework_id:
                    continue
                refs = part.split(":", 1)[1].strip()
                for ref in refs.split(","):
                    ref = ref.strip()
                    if not ref:
                        continue
                    req = requirements[ref]
                    req["checks"].append({
                        "check_id": f.check_id,
                        "check_title": f.check_title,
                        "status": f.status,
                        "severity": f.severity,
                        "service": f.service_name,
                        "region": f.region,
                        "resource": f.resource_uid,
                        "description": (f.status_extended or "")[:200],
                        "risk": (f.risk or "")[:300],
                        "recommendation": (f.recommendation or "")[:300],
                    })
                    if f.status == "PASS":
                        req["pass"] += 1
                        fw_pass += 1
                    elif f.status == "FAIL":
                        req["fail"] += 1
                        fw_fail += 1

        # Build sorted requirements list
        req_list = []
        for ref, data in sorted(requirements.items()):
            total = data["pass"] + data["fail"]
            req_list.append({
                "id": ref,
                "pass": data["pass"],
                "fail": data["fail"],
                "total": total,
                "pass_rate": round(data["pass"] / total * 100) if total > 0 else 0,
                "checks": data["checks"],
            })

        total = fw_pass + fw_fail
        return {
            "id": framework_id,
            "name": framework_id,
            "pass": fw_pass,
            "fail": fw_fail,
            "total": total,
            "pass_rate": round(fw_pass / total * 100) if total > 0 else 0,
            "requirements": req_list,
            "scan_id": scan.id,
            "scan_started": scan.started_at.isoformat() if scan.started_at else "",
        }
    finally:
        db.close()


def get_resources_inventory():
    """Get all unique resources from the latest scan with finding counts."""
    db = Session()
    try:
        scan = db.query(Scan).filter_by(status="completed").order_by(Scan.started_at.desc()).first()
        if not scan:
            return [], {}

        findings = db.query(ScanFinding).filter_by(scan_id=scan.id).all()

        resources = defaultdict(lambda: {"pass": 0, "fail": 0, "services": set(), "regions": set(), "severities": []})
        for f in findings:
            uid = f.resource_uid or "unknown"
            r = resources[uid]
            if f.status == "PASS":
                r["pass"] += 1
            elif f.status == "FAIL":
                r["fail"] += 1
                r["severities"].append(f.severity or "low")
            if f.service_name:
                r["services"].add(f.service_name)
            if f.region:
                r["regions"].add(f.region)

        result = []
        for uid, data in resources.items():
            worst = "low"
            for s in data["severities"]:
                if s == "critical":
                    worst = "critical"
                    break
                elif s == "high" and worst not in ("critical",):
                    worst = "high"
                elif s == "medium" and worst not in ("critical", "high"):
                    worst = "medium"
            result.append({
                "resource_uid": uid,
                "pass": data["pass"],
                "fail": data["fail"],
                "total": data["pass"] + data["fail"],
                "services": sorted(data["services"]),
                "regions": sorted(data["regions"]),
                "worst_severity": worst if data["fail"] > 0 else "none",
            })

        result.sort(key=lambda x: x["fail"], reverse=True)

        # Service summary
        svc_summary = defaultdict(lambda: {"pass": 0, "fail": 0, "resources": 0})
        for f in findings:
            svc = f.service_name or "other"
            if f.status == "PASS":
                svc_summary[svc]["pass"] += 1
            elif f.status == "FAIL":
                svc_summary[svc]["fail"] += 1
        for uid, data in resources.items():
            for svc in data["services"]:
                svc_summary[svc]["resources"] += 1

        svc_list = [{"name": k, **v} for k, v in sorted(svc_summary.items(), key=lambda x: x[1]["fail"], reverse=True)]

        return result, svc_list
    finally:
        db.close()


def get_severity_over_time():
    """Get severity counts per scan for the trend chart."""
    db = Session()
    try:
        scans = db.query(Scan).filter_by(status="completed").order_by(Scan.started_at.asc()).limit(20).all()
        result = []
        for s in scans:
            findings = db.query(ScanFinding).filter_by(scan_id=s.id, status="FAIL").all()
            sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for f in findings:
                sv = (f.severity or "low").lower()
                if sv in sev:
                    sev[sv] += 1
            result.append({
                "scan_id": s.id,
                "date": s.started_at.strftime("%b %d") if s.started_at else "",
                "provider": s.provider,
                "pass": s.pass_count,
                "fail": s.fail_count,
                **sev,
            })
        return result
    finally:
        db.close()
