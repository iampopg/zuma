"""
Zuma Scanner Service.
Runs Prowler scans via subprocess using the prowler venv python.
Captures terminal output live, parses CSV results after completion.
"""
import csv
import io
import json as _json
import logging
import os
import signal
import subprocess
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from config import PROWLER_ROOT
from db import Session, Scan, ScanFinding

log = logging.getLogger("zuma.scanner")

# Prowler venv python - search in local, parent, or system
_VENV_PYTHON = None
_possible_paths = [
    PROWLER_ROOT / "venv" / "bin" / "python",         # Local dashboard venv
    PROWLER_ROOT.parent / "venv" / "bin" / "python",  # Parent root venv
]
for p in _possible_paths:
    if p.exists():
        _VENV_PYTHON = str(p)
        break

if not _VENV_PYTHON:
    _VENV_PYTHON = sys.executable  # Fallback to system/current python

# In-memory state for running scans
_running = {}


def _new_id():
    return str(uuid.uuid4())[:8]


def start_scan(provider_id, credentials, compliance="", severity=""):
    """Start a scan in a background thread. Returns scan_id."""
    scan_id = _new_id()
    db = Session()
    try:
        db.add(Scan(
            id=scan_id, provider=provider_id,
            compliance=compliance or "all",
            severity_filter=severity, status="running",
            started_at=datetime.now(timezone.utc),
        ))
        db.commit()
    finally:
        db.close()

    _running[scan_id] = {
        "lines": [], "stats": {"pass": 0, "fail": 0, "manual": 0, "total": 0},
        "proc": None, "error": None,
    }

    try:
        from services.tasks import run_scan_task
        run_scan_task.delay(scan_id, provider_id, credentials, compliance, severity)
    except Exception as e:
        log.error(f"Failed to submit celery task: {e}")
        # Fallback to threading if celery broker is not available in dev
        threading.Thread(
            target=_run_scan,
            args=(scan_id, provider_id, credentials, compliance, severity),
            daemon=True,
        ).start()
    return scan_id


def _run_scan(scan_id, provider_id, credentials, compliance, severity):
    """Run prowler via subprocess, capture output, parse CSV."""
    state = _running[scan_id]

    try:
        # Build command
        args = [_VENV_PYTHON, "prowler-cli.py", provider_id,
                "--no-banner", "--no-color", "--verbose"]

        if compliance:
            args += ["--compliance", compliance]
        if severity:
            args += ["--severity", severity]

        # Provider-specific args
        args += _provider_args(provider_id, credentials)

        # Output
        out_dir = Path(f"/tmp/zuma-scans/{scan_id}")
        out_dir.mkdir(parents=True, exist_ok=True)
        args += ["--output-formats", "csv", "--output-directory", str(out_dir)]

        # Environment
        env = {**os.environ, "PYTHONUNBUFFERED": "1"}
        _set_env_creds(provider_id, credentials, env)

        state["lines"].append(f"[Zuma] Starting {provider_id.upper()} scan...")
        state["lines"].append(f"[Zuma] Python: {_VENV_PYTHON}")
        state["lines"].append(f"[Zuma] Command: {' '.join(args[2:])}")
        state["lines"].append("")

        # Run
        proc = subprocess.Popen(
            args, cwd=str(PROWLER_ROOT),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, env=env,
            preexec_fn=os.setsid,
        )
        state["proc"] = proc

        from db import ScanLine
        db = Session()
        try:
            line_idx = 0
            for init_msg in state["lines"]:
                db.add(ScanLine(scan_id=scan_id, line_num=line_idx, content=init_msg))
                line_idx += 1
            db.commit()

            for line in proc.stdout:
                line = line.rstrip()
                if not line:
                    continue
                state["lines"].append(line)
                
                db.add(ScanLine(scan_id=scan_id, line_num=line_idx, content=line))
                
                # Count results
                if "| PASS |" in line or line.lstrip().startswith("PASS "):
                    state["stats"]["pass"] += 1
                elif "| FAIL |" in line or line.lstrip().startswith("FAIL "):
                    state["stats"]["fail"] += 1
                elif "| MANUAL |" in line or line.lstrip().startswith("MANUAL "):
                    state["stats"]["manual"] += 1
                state["stats"]["total"] = state["stats"]["pass"] + state["stats"]["fail"] + state["stats"]["manual"]

                # Cap lines in memory
                if len(state["lines"]) > 2000:
                    state["lines"] = state["lines"][-1000:]
                
                if line_idx % 10 == 0:
                    db.commit()
                line_idx += 1
                
            db.commit()
        finally:
            db.close()

        proc.wait()
        state["proc"] = None

        if proc.returncode not in (0, 3):
            state["error"] = f"Prowler exited with code {proc.returncode}"
            state["lines"].append(f"\n[Zuma] ❌ Scan failed (exit code {proc.returncode})")
            _save_scan_result(scan_id, "failed", state["stats"], out_dir)
        else:
            state["lines"].append(f"\n[Zuma] ✅ Scan completed")
            _save_scan_result(scan_id, "completed", state["stats"], out_dir)

    except Exception as e:
        log.error(f"Scan {scan_id} error: {e}")
        state["error"] = str(e)
        state["lines"].append(f"\n[Zuma] ❌ Error: {e}")
        _update_status(scan_id, "failed")
    finally:
        _running.pop(scan_id, None)


def _provider_args(provider_id, credentials):
    """Build provider-specific CLI arguments."""
    args = []
    if provider_id == "gcp":
        cred_file = credentials.get("credentials_file", "")
        if cred_file and os.path.exists(cred_file):
            args += ["--credentials-file", cred_file]
            try:
                sa = _json.load(open(cred_file))
                pid = sa.get("project_id", "")
                if pid:
                    args += ["--project-id", pid]
            except Exception:
                pass
    elif provider_id == "azure":
        args += ["--sp-env-auth"]
        if credentials.get("subscription_id"):
            args += ["--subscription-id", credentials["subscription_id"]]
        if credentials.get("tenant_id"):
            args += ["--tenant-id", credentials["tenant_id"]]
    elif provider_id == "kubernetes":
        if credentials.get("kubeconfig"):
            args += ["--kubeconfig-file", credentials["kubeconfig"]]
        if credentials.get("context"):
            args += ["--context", credentials["context"]]
    elif provider_id == "github":
        if credentials.get("org"):
            args += ["--organization", credentials["org"]]
    return args


def _set_env_creds(provider_id, credentials, env):
    """Set environment variables for cloud provider auth."""
    if provider_id == "aws":
        env["AWS_ACCESS_KEY_ID"] = credentials.get("access_key", "")
        env["AWS_SECRET_ACCESS_KEY"] = credentials.get("secret_key", "")
        env["AWS_DEFAULT_REGION"] = credentials.get("region", "us-east-1")
    elif provider_id == "gcp":
        if credentials.get("credentials_file"):
            env["GOOGLE_APPLICATION_CREDENTIALS"] = credentials["credentials_file"]
    elif provider_id == "azure":
        env["AZURE_CLIENT_ID"] = credentials.get("client_id", "")
        env["AZURE_CLIENT_SECRET"] = credentials.get("client_secret", "")
        env["AZURE_TENANT_ID"] = credentials.get("tenant_id", "")


def _save_scan_result(scan_id, status, stats, out_dir):
    """Parse CSV output and save findings to DB."""
    # Parse CSV files
    rows = []
    for f in out_dir.glob("*.csv"):
        try:
            with open(f, newline="", encoding="utf-8") as fh:
                reader = csv.DictReader(fh, delimiter=";")
                rows.extend(reader)
        except Exception:
            pass

    # Recount from CSV (more accurate than line parsing)
    if rows:
        stats = {"pass": 0, "fail": 0, "manual": 0, "total": 0}
        for r in rows:
            st = r.get("STATUS", "").upper()
            if st == "PASS":
                stats["pass"] += 1
            elif st == "FAIL":
                stats["fail"] += 1
            elif st == "MANUAL":
                stats["manual"] += 1
        stats["total"] = stats["pass"] + stats["fail"] + stats["manual"]

    db = Session()
    try:
        scan = db.query(Scan).get(scan_id)
        if scan:
            scan.status = status
            scan.pass_count = stats["pass"]
            scan.fail_count = stats["fail"]
            scan.manual_count = stats.get("manual", 0)
            scan.total_count = stats["total"]
            scan.completed_at = datetime.now(timezone.utc)

        for r in rows:
            db.add(ScanFinding(
                scan_id=scan_id,
                status=r.get("STATUS", ""),
                severity=(r.get("SEVERITY") or "low").lower(),
                service_name=r.get("SERVICE_NAME", ""),
                region=r.get("REGION", ""),
                check_id=r.get("CHECK_ID", ""),
                check_title=r.get("CHECK_TITLE", ""),
                resource_uid=r.get("RESOURCE_UID", ""),
                status_extended=r.get("STATUS_EXTENDED", ""),
                risk=r.get("RISK", ""),
                recommendation=r.get("REMEDIATION_RECOMMENDATION_TEXT", ""),
                compliance_info=r.get("COMPLIANCE", ""),
                description=r.get("DESCRIPTION", ""),
            ))

        db.commit()
        log.info(f"Scan {scan_id}: {status} — {stats}")

        # Feed into UBA
        if status == "completed" and rows:
            try:
                from services.uba import ingest_scan_failures
                ingest_scan_failures(scan_id, scan.provider if scan else "aws")
            except Exception as e:
                log.error(f"UBA ingest error: {e}")

    except Exception as e:
        db.rollback()
        log.error(f"Save scan error: {e}")
    finally:
        db.close()


def _update_status(scan_id, status):
    db = Session()
    try:
        scan = db.query(Scan).get(scan_id)
        if scan:
            scan.status = status
            scan.completed_at = datetime.now(timezone.utc)
        db.commit()
    finally:
        db.close()


def stop_scan(scan_id):
    """Kill a running scan and all child processes."""
    state = _running.get(scan_id)
    if state and state.get("proc"):
        proc = state["proc"]
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    if state:
        state["lines"].append("\n⛔ Scan cancelled by user.")
    _update_status(scan_id, "failed")
    _running.pop(scan_id, None)


def get_live_status(scan_id):
    """Get live status for a running or completed scan."""
    db = Session()
    try:
        scan = db.query(Scan).get(scan_id)
        if not scan:
            return {"status": "not_found"}

        from db import ScanLine
        lines = db.query(ScanLine).filter_by(scan_id=scan_id).order_by(ScanLine.line_num.desc()).limit(150).all()
        lines_content = [l.content for l in lines][::-1]
        
        result = {
            "status": scan.status,
            "lines": lines_content,
            "total_lines": db.query(ScanLine).filter_by(scan_id=scan_id).count(),
            "stats": {
                "pass": scan.pass_count, "fail": scan.fail_count,
                "manual": scan.manual_count, "total": scan.total_count,
            },
            "provider": scan.provider,
            "started": scan.started_at.isoformat() if scan.started_at else "",
            "error": None,
        }

        if scan.status == "completed":
            findings = db.query(ScanFinding).filter_by(scan_id=scan_id).limit(200).all()
            result["csv_rows"] = [
                {
                    "STATUS": f.status, "SEVERITY": f.severity,
                    "SERVICE_NAME": f.service_name, "REGION": f.region,
                    "CHECK_ID": f.check_id, "CHECK_TITLE": f.check_title,
                    "RESOURCE_UID": f.resource_uid, "STATUS_EXTENDED": f.status_extended,
                    "RISK": f.risk, "REMEDIATION_RECOMMENDATION_TEXT": f.recommendation,
                    "COMPLIANCE": f.compliance_info, "DESCRIPTION": f.description,
                }
                for f in findings
            ]

        return result
    finally:
        db.close()


def get_scan(scan_id):
    """Get a completed scan with all findings."""
    db = Session()
    try:
        scan = db.query(Scan).get(scan_id)
        if not scan:
            return None

        findings = db.query(ScanFinding).filter_by(scan_id=scan_id).all()
        return {
            "scan_id": scan.id,
            "provider": scan.provider,
            "compliance": scan.compliance,
            "status": scan.status,
            "scheduled": scan.scheduled,
            "started": scan.started_at.isoformat() if scan.started_at else "",
            "completed": scan.completed_at.isoformat() if scan.completed_at else "",
            "stats": {
                "pass": scan.pass_count, "fail": scan.fail_count,
                "manual": scan.manual_count, "total": scan.total_count,
            },
            "csv_rows": [
                {
                    "STATUS": f.status, "SEVERITY": f.severity,
                    "SERVICE_NAME": f.service_name, "REGION": f.region,
                    "CHECK_ID": f.check_id, "CHECK_TITLE": f.check_title,
                    "RESOURCE_UID": f.resource_uid, "STATUS_EXTENDED": f.status_extended,
                    "RISK": f.risk, "REMEDIATION_RECOMMENDATION_TEXT": f.recommendation,
                    "COMPLIANCE": f.compliance_info, "DESCRIPTION": f.description,
                }
                for f in findings
            ],
        }
    finally:
        db.close()


def get_scan_history(limit=20):
    """Get recent completed/failed scans."""
    db = Session()
    try:
        scans = (
            db.query(Scan)
            .filter(Scan.status.in_(["completed", "failed"]))
            .order_by(Scan.started_at.desc())
            .limit(limit)
            .all()
        )
        return [
            {
                "scan_id": s.id, "provider": s.provider,
                "compliance": s.compliance, "status": s.status,
                "started": s.started_at.isoformat() if s.started_at else "",
                "stats": {"pass": s.pass_count, "fail": s.fail_count, "total": s.total_count},
            }
            for s in scans
        ]
    finally:
        db.close()


def get_latest_completed_scan():
    """Get the most recent completed scan with findings."""
    db = Session()
    try:
        scan = db.query(Scan).filter_by(status="completed").order_by(Scan.started_at.desc()).first()
        if not scan:
            return None
        return get_scan(scan.id)
    finally:
        db.close()
