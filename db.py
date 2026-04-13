"""
Zuma Database Layer.
SQLAlchemy models that mirror the Django Zuma tables in Postgres.
Read/write to the same DB the Prowler API uses.
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean, Column, DateTime, Float, Integer, String, Text, JSON,
    ForeignKey, create_engine, text,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker, scoped_session

from config import DATABASE_URL

_is_sqlite = DATABASE_URL.startswith("sqlite")
_engine_kwargs = {} if _is_sqlite else {"pool_size": 5, "max_overflow": 10, "pool_pre_ping": True}
engine = create_engine(DATABASE_URL, **_engine_kwargs)
session_factory = sessionmaker(bind=engine)
Session = scoped_session(session_factory)

Base = declarative_base()


def get_db():
    """Get a DB session. Use in a with block or call .close() manually."""
    return Session()


def _uuid():
    return str(uuid.uuid4())


def _now():
    return datetime.now(timezone.utc)


# ── Models (mirror Django zuma tables) ────────────────────────────────────

class Provider(Base):
    """Cloud provider credentials. Stored locally (not in Prowler's DB)."""
    __tablename__ = "zuma_providers"

    id = Column(String(20), primary_key=True)  # aws, gcp, azure, etc.
    credentials = Column(JSON, default=dict)
    created_at = Column(DateTime(timezone=True), default=_now)
    updated_at = Column(DateTime(timezone=True), default=_now, onupdate=_now)


class Scan(Base):
    """A Prowler scan run."""
    __tablename__ = "zuma_scans"

    id = Column(String(8), primary_key=True)
    provider = Column(String(20), nullable=False)
    compliance = Column(String(128), default="all")
    severity_filter = Column(String(20), default="")
    status = Column(String(20), default="queued")  # queued, running, completed, failed
    scheduled = Column(Boolean, default=False)

    # Stats
    pass_count = Column(Integer, default=0)
    fail_count = Column(Integer, default=0)
    manual_count = Column(Integer, default=0)
    total_count = Column(Integer, default=0)

    # Timing
    started_at = Column(DateTime(timezone=True), default=_now)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    # Relationships
    findings = relationship("ScanFinding", back_populates="scan", lazy="dynamic")
    lines = relationship("ScanLine", back_populates="scan", lazy="dynamic",
                         order_by="ScanLine.line_num")


class ScanFinding(Base):
    """Individual finding from a scan (replaces csv_rows JSON blob)."""
    __tablename__ = "zuma_scan_findings"

    id = Column(String(36), primary_key=True, default=_uuid)
    scan_id = Column(String(8), ForeignKey("zuma_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    status = Column(String(10))  # PASS, FAIL, MANUAL
    severity = Column(String(20))
    service_name = Column(String(128))
    region = Column(String(64))
    check_id = Column(String(256))
    check_title = Column(String(512))
    resource_uid = Column(String(512))
    status_extended = Column(Text, default="")
    risk = Column(Text, default="")
    recommendation = Column(Text, default="")
    compliance_info = Column(Text, default="")
    description = Column(Text, default="")
    resource_tags = Column(Text, default="")

    scan = relationship("Scan", back_populates="findings")


class ScanLine(Base):
    """Terminal output line from a running scan."""
    __tablename__ = "zuma_scan_lines"

    id = Column(String(36), primary_key=True, default=_uuid)
    scan_id = Column(String(8), ForeignKey("zuma_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    line_num = Column(Integer, nullable=False)
    content = Column(Text, nullable=False)

    scan = relationship("Scan", back_populates="lines")


class GuardDutyFinding(Base):
    """Normalized finding from AWS GuardDuty / GCP SCC / Azure Defender."""
    __tablename__ = "zuma_guardduty_local"

    id = Column(String(36), primary_key=True, default=_uuid)
    native_id = Column(String(512), unique=True, nullable=False)
    provider = Column(String(10), nullable=False)
    account_id = Column(String(64))
    region = Column(String(64), default="")
    severity = Column(String(20))
    finding_type = Column(String(256))
    title = Column(String(512))
    description = Column(Text, default="")
    resource_type = Column(String(128), default="")
    resource_id = Column(String(512), default="")
    entity_id = Column(String(512), default="", index=True)
    entity_type = Column(String(64), default="")
    raw = Column(JSON, default=dict)
    detected_at = Column(DateTime(timezone=True))
    ingested_at = Column(DateTime(timezone=True), default=_now)


class UBAEntity(Base):
    """A cloud entity tracked by UBA."""
    __tablename__ = "zuma_uba_entities_local"

    id = Column(String(36), primary_key=True, default=_uuid)
    entity_id = Column(String(512), nullable=False, index=True)
    entity_type = Column(String(64))
    provider = Column(String(10))
    risk_score = Column(Float, default=0.0)
    finding_count = Column(Integer, default=0)
    first_seen = Column(DateTime(timezone=True), default=_now)
    last_seen = Column(DateTime(timezone=True), default=_now)

    # Baseline (inline instead of separate table for simplicity)
    baseline_observations = Column(Integer, default=0)
    baseline_learning_complete = Column(Boolean, default=False)
    baseline_learning_started = Column(DateTime(timezone=True), default=_now)
    baseline_avg_severity = Column(Float, default=0.0)
    baseline_finding_types = Column(JSON, default=dict)
    baseline_hours = Column(JSON, default=dict)
    baseline_regions = Column(JSON, default=dict)

    alerts = relationship("UBAAlert", back_populates="entity", lazy="dynamic")
    history = relationship("UBAHistory", back_populates="entity", lazy="dynamic",
                           order_by="UBAHistory.created_at.desc()")


class UBAAlert(Base):
    """An alert fired by UBA."""
    __tablename__ = "zuma_uba_alerts_local"

    id = Column(String(8), primary_key=True)
    entity_id = Column(String(36), ForeignKey("zuma_uba_entities_local.id", ondelete="CASCADE"), index=True)
    severity = Column(String(20))
    title = Column(String(512))
    description = Column(Text, default="")
    region = Column(String(64), default="")
    provider = Column(String(10), default="")
    anomaly_type = Column(String(128), nullable=True)
    acknowledged = Column(Boolean, default=False)
    ai_explanation = Column(Text, default="")
    created_at = Column(DateTime(timezone=True), default=_now)

    entity = relationship("UBAEntity", back_populates="alerts")


class UBAHistory(Base):
    """Finding history entry for an entity (last 50)."""
    __tablename__ = "zuma_uba_history"

    id = Column(String(36), primary_key=True, default=_uuid)
    entity_id = Column(String(36), ForeignKey("zuma_uba_entities_local.id", ondelete="CASCADE"), index=True)
    title = Column(String(512))
    severity = Column(String(20))
    region = Column(String(64), default="")
    anomaly_type = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_now)

    entity = relationship("UBAEntity", back_populates="history")


class User(Base):
    """Dashboard user with role-based access."""
    __tablename__ = "zuma_users"

    id = Column(String(36), primary_key=True, default=_uuid)
    email = Column(String(256), unique=True, nullable=False)
    password_hash = Column(String(256), nullable=False)
    name = Column(String(256), default="")
    role = Column(String(20), default="analyst")  # admin, analyst
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=_now)
    last_login = Column(DateTime(timezone=True), nullable=True)


class UBARule(Base):
    """Configurable UBA rule that triggers alerts."""
    __tablename__ = "zuma_uba_rules"

    id = Column(String(36), primary_key=True, default=_uuid)
    name = Column(String(256), nullable=False)
    description = Column(Text, default="")
    enabled = Column(Boolean, default=True)
    # Conditions JSON: {"severity": ["critical","high"], "anomaly_types": [...], "min_risk": 60}
    conditions = Column(JSON, default=dict)
    alert_severity = Column(String(20), default="high")
    alert_title_template = Column(String(512), default="")
    created_at = Column(DateTime(timezone=True), default=_now)


class AIAuditLog(Base):
    """Audit log for every AI call — government requirement."""
    __tablename__ = "zuma_ai_audit_log"

    id = Column(String(36), primary_key=True, default=_uuid)
    model_used = Column(String(128))
    prompt_hash = Column(String(64))
    response_preview = Column(String(256))
    latency_ms = Column(Integer)
    used_fallback = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=_now)


class AIConfig(Base):
    """AI provider configuration (replaces .zuma-ai.json)."""
    __tablename__ = "zuma_ai_config"

    id = Column(Integer, primary_key=True, default=1)
    provider = Column(String(20), default="local")  # local or groq
    groq_key = Column(String(256), default="")
    groq_model = Column(String(128), default="llama-3.3-70b-versatile")
    local_url = Column(String(256), default="http://localhost:11434")
    local_model = Column(String(128), default="llama3.2:3b")
    updated_at = Column(DateTime(timezone=True), default=_now, onupdate=_now)


# ── Table creation ────────────────────────────────────────────────────────

def init_db():
    """Create all Zuma tables if they don't exist. Safe to call multiple times."""
    Base.metadata.create_all(engine)


def migrate_from_json():
    """One-time migration: import data from old JSON files into Postgres."""
    import json
    from pathlib import Path

    base = Path(__file__).parent
    db = get_db()

    try:
        # Migrate providers
        creds_file = base / ".zuma-creds.json"
        if creds_file.exists():
            data = json.loads(creds_file.read_text())
            for pid, creds in data.get("providers", {}).items():
                existing = db.query(Provider).get(pid)
                if not existing:
                    db.add(Provider(id=pid, credentials=creds))
            db.commit()

        # Migrate AI config
        ai_file = base / ".zuma-ai.json"
        if ai_file.exists():
            data = json.loads(ai_file.read_text())
            existing = db.query(AIConfig).get(1)
            if not existing:
                db.add(AIConfig(
                    id=1,
                    provider=data.get("provider", "local"),
                    groq_key=data.get("groq_key", ""),
                    groq_model=data.get("groq_model", "llama-3.3-70b-versatile"),
                    local_url=data.get("local_url", "http://localhost:11434"),
                    local_model=data.get("local_model", "llama3.2:3b"),
                ))
            db.commit()

        # Migrate scans
        scans_file = base / ".zuma-scans.json"
        if scans_file.exists():
            data = json.loads(scans_file.read_text())
            for sid, s in data.items():
                if db.query(Scan).get(sid):
                    continue
                scan = Scan(
                    id=sid,
                    provider=s.get("provider", "aws"),
                    compliance=s.get("compliance", "all"),
                    status=s.get("status", "completed"),
                    pass_count=s.get("stats", {}).get("pass", 0),
                    fail_count=s.get("stats", {}).get("fail", 0),
                    manual_count=s.get("stats", {}).get("manual", 0),
                    total_count=s.get("stats", {}).get("total", 0),
                    started_at=datetime.fromisoformat(s["started"]) if s.get("started") else _now(),
                    completed_at=datetime.fromisoformat(s["completed"]) if s.get("completed") else None,
                )
                db.add(scan)
                db.flush()

                # Migrate CSV rows as findings
                for row in s.get("csv_rows", []):
                    db.add(ScanFinding(
                        scan_id=sid,
                        status=row.get("STATUS", ""),
                        severity=(row.get("SEVERITY") or "").lower(),
                        service_name=row.get("SERVICE_NAME", ""),
                        region=row.get("REGION", ""),
                        check_id=row.get("CHECK_ID", ""),
                        check_title=row.get("CHECK_TITLE", ""),
                        resource_uid=row.get("RESOURCE_UID", ""),
                        status_extended=row.get("STATUS_EXTENDED", ""),
                        risk=row.get("RISK", ""),
                        recommendation=row.get("REMEDIATION_RECOMMENDATION_TEXT", ""),
                        compliance_info=row.get("COMPLIANCE", ""),
                        description=row.get("DESCRIPTION", ""),
                    ))
            db.commit()

    except Exception as e:
        db.rollback()
        print(f"[migrate] Error: {e}")
    finally:
        db.close()

    # Seed default UBA rules if none exist
    db = get_db()
    try:
        if db.query(UBARule).count() == 0:
            defaults = [
                {"name": "Critical finding on any entity", "conditions": {"severity": ["critical"]}, "alert_severity": "critical",
                 "alert_title_template": "Critical finding: {title}", "description": "Fires when any critical severity finding is detected."},
                {"name": "Privilege escalation detected", "conditions": {"anomaly_types": ["PrivilegeEscalation"], "severity": ["critical", "high"]},
                 "alert_severity": "critical", "alert_title_template": "Privilege escalation: {title}", "description": "Fires on privilege escalation findings."},
                {"name": "Data exfiltration detected", "conditions": {"anomaly_types": ["Exfiltration"], "severity": ["critical", "high"]},
                 "alert_severity": "critical", "alert_title_template": "Data exfiltration: {title}", "description": "Fires on data exfiltration findings."},
                {"name": "Lateral movement detected", "conditions": {"anomaly_types": ["LateralMovement"]},
                 "alert_severity": "high", "alert_title_template": "Lateral movement: {title}", "description": "Fires on lateral movement findings."},
                {"name": "High risk entity threshold", "conditions": {"min_risk": 80},
                 "alert_severity": "high", "alert_title_template": "High risk entity: {entity_id}", "description": "Fires when entity risk score exceeds 80."},
            ]
            for r in defaults:
                db.add(UBARule(**r))
            db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()

    # Auto-run UBA ingestion on migrated scan data
    db = get_db()
    try:
        from db import UBAEntity as _UE
        if db.query(_UE).count() == 0:
            scans = db.query(Scan).filter_by(status="completed").all()
            scan_ids = [(s.id, s.provider) for s in scans]
            db.close()
            if scan_ids:
                from services.uba import ingest_scan_failures
                for sid, prov in scan_ids:
                    ingest_scan_failures(sid, prov)
        else:
            db.close()
    except Exception:
        try:
            db.close()
        except Exception:
            pass
