"""Zuma Flask Tests."""
import bcrypt
import json

from db import Session, User, Scan, ScanFinding, UBAEntity, UBAAlert, UBARule, AIAuditLog, Provider


# ── Auth Tests ────────────────────────────────────────────────────────────

class TestAuth:
    def test_unauthenticated_redirects_to_login(self, client):
        # Need at least one user so it doesn't redirect to /setup
        db = Session()
        db.add(User(email="x@x.com", password_hash=bcrypt.hashpw("x".encode(), bcrypt.gensalt()).decode(), role="admin"))
        db.commit()
        db.close()
        r = client.get("/")
        assert r.status_code == 302
        assert "/login" in r.headers["Location"]

    def test_login_page_renders(self, client):
        db = Session()
        db.add(User(email="x@x.com", password_hash=bcrypt.hashpw("x".encode(), bcrypt.gensalt()).decode(), role="admin"))
        db.commit()
        db.close()
        r = client.get("/login")
        assert r.status_code == 200
        assert b"Sign in" in r.data

    def test_first_visit_redirects_to_setup(self, client):
        r = client.get("/login", follow_redirects=False)
        assert r.status_code == 302
        assert "/setup" in r.headers["Location"]

    def test_setup_page_renders(self, client):
        r = client.get("/setup")
        assert r.status_code == 200
        assert b"First Time Setup" in r.data

    def test_setup_creates_admin(self, client):
        r = client.post("/setup", data={
            "name": "Admin", "email": "a@b.com",
            "password": "securepass1", "confirm_password": "securepass1",
        }, follow_redirects=False)
        assert r.status_code == 302
        assert "/login" in r.headers["Location"]
        db = Session()
        assert db.query(User).count() == 1
        db.close()

    def test_setup_blocked_after_first_user(self, client):
        db = Session()
        db.add(User(email="x@x.com", password_hash=bcrypt.hashpw("x".encode(), bcrypt.gensalt()).decode(), role="admin"))
        db.commit()
        db.close()
        r = client.get("/setup", follow_redirects=False)
        assert r.status_code == 302
        assert "/login" in r.headers["Location"]

    def test_setup_password_mismatch(self, client):
        r = client.post("/setup", data={
            "name": "Admin", "email": "a@b.com",
            "password": "securepass1", "confirm_password": "different",
        })
        assert r.status_code == 200
        assert b"do not match" in r.data

    def test_setup_password_too_short(self, client):
        r = client.post("/setup", data={
            "name": "Admin", "email": "a@b.com",
            "password": "short", "confirm_password": "short",
        })
        assert r.status_code == 200
        assert b"8 characters" in r.data

    def test_login_success(self, client):
        db = Session()
        db.add(User(email="a@b.com", password_hash=bcrypt.hashpw("pw".encode(), bcrypt.gensalt()).decode(), role="admin"))
        db.commit()
        db.close()

        r = client.post("/login", data={"email": "a@b.com", "password": "pw"}, follow_redirects=False)
        assert r.status_code == 302
        assert r.headers["Location"] == "/"

    def test_login_bad_password(self, client):
        db = Session()
        db.add(User(email="a@b.com", password_hash=bcrypt.hashpw("pw".encode(), bcrypt.gensalt()).decode(), role="admin"))
        db.commit()
        db.close()

        r = client.post("/login", data={"email": "a@b.com", "password": "wrong"})
        assert r.status_code == 200
        assert b"Invalid" in r.data

    def test_logout(self, authed_client):
        r = authed_client.get("/logout", follow_redirects=False)
        assert r.status_code == 302
        assert "/login" in r.headers["Location"]

    def test_authenticated_can_access_dashboard(self, authed_client):
        r = authed_client.get("/")
        assert r.status_code == 200


# ── Health + Metrics Tests ────────────────────────────────────────────────

class TestHealth:
    def test_health_endpoint(self, client):
        r = client.get("/api/health")
        assert r.status_code == 200
        data = r.get_json()
        assert data["status"] == "healthy"
        assert data["db"] is True

    def test_metrics_endpoint(self, client):
        r = client.get("/metrics")
        assert r.status_code == 200
        assert b"zuma_uba_entities_total" in r.data

    def test_404_page(self, client):
        r = client.get("/nonexistent-page-xyz")
        assert r.status_code == 404
        assert b"404" in r.data
        assert b"Page not found" in r.data

    def test_change_password(self, authed_client):
        r = authed_client.post("/api/auth/change-password",
            data=json.dumps({"current_password": "test123", "new_password": "newpass123"}),
            content_type="application/json")
        assert r.status_code == 200
        assert r.get_json()["ok"] is True

    def test_change_password_wrong_current(self, authed_client):
        r = authed_client.post("/api/auth/change-password",
            data=json.dumps({"current_password": "wrong", "new_password": "newpass123"}),
            content_type="application/json")
        assert r.status_code == 400
        assert b"incorrect" in r.data


# ── UBA Tests ─────────────────────────────────────────────────────────────

class TestUBA:
    def test_ingest_finding_creates_entity(self):
        from services.uba import ingest_finding, get_entities
        ingest_finding({
            "id": "test-1", "type": "s3/public", "title": "s3_public_access",
            "severity": "high", "region": "us-east-1", "description": "S3 bucket is public",
        }, provider="aws")
        entities = get_entities()
        assert len(entities) >= 1
        assert entities[0]["risk_score"] > 0

    def test_risk_scoring_diminishing_returns(self):
        from services.uba import ingest_finding, get_entities
        for i in range(10):
            ingest_finding({
                "id": f"test-{i}", "type": "iam", "title": "iam_root_access",
                "severity": "critical", "region": "us-east-1", "description": "Root access",
            }, provider="aws")
        entities = get_entities()
        assert entities[0]["risk_score"] <= 100

    def test_alert_fired_on_high_severity(self):
        from services.uba import ingest_finding, get_alerts
        ingest_finding({
            "id": "alert-test", "type": "guardduty", "title": "UnauthorizedAccess",
            "severity": "high", "region": "us-east-1", "description": "Unauthorized",
        }, provider="aws")
        alerts = get_alerts()
        assert len(alerts) >= 1

    def test_decay_risk_scores(self):
        from services.uba import ingest_finding, decay_risk_scores, get_entities
        ingest_finding({
            "id": "decay-test", "type": "ec2", "title": "ec2_public",
            "severity": "high", "region": "eu-west-1", "description": "Public EC2",
        }, provider="aws")
        before = get_entities()[0]["risk_score"]
        decay_risk_scores(pct=0.5)
        after = get_entities()[0]["risk_score"]
        assert after < before

    def test_reset_uba(self):
        from services.uba import ingest_finding, reset_uba, get_entities
        ingest_finding({
            "id": "reset-test", "type": "s3", "title": "s3_test",
            "severity": "low", "region": "us-east-1", "description": "Test",
        }, provider="aws")
        assert len(get_entities()) > 0
        reset_uba()
        assert len(get_entities()) == 0


# ── UBA Rules Tests ───────────────────────────────────────────────────────

class TestUBARules:
    def test_list_rules_api(self, authed_client):
        r = authed_client.get("/api/uba/rules")
        assert r.status_code == 200

    def test_create_rule_api(self, authed_client):
        r = authed_client.post("/api/uba/rules",
            data=json.dumps({"name": "Test Rule", "conditions": {"severity": ["critical"]},
                             "alert_severity": "critical", "alert_title_template": "Test: {title}"}),
            content_type="application/json")
        assert r.status_code == 200
        assert r.get_json()["ok"] is True

    def test_update_rule_api(self, authed_client):
        db = Session()
        db.add(UBARule(id="r1", name="Old", conditions={}, alert_severity="low", alert_title_template=""))
        db.commit()
        db.close()

        r = authed_client.patch("/api/uba/rules/r1",
            data=json.dumps({"name": "Updated", "enabled": False}),
            content_type="application/json")
        assert r.status_code == 200

    def test_delete_rule_api(self, authed_client):
        db = Session()
        db.add(UBARule(id="r2", name="Delete Me", conditions={}, alert_severity="low", alert_title_template=""))
        db.commit()
        db.close()

        r = authed_client.delete("/api/uba/rules/r2")
        assert r.status_code == 200


# ── MCP Tools Tests ───────────────────────────────────────────────────────

class TestMCPTools:
    def test_get_threat_summary(self):
        from services.mcp_tools import get_threat_summary
        result = get_threat_summary(hours=24)
        assert "total_alerts" in result
        assert "severity" in result
        assert "top_risky_entities" in result

    def test_get_uba_alerts_empty(self):
        from services.mcp_tools import get_uba_alerts
        result = get_uba_alerts()
        assert isinstance(result, list)

    def test_get_entity_not_found(self):
        from services.mcp_tools import get_entity_risk_profile
        result = get_entity_risk_profile("nonexistent")
        assert "error" in result

    def test_get_scan_results_no_scan(self):
        from services.mcp_tools import get_scan_results
        result = get_scan_results()
        assert "error" in result

    def test_execute_tool_unknown(self):
        from services.mcp_tools import execute_tool
        result = json.loads(execute_tool("fake_tool", {}))
        assert "error" in result

    def test_execute_tool_valid(self):
        from services.mcp_tools import execute_tool
        result = json.loads(execute_tool("get_threat_summary", {"hours": 1}))
        assert "total_alerts" in result


# ── Scanner Tests ─────────────────────────────────────────────────────────

class TestScanner:
    def test_get_scan_history_empty(self):
        from services.scanner import get_scan_history
        assert get_scan_history() == []

    def test_get_scan_not_found(self):
        from services.scanner import get_scan
        assert get_scan("nonexistent") is None

    def test_get_live_status_not_found(self):
        from services.scanner import get_live_status
        result = get_live_status("nonexistent")
        assert result["status"] == "not_found"

    def test_scan_rate_limit(self, authed_client):
        db = Session()
        db.add(Scan(id="running1", provider="aws", status="running"))
        db.commit()
        db.close()

        db = Session()
        db.add(Provider(id="aws", credentials={"access_key": "x", "secret_key": "y"}))
        db.commit()
        db.close()

        r = authed_client.post("/api/scan/start",
            data=json.dumps({"provider": "aws"}),
            content_type="application/json")
        assert r.status_code == 429


# ── Provider Tests ────────────────────────────────────────────────────────

class TestProviders:
    def test_save_and_get_provider(self):
        from services.providers import save, get, get_all
        save("aws", {"access_key": "AKIA", "secret_key": "secret"})
        creds = get("aws")
        assert creds["access_key"] == "AKIA"
        assert "aws" in get_all()

    def test_get_nonexistent_provider(self):
        from services.providers import get
        assert get("nonexistent") is None
