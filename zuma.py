#!/usr/bin/env python3
"""
Zuma — Cloud Security Dashboard
Run:  python zuma.py
Open: http://localhost:5000
"""
import threading
import time

from datetime import datetime, timezone, timedelta
from flask import Flask, render_template

from config import SECRET_KEY, DEBUG, PORT, GUARDDUTY_POLL_INTERVAL_MIN, SENTRY_DSN, SESSION_LIFETIME_DAYS
from db import init_db, migrate_from_json
from log import logger
from routes.main import pages, api
from routes.metrics import metrics_bp

# Sentry integration
if SENTRY_DSN:
    try:
        import sentry_sdk
        from sentry_sdk.integrations.flask import FlaskIntegration
        sentry_sdk.init(
            dsn=SENTRY_DSN,
            integrations=[FlaskIntegration()],
            traces_sample_rate=0.1,
            environment="production" if not DEBUG else "development",
        )
        logger.info(f"Sentry initialized")
    except ImportError:
        logger.warning("sentry-sdk not installed, skipping Sentry")

app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = SECRET_KEY
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=SESSION_LIFETIME_DAYS)

# Register route blueprints
app.register_blueprint(pages)
app.register_blueprint(api)
app.register_blueprint(metrics_bp)


@app.errorhandler(404)
def page_not_found(e):
    return render_template("404.html"), 404


# ── Main ──────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n\n\033[92m[Zuma Startup] Initializing systems...\033[0m")
    
    try:
        # Initialize database tables
        logger.info("Database: Initializing tables...")
        init_db()
        
        logger.info("Database: Checking for migrations...")
        migrate_from_json()
        
        print("\033[92m[Zuma Startup] SUCCESS: Platform ready.\033[0m")
    except Exception as e:
        print(f"\n\033[91m[Zuma Startup] FATAL ERROR: {e}\033[0m")
        logger.exception("Startup failed")
        import sys
        sys.exit(1)

    print()
    print("\033[92m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m")
    print("\033[92m  Zuma Cloud Security Platform - Stable 2026\033[0m")
    print("\033[92m━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\033[0m")
    print(f"\n  Dashboard:  \033[93mhttp://localhost:{PORT}\033[0m")
    print(f"  Log File:   \033[93mzuma.log\033[0m")
    print(f"  Backend:    \033[96mSQLite @ {__import__('config').DATABASE_URL}\033[0m")
    print(f"  Prowler:    \033[96mEngine @ {__import__('config').PROWLER_ROOT}/prowler\033[0m\n")

    app.run(host="0.0.0.0", port=PORT, debug=DEBUG, use_reloader=False)
