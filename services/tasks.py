"""
Zuma Celery Tasks.
Handles background scans, GuardDuty polling, and UBA decay.
"""
from celery import Celery
from celery.schedules import crontab
from config import CELERY_BROKER_URL, GUARDDUTY_POLL_INTERVAL_MIN
from log import logger

app = Celery("zuma", broker=CELERY_BROKER_URL)
app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    worker_hijack_root_logger=False,
)

# ── Scheduled Tasks (Beat) ──────────────────────────────────────────────

@app.on_after_configure.connect
def setup_periodic_tasks(sender, **kwargs):
    if GUARDDUTY_POLL_INTERVAL_MIN > 0:
        sender.add_periodic_task(
            GUARDDUTY_POLL_INTERVAL_MIN * 60.0,
            poll_cloud_detections.s(),
            name=f"Poll cloud detections every {GUARDDUTY_POLL_INTERVAL_MIN} min"
        )
    
    sender.add_periodic_task(
        crontab(hour=0, minute=0),  # Daily at midnight
        decay_uba_risk.s(),
        name="Decay UBA risk scores daily"
    )


@app.task
def poll_cloud_detections():
    from services import guardduty
    from services.gcp_scc import poll_gcp_scc
    from services.azure_defender import poll_azure_defender
    logger.info("Task: Polling cloud detections...")
    for name, fn in [("GuardDuty", guardduty.poll_guardduty), ("GCP SCC", poll_gcp_scc), ("Azure Defender", poll_azure_defender)]:
        try:
            n = fn()
            if n:
                logger.info(f"{name}: {n} new findings")
        except Exception as e:
            logger.error(f"{name} poll error: {e}")


@app.task
def decay_uba_risk():
    from services import uba
    logger.info("Task: Decaying UBA risk scores...")
    try:
        uba.decay_risk_scores()
    except Exception as e:
        logger.error(f"UBA decay error: {e}")


# ── Scan Tasks ──────────────────────────────────────────────────────────

@app.task(bind=True)
def run_scan_task(self, scan_id, provider_id, credentials, compliance, severity):
    from services import scanner
    logger.info(f"Task: Running scan {scan_id} for {provider_id}...")
    try:
        scanner._run_scan(scan_id, provider_id, credentials, compliance, severity)
    except Exception as e:
        logger.error(f"Scan task error: {e}")
