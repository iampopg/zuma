"""
Zuma Structured Logging.
JSON format for production, readable format for dev.
"""
import logging
import json
import sys
from datetime import datetime, timezone

from config import DEBUG


class JSONFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        })


def setup_logging():
    root = logging.getLogger("zuma")
    # Force DEBUG level for all zuma loggers
    root.setLevel(logging.DEBUG)

    # Console Handler
    handler = logging.StreamHandler(sys.stdout)
    if DEBUG:
        handler.setFormatter(logging.Formatter(
            "\033[90m%(asctime)s\033[0m %(levelname)s \033[36m%(name)s\033[0m %(message)s",
            datefmt="%H:%M:%S",
        ))
    else:
        handler.setFormatter(JSONFormatter())
    root.addHandler(handler)

    # File Handler (Emergency Debugging)
    try:
        file_handler = logging.FileHandler("zuma.log")
        file_handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s [%(name)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        ))
        file_handler.setLevel(logging.DEBUG)
        root.addHandler(file_handler)
    except Exception:
        pass

    return root


logger = setup_logging()
