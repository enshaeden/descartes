"""Shared logging helpers."""

from __future__ import annotations

import json
import logging
import sys
from typing import Any


def configure_logging(level: int = logging.INFO) -> None:
    """Configure a simple console logger for CLI use."""
    logging.basicConfig(
        level=level,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def log_structured(logger: logging.Logger, event: str, **fields: Any) -> None:
    """Emit a structured log record as JSON for predictable parsing."""
    payload = {"event": event, **fields}
    logger.info(json.dumps(payload, sort_keys=True))

