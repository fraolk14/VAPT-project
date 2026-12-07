"""Dedicated scanner node: `python -m app.scanner_node`.

Claims queued scans from the database and runs them (see services/scan_queue.py). Configure with
SCANNER_NAME, SCANNER_LABELS, SCANNER_TOOLS, SCANNER_MAX_CONCURRENT and SCANNER_ONLY_LABELED. The API
creates the schema; this process waits until it exists.
"""
from __future__ import annotations

import logging
import signal
import sys
import time

from sqlalchemy import text

# Register every table the scan workers touch.
from app.models import (  # noqa: F401
    agent, ai, alert, asset, auth, connector, credential, easm, finding, operations, platform, scan, scanner, schedule,
    scope, tenant, user, vulnerability,
)


def _wait_for_schema() -> None:
    from app.database import engine

    delay = 2
    while True:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT claimed_by FROM scans LIMIT 1"))
                conn.execute(text("SELECT id FROM scanner_nodes LIMIT 1"))
            return
        except Exception as exc:
            print(f"[scanner] waiting for the database schema (start the API first): {exc.__class__.__name__}",
                  flush=True)
            time.sleep(delay)
            delay = min(30, delay * 2)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    _wait_for_schema()
    from app.services.connectors import start_forwarder
    from app.services.scan_queue import start_node

    start_forwarder()  # findings created here reach the SIEM connectors too
    from app.services.plugins import load_all

    load_all(register=False)  # runs only plugins whose code an administrator approved
    node = start_node("dedicated")

    def _stop(signum, _frame):
        print(f"[scanner] signal {signum}: handing running scans back to the queue", flush=True)
        node.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    node.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
