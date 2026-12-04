import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.request
import json

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ryu_controller import database as ryu_db
from ryu_controller.config import RYU_CONTROL_HOST, RYU_CONTROL_PORT

logger = logging.getLogger("routesense.backend.mitigation")


def get_ryu_db_path() -> Path:
    env_path = os.getenv("ROUTESENSE_RYU_DB_PATH")
    if env_path:
        return Path(env_path)
    return ROOT_DIR / "ryu_controller" / "routesense.db"


def _notify_ryu(path: str, payload: Optional[Dict[str, Any]] = None) -> None:
    """Best-effort HTTP notification to the Ryu controller; SQLite state remains source of truth."""
    base_url = os.getenv(
        "ROUTESENSE_RYU_CONTROL_URL",
        f"http://{RYU_CONTROL_HOST}:{RYU_CONTROL_PORT}",
    ).rstrip("/")
    url = f"{base_url}{path}"
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=0.75):
            pass
    except (urllib.error.URLError, TimeoutError, OSError):
        # Ryu may not be running locally or uses SQLite polling fallback; safe to ignore.
        logger.debug("Ryu control notification to %s skipped (controller unreachable).", url)


class MitigationService:
    """Backend facade over RouteSense mitigation state stored in ryu_controller/routesense.db."""

    def get_config(self) -> Dict[str, Any]:
        return ryu_db.get_mitigation_config(db_path=get_ryu_db_path())

    def update_config(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        updated = ryu_db.update_mitigation_config(updates, db_path=get_ryu_db_path())
        _notify_ryu("/routesense/mitigation/reload", updated)
        return updated

    def get_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        return ryu_db.get_mitigation_history(limit=limit, db_path=get_ryu_db_path())

    def get_blocked_flows(self) -> List[Dict[str, Any]]:
        return ryu_db.get_active_blocked_flows(db_path=get_ryu_db_path())

    def unblock_flow(self, flow_id: int) -> Optional[Dict[str, Any]]:
        db_path = get_ryu_db_path()
        result = ryu_db.request_flow_unblock(flow_id=flow_id, db_path=db_path)
        if result is None:
            return None
        if result.get("unblock_requested"):
            _notify_ryu("/routesense/mitigation/unblock", {"flow_id": flow_id, "flow_key": result["flow_key"]})
            # Re-read in case Ryu HTTP handler already finalized the unblock
            refreshed = ryu_db.get_active_blocked_flows(db_path=db_path)
            for row in refreshed:
                if row["id"] == flow_id:
                    return row
            # Otherwise fetch the finalized row
            conn = ryu_db.get_connection(db_path=db_path)
            cur = conn.cursor()
            cur.execute("SELECT * FROM blocked_flows WHERE id = ?", (flow_id,))
            final_row = cur.fetchone()
            conn.close()
            if final_row is not None:
                return dict(final_row)
        return result

    def get_stats(self) -> Dict[str, Any]:
        return ryu_db.get_mitigation_stats(db_path=get_ryu_db_path())
