import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ryu_controller import database as ryu_db
from ryu_controller.mitigation_engine import MitigationConfig, MitigationEngine


class TestMitigationDatabase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test_ryu.db"
        ryu_db.initialize_database(self.db_path)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_defaults_to_dry_run_mode(self):
        cfg = ryu_db.get_mitigation_config(self.db_path)
        self.assertTrue(cfg["mitigation_enabled"])
        self.assertTrue(cfg["dry_run"])
        self.assertEqual(cfg["consecutive_windows"], 3)

    def test_migrates_legacy_detection_events_table(self):
        legacy_db = Path(self.tmpdir.name) / "legacy.db"
        conn = sqlite3.connect(legacy_db)
        conn.execute(
            """
            CREATE TABLE detection_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_mac TEXT NOT NULL,
                destination_mac TEXT NOT NULL,
                total_packets INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                duration_us REAL NOT NULL,
                packets_per_sec REAL NOT NULL,
                bytes_per_sec REAL NOT NULL,
                avg_packet_size REAL NOT NULL,
                rf_prediction TEXT NOT NULL,
                rf_confidence REAL NOT NULL,
                anomaly_score REAL NOT NULL,
                anomaly_threshold REAL NOT NULL,
                detection TEXT NOT NULL
            )
            """
        )
        conn.commit()
        conn.close()

        ryu_db.initialize_database(legacy_db)
        ryu_db.insert_detection_event(
            source_mac="00:00:00:00:00:01",
            destination_mac="00:00:00:00:00:02",
            total_packets=100,
            total_bytes=10000,
            duration_us=1_000_000,
            packets_per_sec=100.0,
            bytes_per_sec=10000.0,
            avg_packet_size=100.0,
            rf_prediction="DDoS",
            rf_confidence=0.95,
            anomaly_score=0.72,
            anomaly_threshold=0.6868,
            detection="ATTACK",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=12345,
            dst_port=80,
            protocol=6,
            protocol_name="TCP",
            flow_key="10.0.0.1:12345->10.0.0.2:80/TCP",
            db_path=legacy_db,
        )
        events = ryu_db.get_recent_events(db_path=legacy_db)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["src_ip"], "10.0.0.1")
        self.assertEqual(events[0]["dst_port"], 80)

    def test_dry_run_logging_expiration_and_manual_unblock(self):
        t0 = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
        engine = MitigationEngine(MitigationConfig(dry_run=True, consecutive_windows=2, block_duration_sec=30))
        flow = {
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 5555,
            "dst_port": 80,
            "protocol": 6,
            "protocol_name": "TCP",
        }
        pred = {
            "rf_prediction": "DDoS",
            "rf_confidence": 0.91,
            "anomaly_score": 0.72,
            "is_anomaly": True,
            "detection": "ANOMALY",
        }

        self.assertEqual(engine.evaluate(flow, pred, now=t0).action, "MONITOR")
        decision = engine.evaluate(flow, pred, now=t0)
        self.assertEqual(decision.action, "PROPOSE_BLOCK")

        expires_at = (t0.replace(tzinfo=None) + timedelta(seconds=30)).isoformat(timespec="seconds")
        ryu_db.insert_mitigation_action(
            flow_key=decision.flow_key,
            canonical_key=decision.canonical_key,
            src_ip=decision.src_ip,
            dst_ip=decision.dst_ip,
            src_port=decision.src_port,
            dst_port=decision.dst_port,
            protocol=decision.protocol,
            protocol_name=decision.protocol_name,
            attack_type=decision.attack_type,
            detection_type=decision.event_category,
            rf_confidence=decision.rf_confidence,
            anomaly_score=decision.anomaly_score,
            if_supported=decision.if_supported,
            consecutive_hits=decision.consecutive_hits,
            mode=decision.mode,
            result="Proposed",
            action=decision.action,
            reason=decision.reason,
            block_duration_sec=decision.block_duration_sec,
            expires_at=expires_at,
            now=t0,
            db_path=self.db_path,
        )
        blocked_id = ryu_db.upsert_blocked_flow(
            flow_key=decision.flow_key,
            canonical_key=decision.canonical_key,
            src_ip=decision.src_ip,
            dst_ip=decision.dst_ip,
            src_port=decision.src_port,
            dst_port=decision.dst_port,
            protocol=decision.protocol,
            protocol_name=decision.protocol_name,
            attack_type=decision.attack_type,
            rf_confidence=decision.rf_confidence,
            anomaly_score=decision.anomaly_score,
            mode="dry_run",
            status="Proposed",
            block_duration_sec=30,
            now=t0,
            db_path=self.db_path,
        )

        active = ryu_db.get_active_blocked_flows(now=t0 + timedelta(seconds=10), db_path=self.db_path)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["status"], "Proposed")

        # Manual unblock of a Proposed dry-run entry clears it immediately
        unblocked = ryu_db.request_flow_unblock(flow_id=blocked_id, now=t0 + timedelta(seconds=15), db_path=self.db_path)
        self.assertEqual(unblocked["status"], "Unblocked")

        active_after = ryu_db.get_active_blocked_flows(now=t0 + timedelta(seconds=16), db_path=self.db_path)
        self.assertEqual(len(active_after), 0)

        stats = ryu_db.get_mitigation_stats(now=t0 + timedelta(seconds=16), db_path=self.db_path)
        self.assertEqual(stats["proposed_count"], 1)
        self.assertEqual(stats["unblocked_count"], 1)
        self.assertEqual(stats["total_mitigation_actions"], 2)


if __name__ == "__main__":
    unittest.main()
