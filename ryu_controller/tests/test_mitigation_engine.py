import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ryu_controller.mitigation_engine import MitigationConfig, MitigationEngine


SAMPLE_FLOW = {
    "src_ip": "10.0.0.1",
    "dst_ip": "10.0.0.2",
    "src_port": 44444,
    "dst_port": 80,
    "protocol": 6,
    "protocol_name": "TCP",
    "source_mac": "00:00:00:00:00:01",
    "destination_mac": "00:00:00:00:00:02",
}


def pred(rf="BENIGN", conf=0.95, anom_score=0.5, is_anom=False, detection="BENIGN"):
    return {
        "rf_prediction": rf,
        "rf_confidence": conf,
        "anomaly_score": anom_score,
        "is_anomaly": is_anom,
        "detection": detection,
    }


class TestMitigationEngine(unittest.TestCase):
    def test_benign_traffic_never_blocked(self):
        engine = MitigationEngine(MitigationConfig(dry_run=False, consecutive_windows=2))
        for _ in range(5):
            decision = engine.evaluate(SAMPLE_FLOW, pred())
            self.assertEqual(decision.action, "NONE")
            self.assertEqual(decision.event_category, "BENIGN")

    def test_single_suspicious_observation_does_not_block(self):
        engine = MitigationEngine(MitigationConfig(dry_run=False, consecutive_windows=3))
        d1 = engine.evaluate(
            SAMPLE_FLOW,
            pred(rf="DDoS", conf=0.98, anom_score=0.75, is_anom=True, detection="ANOMALY"),
        )
        self.assertEqual(d1.action, "MONITOR")
        self.assertEqual(d1.consecutive_hits, 1)

        # Benign window resets streak
        d2 = engine.evaluate(SAMPLE_FLOW, pred())
        self.assertEqual(d2.action, "NONE")
        self.assertEqual(d2.consecutive_hits, 0)

    def test_anomaly_only_without_rf_attack_does_not_block(self):
        engine = MitigationEngine(MitigationConfig(dry_run=False, consecutive_windows=2))
        for _ in range(4):
            d = engine.evaluate(
                SAMPLE_FLOW,
                pred(rf="BENIGN", conf=0.80, anom_score=0.72, is_anom=True, detection="ANOMALY"),
            )
            self.assertEqual(d.action, "MONITOR")
            self.assertEqual(d.event_category, "ANOMALY")

    def test_low_confidence_attack_does_not_block(self):
        engine = MitigationEngine(
            MitigationConfig(dry_run=False, rf_confidence_threshold=0.75, consecutive_windows=2)
        )
        for _ in range(4):
            d = engine.evaluate(
                SAMPLE_FLOW,
                pred(rf="DDoS", conf=0.55, anom_score=0.60, is_anom=False, detection="ATTACK"),
            )
            self.assertEqual(d.action, "MONITOR")

    def test_repeated_confirmed_attacks_propose_in_dry_run_and_block_in_active(self):
        t0 = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
        engine = MitigationEngine(
            MitigationConfig(dry_run=True, rf_confidence_threshold=0.70, consecutive_windows=3, block_duration_sec=30)
        )
        attack_pred = pred(rf="DDoS", conf=0.92, anom_score=0.74, is_anom=True, detection="ANOMALY")

        self.assertEqual(engine.evaluate(SAMPLE_FLOW, attack_pred, now=t0).action, "MONITOR")
        self.assertEqual(engine.evaluate(SAMPLE_FLOW, attack_pred, now=t0).action, "MONITOR")
        d3 = engine.evaluate(SAMPLE_FLOW, attack_pred, now=t0)
        self.assertEqual(d3.action, "PROPOSE_BLOCK")
        self.assertEqual(d3.mode, "dry_run")

        engine.register_active_mitigation(d3, status="Proposed", now=t0)

        # Duplicate prevention
        d4 = engine.evaluate(SAMPLE_FLOW, attack_pred, now=t0 + timedelta(seconds=5))
        self.assertEqual(d4.action, "ALREADY_MITIGATED")

        # Expiration frees flow for re-evaluation
        expired = engine.expire_stale(now=t0 + timedelta(seconds=31))
        self.assertEqual(len(expired), 1)

        engine.update_config(dry_run=False)
        for _ in range(2):
            self.assertEqual(engine.evaluate(SAMPLE_FLOW, attack_pred, now=t0 + timedelta(seconds=32)).action, "MONITOR")
        d_active = engine.evaluate(SAMPLE_FLOW, attack_pred, now=t0 + timedelta(seconds=33))
        self.assertEqual(d_active.action, "BLOCK")
        self.assertEqual(d_active.mode, "active")

    def test_rejects_missing_or_invalid_confidence(self):
        engine = MitigationEngine()
        bad_pred = {"rf_prediction": "DDoS", "anomaly_score": 0.5, "is_anomaly": False, "detection": "ATTACK"}
        with self.assertRaises(ValueError):
            engine.evaluate(SAMPLE_FLOW, bad_pred)

        bad_conf = pred(rf="DDoS", conf=1.5, detection="ATTACK")
        with self.assertRaises(ValueError):
            engine.evaluate(SAMPLE_FLOW, bad_conf)


if __name__ == "__main__":
    unittest.main()
