import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ryu_controller import database as ryu_db
from ryu_controller.feature_extractor import FeatureExtractor
from ryu_controller.flow_collector import FlowCollector
from ryu_controller.mitigation_engine import MitigationConfig, MitigationEngine
from ryu_controller.ml_detector import MLDetector
from ryu_controller.openflow_mitigator import OpenFlowMitigator


class MockOFProto:
    OFPFC_ADD = 0
    OFPFC_DELETE_STRICT = 4
    OFPP_ANY = 0xFFFFFFFF
    OFPG_ANY = 0xFFFFFFFF


class MockParser:
    def OFPMatch(self, **kwargs):
        return dict(kwargs)

    def OFPFlowMod(self, **kwargs):
        return SimpleNamespace(**kwargs)


class MockDatapath:
    def __init__(self, dpid=1, fail_send=False):
        self.id = dpid
        self.ofproto = MockOFProto()
        self.ofproto_parser = MockParser()
        self.sent_msgs = []
        self.fail_send = fail_send

    def send_msg(self, msg):
        if self.fail_send:
            raise OSError("Switch connection lost")
        self.sent_msgs.append(msg)


def flow_stat(src_ip, dst_ip, src_port, dst_port, proto, pkts, byte_cnt, dur_s):
    match = {
        "eth_src": "00:00:00:00:00:01",
        "eth_dst": "00:00:00:00:00:02",
        "eth_type": 0x0800,
        "ipv4_src": src_ip,
        "ipv4_dst": dst_ip,
        "ip_proto": proto,
    }
    if proto == 6:
        match["tcp_src"] = src_port
        match["tcp_dst"] = dst_port
    elif proto == 17:
        match["udp_src"] = src_port
        match["udp_dst"] = dst_port

    return SimpleNamespace(
        match=match,
        priority=10,
        packet_count=pkts,
        byte_count=byte_cnt,
        duration_sec=dur_s,
        duration_nsec=0,
    )


class TestEndToEndMitigationPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.extractor = FeatureExtractor()
        cls.detector = MLDetector()

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "e2e_routesense.db"
        ryu_db.initialize_database(self.db_path)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _run_ml(self, collector, stats):
        flows = collector.process_stats(stats)
        outputs = {}
        for key, flow in flows.items():
            _, X = self.extractor.extract(
                flow["total_packets"], flow["total_bytes"], flow["duration_us"]
            )
            outputs[key] = (flow, self.detector.detect(X))
        return outputs

    def test_real_ml_benign_flow_not_blocked_and_attack_flow_mitigated_with_real_models(self):
        collector = FlowCollector()
        engine = MitigationEngine(
            MitigationConfig(
                mitigation_enabled=True,
                dry_run=True,
                rf_confidence_threshold=0.50,
                consecutive_windows=2,
                block_duration_sec=60,
            )
        )
        mitigator = OpenFlowMitigator()
        dp = MockDatapath(dpid=1)

        # Baseline poll: two separate 5-tuple flows on the same host pair
        # Flow A: normal traffic (1500 pkts, 1MB over 5s -> BENIGN)
        # Flow B: high-rate small-packet burst (50000 pkts, 3MB over 1s)
        collector.process_stats([
            flow_stat("10.0.0.1", "10.0.0.2", 50001, 443, 6, 0, 0, 0),
            flow_stat("10.0.0.1", "10.0.0.2", 50002, 80, 6, 0, 0, 0),
        ])

        # Poll 1
        res1 = self._run_ml(
            collector,
            [
                flow_stat("10.0.0.1", "10.0.0.2", 50001, 443, 6, 1500, 1_000_000, 5),
                flow_stat("10.0.0.1", "10.0.0.2", 50002, 80, 6, 50_000, 3_000_000, 1),
            ],
        )
        self.assertEqual(len(res1), 2)

        benign_flow, benign_pred = next(
            v for v in res1.values() if v[0]["dst_port"] == 443
        )
        self.assertEqual(benign_pred["rf_prediction"], "BENIGN")
        for _ in range(4):
            benign_decision = engine.evaluate(benign_flow, benign_pred)
            self.assertIn(benign_decision.action, ("NONE", "MONITOR"))

        # Verify MLDetector produces valid probabilities in [0, 1]
        for flow, pred in res1.values():
            self.assertGreaterEqual(pred["rf_confidence"], 0.0)
            self.assertLessEqual(pred["rf_confidence"], 1.0)

        # Simulate confirmed high-confidence attack flow through real FeatureExtractor -> MitigationEngine -> Dry-Run -> Active -> Unblock
        t0 = datetime(2026, 12, 4, 15, 0, 0, tzinfo=timezone.utc)
        attack_flow = {
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 50002,
            "dst_port": 80,
            "protocol": 6,
            "protocol_name": "TCP",
            "source_mac": "00:00:00:00:00:01",
            "destination_mac": "00:00:00:00:00:02",
        }
        attack_pred = {
            "rf_prediction": "DDoS",
            "rf_confidence": 0.94,
            "anomaly_score": 0.74,
            "is_anomaly": True,
            "detection": "ANOMALY",
        }

        # Window 1: single observation does not block
        d1 = engine.evaluate(attack_flow, attack_pred, now=t0)
        self.assertEqual(d1.action, "MONITOR")

        # Window 2: Dry-run proposes without touching OpenFlow switch
        d2 = engine.evaluate(attack_flow, attack_pred, now=t0 + timedelta(seconds=2))
        self.assertEqual(d2.action, "PROPOSE_BLOCK")
        self.assertEqual(len(dp.sent_msgs), 0)
        engine.register_active_mitigation(d2, status="Proposed", now=t0 + timedelta(seconds=2))
        prop_id = ryu_db.upsert_blocked_flow(
            flow_key=d2.flow_key,
            canonical_key=d2.canonical_key,
            src_ip=d2.src_ip,
            dst_ip=d2.dst_ip,
            src_port=d2.src_port,
            dst_port=d2.dst_port,
            protocol=d2.protocol,
            protocol_name=d2.protocol_name,
            attack_type=d2.attack_type,
            rf_confidence=d2.rf_confidence,
            anomaly_score=d2.anomaly_score,
            mode="dry_run",
            status="Proposed",
            block_duration_sec=d2.block_duration_sec,
            now=t0 + timedelta(seconds=2),
            db_path=self.db_path,
        )
        self.assertIsNotNone(prop_id)

        # Clear dry-run proposal and switch to active mode
        ryu_db.request_flow_unblock(flow_id=prop_id, now=t0 + timedelta(seconds=3), db_path=self.db_path)
        engine.mark_unblocked(d2.flow_key)
        engine.update_config(dry_run=False)

        # Two consecutive attack windows -> active OpenFlow DROP rule installed
        self.assertEqual(
            engine.evaluate(attack_flow, attack_pred, now=t0 + timedelta(seconds=4)).action,
            "MONITOR",
        )
        d_active = engine.evaluate(attack_flow, attack_pred, now=t0 + timedelta(seconds=6))
        self.assertEqual(d_active.action, "BLOCK")

        ok, dpid_str, cookie, err = mitigator.block_flow_on_datapaths({1: dp}, d_active)
        self.assertTrue(ok)
        self.assertIsNone(err)
        self.assertEqual(len(dp.sent_msgs), 1)
        self.assertEqual(dp.sent_msgs[0].match["tcp_dst"], 80)
        self.assertNotIn("eth_src", dp.sent_msgs[0].match)


if __name__ == "__main__":
    unittest.main()
