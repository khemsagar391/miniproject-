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
from ryu_controller.flow_collector import FlowCollector
from ryu_controller.mitigation_engine import MitigationConfig, MitigationEngine
from ryu_controller.openflow_mitigator import OpenFlowMitigator, build_five_tuple_match_kwargs, compute_rule_cookie


class FakeOFProto:
    OFPFC_ADD = 0
    OFPFC_DELETE_STRICT = 4
    OFPP_ANY = 0xFFFFFFFF
    OFPG_ANY = 0xFFFFFFFF


class FakeParser:
    def OFPMatch(self, **kwargs):
        return dict(kwargs)

    def OFPFlowMod(self, **kwargs):
        return SimpleNamespace(**kwargs)


class FakeDatapath:
    def __init__(self, dpid=1, fail_send=False):
        self.id = dpid
        self.ofproto = FakeOFProto()
        self.ofproto_parser = FakeParser()
        self.sent_msgs = []
        self.fail_send = fail_send

    def send_msg(self, msg):
        if self.fail_send:
            raise ConnectionResetError("Simulated OpenFlow switch disconnect")
        self.sent_msgs.append(msg)


class TestOpenFlowMitigator(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test_of.db"
        ryu_db.initialize_database(self.db_path)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_five_tuple_match_only_targets_specific_flow(self):
        m_tcp = build_five_tuple_match_kwargs("10.0.0.1", "10.0.0.2", 55555, 80, 6)
        self.assertEqual(
            m_tcp,
            {
                "eth_type": 0x0800,
                "ipv4_src": "10.0.0.1",
                "ipv4_dst": "10.0.0.2",
                "ip_proto": 6,
                "tcp_src": 55555,
                "tcp_dst": 80,
            },
        )
        # No MAC addresses in drop match!
        self.assertNotIn("eth_src", m_tcp)
        self.assertNotIn("eth_dst", m_tcp)

        m_udp = build_five_tuple_match_kwargs("10.0.0.1", "10.0.0.2", 1234, 53, 17)
        self.assertEqual(m_udp["udp_src"], 1234)
        self.assertEqual(m_udp["udp_dst"], 53)

    def test_active_mode_installs_and_removes_openflow_drop_rule(self):
        dp = FakeDatapath(dpid=1)
        mitigator = OpenFlowMitigator()
        engine = MitigationEngine(MitigationConfig(dry_run=False, consecutive_windows=2, block_duration_sec=45))
        flow = {
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 40001,
            "dst_port": 80,
            "protocol": 6,
            "protocol_name": "TCP",
        }
        attack = {
            "rf_prediction": "DDoS",
            "rf_confidence": 0.96,
            "anomaly_score": 0.75,
            "is_anomaly": True,
            "detection": "ANOMALY",
        }

        self.assertEqual(engine.evaluate(flow, attack).action, "MONITOR")
        decision = engine.evaluate(flow, attack)
        self.assertEqual(decision.action, "BLOCK")

        ok, dpid_str, cookie, err = mitigator.block_flow_on_datapaths({1: dp}, decision)
        self.assertTrue(ok)
        self.assertIsNone(err)
        self.assertEqual(dpid_str, "1")
        self.assertEqual(cookie, compute_rule_cookie(decision.flow_key))
        self.assertEqual(len(dp.sent_msgs), 1)

        mod = dp.sent_msgs[0]
        self.assertEqual(mod.command, FakeOFProto.OFPFC_ADD)
        self.assertEqual(mod.priority, 100)
        self.assertEqual(mod.hard_timeout, 45)
        self.assertEqual(mod.instructions, [])
        self.assertEqual(mod.match["tcp_dst"], 80)

        # Manual unblock removes exact rule with OFPFC_DELETE_STRICT
        ok_unblock, err_unblock = mitigator.unblock_flow_on_datapaths(
            {1: dp},
            {
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "src_port": 40001,
                "dst_port": 80,
                "protocol": 6,
                "cookie": cookie,
            },
        )
        self.assertTrue(ok_unblock)
        self.assertIsNone(err_unblock)
        self.assertEqual(len(dp.sent_msgs), 2)
        del_mod = dp.sent_msgs[1]
        self.assertEqual(del_mod.command, FakeOFProto.OFPFC_DELETE_STRICT)
        self.assertEqual(del_mod.priority, 100)
        self.assertEqual(del_mod.out_port, FakeOFProto.OFPP_ANY)

    def test_handles_missing_switch_and_send_failure_safely(self):
        mitigator = OpenFlowMitigator()
        engine = MitigationEngine(MitigationConfig(dry_run=False, consecutive_windows=1))
        decision = engine.evaluate(
            {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 1111, "dst_port": 22, "protocol": 6},
            {"rf_prediction": "SSH-Patator", "rf_confidence": 0.90, "anomaly_score": 0.65, "is_anomaly": False, "detection": "ATTACK"},
        )

        # Case 1: no switches connected
        ok, dpid_str, _, err = mitigator.block_flow_on_datapaths({}, decision)
        self.assertFalse(ok)
        self.assertEqual(dpid_str, "")
        self.assertIn("No OpenFlow switches connected", err)

        # Case 2: switch send_msg raises error
        broken_dp = FakeDatapath(dpid=2, fail_send=True)
        ok2, _, _, err2 = mitigator.block_flow_on_datapaths({2: broken_dp}, decision)
        self.assertFalse(ok2)
        self.assertIn("Simulated OpenFlow switch disconnect", err2)


if __name__ == "__main__":
    unittest.main()
