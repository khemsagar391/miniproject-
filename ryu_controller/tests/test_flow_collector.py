import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ryu_controller.flow_collector import FlowCollector


def make_stat(
    ipv4_src=None,
    ipv4_dst=None,
    ip_proto=None,
    tcp_src=None,
    tcp_dst=None,
    udp_src=None,
    udp_dst=None,
    eth_src="00:00:00:00:00:01",
    eth_dst="00:00:00:00:00:02",
    priority=10,
    packet_count=0,
    byte_count=0,
    duration_sec=1,
    duration_nsec=0,
):
    match = {}
    if eth_src is not None:
        match["eth_src"] = eth_src
    if eth_dst is not None:
        match["eth_dst"] = eth_dst
    if ipv4_src is not None:
        match["ipv4_src"] = ipv4_src
    if ipv4_dst is not None:
        match["ipv4_dst"] = ipv4_dst
    if ip_proto is not None:
        match["ip_proto"] = ip_proto
    if tcp_src is not None:
        match["tcp_src"] = tcp_src
    if tcp_dst is not None:
        match["tcp_dst"] = tcp_dst
    if udp_src is not None:
        match["udp_src"] = udp_src
    if udp_dst is not None:
        match["udp_dst"] = udp_dst

    return SimpleNamespace(
        match=match,
        priority=priority,
        packet_count=packet_count,
        byte_count=byte_count,
        duration_sec=duration_sec,
        duration_nsec=duration_nsec,
    )


class TestFlowCollectorFiveTuple(unittest.TestCase):
    def test_tracks_complete_five_tuple_and_separates_same_host_flows(self):
        collector = FlowCollector()

        # First poll establishes baselines
        poll1 = [
            make_stat(
                ipv4_src="10.0.0.1",
                ipv4_dst="10.0.0.2",
                ip_proto=6,
                tcp_src=50001,
                tcp_dst=80,
                packet_count=10,
                byte_count=1000,
            ),
            make_stat(
                ipv4_src="10.0.0.2",
                ipv4_dst="10.0.0.1",
                ip_proto=6,
                tcp_src=80,
                tcp_dst=50001,
                eth_src="00:00:00:00:00:02",
                eth_dst="00:00:00:00:00:01",
                packet_count=5,
                byte_count=500,
            ),
            make_stat(
                ipv4_src="10.0.0.1",
                ipv4_dst="10.0.0.2",
                ip_proto=6,
                tcp_src=50002,
                tcp_dst=443,
                packet_count=20,
                byte_count=4000,
            ),
        ]
        # First poll emits initial counters for newly observed flows (e.g. short-lived pingall)
        initial_flows = collector.process_stats(poll1)
        self.assertEqual(len(initial_flows), 2)

        # Second poll reports deltas
        poll2 = [
            make_stat(
                ipv4_src="10.0.0.1",
                ipv4_dst="10.0.0.2",
                ip_proto=6,
                tcp_src=50001,
                tcp_dst=80,
                packet_count=110,
                byte_count=11000,
                duration_sec=2,
            ),
            make_stat(
                ipv4_src="10.0.0.2",
                ipv4_dst="10.0.0.1",
                ip_proto=6,
                tcp_src=80,
                tcp_dst=50001,
                eth_src="00:00:00:00:00:02",
                eth_dst="00:00:00:00:00:01",
                packet_count=15,
                byte_count=1500,
                duration_sec=2,
            ),
            make_stat(
                ipv4_src="10.0.0.1",
                ipv4_dst="10.0.0.2",
                ip_proto=6,
                tcp_src=50002,
                tcp_dst=443,
                packet_count=30,
                byte_count=6000,
                duration_sec=2,
            ),
        ]
        flows = collector.process_stats(poll2)

        # Must keep port 80 and port 443 flows separate even for identical MAC/IP pairs
        self.assertEqual(len(flows), 2)

        by_dst_port = {f["dst_port"]: f for f in flows.values()}
        self.assertIn(80, by_dst_port)
        self.assertIn(443, by_dst_port)

        port80 = by_dst_port[80]
        self.assertEqual(port80["src_ip"], "10.0.0.1")
        self.assertEqual(port80["dst_ip"], "10.0.0.2")
        self.assertEqual(port80["src_port"], 50001)
        self.assertEqual(port80["protocol"], 6)
        self.assertEqual(port80["protocol_name"], "TCP")
        self.assertEqual(port80["total_packets"], 110)  # 100 + 10 delta
        self.assertEqual(port80["total_bytes"], 11000)   # 10000 + 1000 delta

    def test_ignores_table_miss_l2_only_and_drop_rules(self):
        collector = FlowCollector()
        stats = [
            make_stat(priority=0, packet_count=100, byte_count=5000),  # table-miss, no IP
            make_stat(priority=1, packet_count=50, byte_count=2000),   # L2/ARP without IP
            make_stat(
                ipv4_src="10.0.0.1",
                ipv4_dst="10.0.0.2",
                ip_proto=17,
                udp_src=1234,
                udp_dst=53,
                priority=100,  # mitigation drop priority
                packet_count=500,
                byte_count=50000,
            ),
        ]
        self.assertEqual(collector.process_stats(stats), {})
        self.assertEqual(collector.process_stats(stats), {})

    def test_short_lived_icmp_pingall_emitted_on_first_poll(self):
        collector = FlowCollector()
        poll1 = [
            make_stat(
                ipv4_src="10.0.0.1",
                ipv4_dst="10.0.0.2",
                ip_proto=1,
                packet_count=2,
                byte_count=196,
                duration_sec=0,
                duration_nsec=25_000_000,
            ),
            make_stat(
                ipv4_src="10.0.0.2",
                ipv4_dst="10.0.0.1",
                ip_proto=1,
                eth_src="00:00:00:00:00:02",
                eth_dst="00:00:00:00:00:01",
                packet_count=2,
                byte_count=196,
                duration_sec=0,
                duration_nsec=25_000_000,
            ),
        ]
        flows = collector.process_stats(poll1)
        self.assertEqual(len(flows), 1)
        flow = next(iter(flows.values()))
        self.assertEqual(flow["protocol"], 1)
        self.assertEqual(flow["protocol_name"], "ICMP")
        self.assertEqual(flow["total_packets"], 4)
        self.assertEqual(flow["total_bytes"], 392)
        # Subsequent idle poll emits nothing
        self.assertEqual(collector.process_stats(poll1), {})


if __name__ == "__main__":
    unittest.main()
