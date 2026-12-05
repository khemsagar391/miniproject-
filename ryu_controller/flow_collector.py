# ============================================================
# RouteSense Flow Collector (5-Tuple Flow Identification)
# ============================================================

try:
    from .config import MITIGATION_DROP_PRIORITY
except ImportError:
    from config import MITIGATION_DROP_PRIORITY


PROTOCOL_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}


def get_protocol_name(proto_num):
    if proto_num is None:
        return "IP"
    return PROTOCOL_NAMES.get(int(proto_num), f"PROTO_{int(proto_num)}")


class FlowCollector:
    """Collects OpenFlow statistics and aggregates bidirectional 5-tuple flows."""

    def __init__(self):
        # Stores the previous OpenFlow counters for each individual directional rule.
        #
        # Key:
        # (src_ip, dst_ip, src_port, dst_port, protocol, priority)
        #
        # Value:
        # {
        #     "packet_count": ...,
        #     "byte_count": ...
        # }
        self.previous_counters = {}

        # Stores aggregated bidirectional 5-tuple flows for the current polling interval.
        self.bidirectional_flows = {}

    # ========================================================
    # Reset flows for a new statistics cycle
    # ========================================================

    def reset(self):
        self.bidirectional_flows = {}

    # ========================================================
    # Extract 5-tuple metadata from an OpenFlow match
    # ========================================================

    def _extract_five_tuple(self, match):
        ipv4_src = match.get("ipv4_src")
        ipv4_dst = match.get("ipv4_dst")

        if not ipv4_src or not ipv4_dst:
            return None

        ip_proto = match.get("ip_proto")
        protocol = int(ip_proto) if ip_proto is not None else 0

        if protocol == 6:
            src_port = int(match.get("tcp_src") or 0)
            dst_port = int(match.get("tcp_dst") or 0)
        elif protocol == 17:
            src_port = int(match.get("udp_src") or 0)
            dst_port = int(match.get("udp_dst") or 0)
        else:
            src_port = 0
            dst_port = 0

        return (ipv4_src, ipv4_dst, src_port, dst_port, protocol)

    # ========================================================
    # Create a stable identifier for an OpenFlow flow stat
    # ========================================================

    def _get_flow_key(self, stat):
        five_tuple = self._extract_five_tuple(stat.match)
        if five_tuple is None:
            return None

        return (*five_tuple, int(stat.priority))

    # ========================================================
    # Build canonical bidirectional 5-tuple key
    # ========================================================

    @staticmethod
    def _canonical_bidirectional_key(src_ip, dst_ip, src_port, dst_port, protocol):
        ep_a = (src_ip, int(src_port))
        ep_b = (dst_ip, int(dst_port))
        if ep_a <= ep_b:
            return (ep_a[0], ep_b[0], ep_a[1], ep_b[1], int(protocol))
        return (ep_b[0], ep_a[0], ep_b[1], ep_a[1], int(protocol))

    @staticmethod
    def format_flow_key(src_ip, dst_ip, src_port, dst_port, protocol):
        proto_name = get_protocol_name(protocol)
        return f"{src_ip}:{int(src_port)}->{dst_ip}:{int(dst_port)}/{proto_name}"

    @staticmethod
    def format_canonical_key(canon_key):
        ip_a, ip_b, port_a, port_b, proto = canon_key
        proto_name = get_protocol_name(proto)
        return f"{ip_a}:{int(port_a)}<->{ip_b}:{int(port_b)}/{proto_name}"

    # ========================================================
    # Process one OpenFlow statistic
    # ========================================================

    def process_stat(self, stat):
        # Ignore table-miss / controller flow and mitigation drop rules
        if stat.priority == 0 or stat.priority >= MITIGATION_DROP_PRIORITY:
            return

        match = stat.match
        five_tuple = self._extract_five_tuple(match)
        if five_tuple is None:
            return

        src_ip, dst_ip, src_port, dst_port, protocol = five_tuple
        eth_src = match.get("eth_src") or src_ip
        eth_dst = match.get("eth_dst") or dst_ip

        flow_key = self._get_flow_key(stat)
        if flow_key is None:
            return

        current_packets = int(stat.packet_count)
        current_bytes = int(stat.byte_count)

        previous = self.previous_counters.get(flow_key)

        if previous is None:
            # First observation of this flow: record baseline counters.
            self.previous_counters[flow_key] = {
                "packet_count": current_packets,
                "byte_count": current_bytes,
            }
            if current_packets == 0 and current_bytes == 0:
                return
            # Emit initial counters so short-lived flows (e.g. pingall) are not dropped.
            packet_delta = current_packets
            byte_delta = current_bytes
        else:
            packet_delta = current_packets - previous["packet_count"]
            byte_delta = current_bytes - previous["byte_count"]

            if packet_delta < 0:
                packet_delta = current_packets
            if byte_delta < 0:
                byte_delta = current_bytes

            self.previous_counters[flow_key] = {
                "packet_count": current_packets,
                "byte_count": current_bytes,
            }

        if packet_delta == 0 and byte_delta == 0:
            return

        canon_key = self._canonical_bidirectional_key(
            src_ip, dst_ip, src_port, dst_port, protocol
        )

        if canon_key not in self.bidirectional_flows:
            self.bidirectional_flows[canon_key] = {
                "canonical_key": self.format_canonical_key(canon_key),
                "flow_key": self.format_flow_key(
                    src_ip, dst_ip, src_port, dst_port, protocol
                ),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "protocol_name": get_protocol_name(protocol),
                "source_mac": eth_src,
                "destination_mac": eth_dst,
                "total_packets": 0,
                "total_bytes": 0,
                "duration_us": 0,
                "direction_packets": {},
                "direction_macs": {},
            }

        flow = self.bidirectional_flows[canon_key]

        flow["total_packets"] += packet_delta
        flow["total_bytes"] += byte_delta

        dir_key = (src_ip, dst_ip, src_port, dst_port)
        flow["direction_packets"][dir_key] = (
            flow["direction_packets"].get(dir_key, 0) + packet_delta
        )
        flow["direction_macs"][dir_key] = (eth_src, eth_dst)

        # Attribute primary source/destination to the dominant traffic direction
        dominant_dir = max(
            flow["direction_packets"].items(),
            key=lambda item: item[1],
        )[0]
        dom_src_ip, dom_dst_ip, dom_src_port, dom_dst_port = dominant_dir
        dom_src_mac, dom_dst_mac = flow["direction_macs"][dominant_dir]

        flow["src_ip"] = dom_src_ip
        flow["dst_ip"] = dom_dst_ip
        flow["src_port"] = dom_src_port
        flow["dst_port"] = dom_dst_port
        flow["source_mac"] = dom_src_mac
        flow["destination_mac"] = dom_dst_mac
        flow["flow_key"] = self.format_flow_key(
            dom_src_ip, dom_dst_ip, dom_src_port, dom_dst_port, protocol
        )

        duration_us = (
            stat.duration_sec * 1_000_000
            + stat.duration_nsec / 1_000
        )

        flow["duration_us"] = max(flow["duration_us"], duration_us)

    # ========================================================
    # Process complete OpenFlow statistics reply
    # ========================================================

    def process_stats(self, stats):
        self.reset()

        for stat in stats:
            self.process_stat(stat)

        # Clean internal helper maps before returning stats
        for flow in self.bidirectional_flows.values():
            flow.pop("direction_packets", None)
            flow.pop("direction_macs", None)

        return self.bidirectional_flows
