# ============================================================
# RouteSense Flow Collector
# ============================================================

class FlowCollector:

    def __init__(self):

        # Stores the previous OpenFlow counters for each
        # individual flow.
        #
        # Key:
        # (eth_src, eth_dst, priority, match information)
        #
        # Value:
        # {
        #     "packet_count": ...,
        #     "byte_count": ...
        # }
        #
        self.previous_counters = {}

        # Stores aggregated bidirectional flows for the
        # current polling interval.
        self.bidirectional_flows = {}

    # ========================================================
    # Reset flows for a new statistics cycle
    # ========================================================

    def reset(self):

        self.bidirectional_flows = {}

    # ========================================================
    # Create a stable identifier for an OpenFlow flow
    # ========================================================

    def _get_flow_key(self, stat):

        match = stat.match

        eth_src = match.get("eth_src")
        eth_dst = match.get("eth_dst")

        if eth_src is None or eth_dst is None:
            return None

        # Include the direction in the key because OpenFlow
        # maintains separate counters for separate flows.
        #
        # We later aggregate both directions into the same
        # bidirectional communication.
        return (
            eth_src,
            eth_dst,
            stat.priority,
        )

    # ========================================================
    # Process one OpenFlow statistic
    # ========================================================

    def process_stat(self, stat):

        # ----------------------------------------------------
        # Ignore table-miss / controller flow
        # ----------------------------------------------------

        if stat.priority == 0:
            return

        match = stat.match

        eth_src = match.get("eth_src")
        eth_dst = match.get("eth_dst")

        # ----------------------------------------------------
        # Ignore flows without Ethernet endpoints
        # ----------------------------------------------------

        if eth_src is None or eth_dst is None:
            return

        # ----------------------------------------------------
        # Create a stable key for this OpenFlow flow
        # ----------------------------------------------------

        flow_key = self._get_flow_key(stat)

        if flow_key is None:
            return

        # ----------------------------------------------------
        # Current absolute OpenFlow counters
        # ----------------------------------------------------

        current_packets = int(stat.packet_count)
        current_bytes = int(stat.byte_count)

        # ----------------------------------------------------
        # Retrieve previous counters
        # ----------------------------------------------------

        previous = self.previous_counters.get(flow_key)

        if previous is None:

            # First observation of this flow.
            #
            # We do NOT use the entire historical counter
            # because that would represent traffic since the
            # flow was created rather than this polling window.
            #
            # Store the counters and wait for the next poll.

            self.previous_counters[flow_key] = {
                "packet_count": current_packets,
                "byte_count": current_bytes,
            }

            return

        # ----------------------------------------------------
        # Calculate traffic during this polling interval
        # ----------------------------------------------------

        packet_delta = current_packets - previous["packet_count"]
        byte_delta = current_bytes - previous["byte_count"]

        # ----------------------------------------------------
        # Handle counter reset / flow replacement
        # ----------------------------------------------------

        if packet_delta < 0:
            packet_delta = current_packets

        if byte_delta < 0:
            byte_delta = current_bytes

        # ----------------------------------------------------
        # Update stored absolute counters
        # ----------------------------------------------------

        self.previous_counters[flow_key] = {
            "packet_count": current_packets,
            "byte_count": current_bytes,
        }

        # ----------------------------------------------------
        # Ignore a flow that generated no traffic during
        # this polling interval.
        # ----------------------------------------------------

        if packet_delta == 0 and byte_delta == 0:
            return

        # ----------------------------------------------------
        # Create an unordered endpoint pair.
        #
        # A -> B
        # B -> A
        #
        # become:
        #
        # A <-> B
        # ----------------------------------------------------

        endpoint_pair = tuple(
            sorted([eth_src, eth_dst])
        )

        # ----------------------------------------------------
        # Create a new bidirectional entry
        # ----------------------------------------------------

        if endpoint_pair not in self.bidirectional_flows:

            self.bidirectional_flows[endpoint_pair] = {
                "total_packets": 0,
                "total_bytes": 0,
                "duration_us": 0,
            }

        flow = self.bidirectional_flows[endpoint_pair]

        # ----------------------------------------------------
        # Aggregate ONLY the traffic delta from this
        # polling interval.
        # ----------------------------------------------------

        flow["total_packets"] += packet_delta
        flow["total_bytes"] += byte_delta

        # ----------------------------------------------------
        # Convert OpenFlow duration to microseconds.
        #
        # Duration remains the OpenFlow flow lifetime.
        # ----------------------------------------------------

        duration_us = (
            stat.duration_sec * 1_000_000
            + stat.duration_nsec / 1_000
        )

        # ----------------------------------------------------
        # Keep the largest duration observed for the
        # bidirectional communication.
        # ----------------------------------------------------

        flow["duration_us"] = max(
            flow["duration_us"],
            duration_us
        )

    # ========================================================
    # Process complete OpenFlow statistics reply
    # ========================================================

    def process_stats(self, stats):

        self.reset()

        for stat in stats:

            self.process_stat(stat)

        return self.bidirectional_flows
