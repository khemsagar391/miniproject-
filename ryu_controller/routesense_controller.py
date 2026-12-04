import sys

sys.path.insert(0, __import__("os").path.dirname(__file__))

from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER
from ryu.controller.handler import DEAD_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub
from ryu.app import simple_switch_13

from config import FLOW_STATS_INTERVAL
from flow_collector import FlowCollector
from feature_extractor import FeatureExtractor
from ml_detector import MLDetector
from database import (
    initialize_database,
    insert_detection_event,
)


class RouteSenseController(simple_switch_13.SimpleSwitch13):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):

        super(RouteSenseController, self).__init__(*args, **kwargs)

        # ----------------------------------------------------
        # Core RouteSense components
        # ----------------------------------------------------

        self.flow_collector = FlowCollector()

        self.feature_extractor = FeatureExtractor()

        self.ml_detector = MLDetector()

        # ----------------------------------------------------
        # Database
        # ----------------------------------------------------

        initialize_database()

        # ----------------------------------------------------
        # Connected switches
        # ----------------------------------------------------

        self.datapaths = {}

        # ----------------------------------------------------
        # Start monitoring thread
        # ----------------------------------------------------

        self.monitor_thread = hub.spawn(
            self._monitor
        )

        # ----------------------------------------------------
        # Startup logs
        # ----------------------------------------------------

        self.logger.info(
            "RouteSense: Controller initialized"
        )

        self.logger.info(
            "RouteSense ML: Random Forest loaded "
            "with %d classes",
            len(self.ml_detector.rf_classes)
        )

        self.logger.info(
            "RouteSense ML: Isolation Forest loaded, "
            "threshold=%.6f",
            self.ml_detector.if_threshold
        )

        self.logger.info(
            "RouteSense DB: SQLite database initialized"
        )

    # ========================================================
    # Switch State
    # ========================================================

    @set_ev_cls(
        ofp_event.EventOFPStateChange,
        [MAIN_DISPATCHER, DEAD_DISPATCHER]
    )
    def state_change_handler(self, ev):

        datapath = ev.datapath

        if ev.state == MAIN_DISPATCHER:

            if datapath.id not in self.datapaths:

                self.datapaths[datapath.id] = datapath

                self.logger.info(
                    "RouteSense: Switch connected | DPID=%s",
                    datapath.id
                )

        elif ev.state == DEAD_DISPATCHER:

            if datapath.id in self.datapaths:

                del self.datapaths[datapath.id]

                self.logger.info(
                    "RouteSense: Switch disconnected | DPID=%s",
                    datapath.id
                )

    # ========================================================
    # Request Flow Statistics
    # ========================================================

    def _request_flow_stats(self, datapath):

        parser = datapath.ofproto_parser

        request = parser.OFPFlowStatsRequest(
            datapath=datapath
        )

        datapath.send_msg(request)

    # ========================================================
    # Flow Statistics
    # ========================================================

    @set_ev_cls(
        ofp_event.EventOFPFlowStatsReply,
        MAIN_DISPATCHER
    )
    def flow_stats_reply_handler(self, ev):

        flows = self.flow_collector.process_stats(
            ev.msg.body
        )

        for endpoint_pair, stats in flows.items():

            # ------------------------------------------------
            # Feature extraction
            # ------------------------------------------------

            features, X = self.feature_extractor.extract(
                stats["total_packets"],
                stats["total_bytes"],
                stats["duration_us"],
            )

            # ------------------------------------------------
            # ML detection
            # ------------------------------------------------

            result = self.ml_detector.detect(X)

            # ------------------------------------------------
            # Feature values
            # ------------------------------------------------

            total_packets = int(
                features["total_packets"].iloc[0]
            )

            total_bytes = int(
                features["total_bytes"].iloc[0]
            )

            duration_s = float(
                features["duration_s"].iloc[0]
            )

            packets_per_sec = float(
                features["packets_per_sec"].iloc[0]
            )

            bytes_per_sec = float(
                features["bytes_per_sec"].iloc[0]
            )

            avg_packet_size = float(
                features["avg_packet_size"].iloc[0]
            )

            # ------------------------------------------------
            # DEBUG: Exact ML feature vector
            # ------------------------------------------------

            self.logger.info(
                "RouteSense DEBUG | ML INPUT | %s <-> %s | "
                "total_packets=%.2f | "
                "total_bytes=%.2f | "
                "duration_s=%.6f | "
                "packets_per_sec=%.6f | "
                "bytes_per_sec=%.6f | "
                "avg_packet_size=%.6f",

                endpoint_pair[0],
                endpoint_pair[1],

                float(total_packets),
                float(total_bytes),
                duration_s,
                packets_per_sec,
                bytes_per_sec,
                avg_packet_size,
            )

            # ------------------------------------------------
            # DEBUG: Exact feature vector order
            # ------------------------------------------------

            self.logger.info(
                "RouteSense DEBUG | X=%s",
                X[0].tolist()
            )

            # ------------------------------------------------
            # Terminal logging
            # ------------------------------------------------

            self.logger.info(
                "RouteSense FEATURES | %s <-> %s | "
                "Packets=%d | Bytes=%d | "
                "Duration=%.0f us | "
                "PPS=%.2f | BPS=%.2f | AvgSize=%.2f",

                endpoint_pair[0],
                endpoint_pair[1],

                stats["total_packets"],
                stats["total_bytes"],
                stats["duration_us"],

                packets_per_sec,
                bytes_per_sec,
                avg_packet_size,
            )

            self.logger.info(
                "RouteSense ML | %s <-> %s | "
                "RF=%s | Confidence=%.4f | "
                "IF Score=%.6f | Threshold=%.6f | "
                "Detection=%s",

                endpoint_pair[0],
                endpoint_pair[1],

                result["rf_prediction"],
                result["rf_confidence"],

                result["anomaly_score"],
                self.ml_detector.if_threshold,

                result["detection"],
            )

            # ------------------------------------------------
            # Store event in SQLite
            # ------------------------------------------------

            try:

                insert_detection_event(

                    source_mac=endpoint_pair[0],

                    destination_mac=endpoint_pair[1],

                    total_packets=int(
                        stats["total_packets"]
                    ),

                    total_bytes=int(
                        stats["total_bytes"]
                    ),

                    duration_us=float(
                        stats["duration_us"]
                    ),

                    packets_per_sec=packets_per_sec,

                    bytes_per_sec=bytes_per_sec,

                    avg_packet_size=avg_packet_size,

                    rf_prediction=str(
                        result["rf_prediction"]
                    ),

                    rf_confidence=float(
                        result["rf_confidence"]
                    ),

                    anomaly_score=float(
                        result["anomaly_score"]
                    ),

                    anomaly_threshold=float(
                        self.ml_detector.if_threshold
                    ),

                    detection=str(
                        result["detection"]
                    ),
                )

            except Exception as e:

                self.logger.error(
                    "RouteSense DB: Failed to store "
                    "detection event: %s",
                    e
                )

    # ========================================================
    # Monitoring Loop
    # ========================================================

    def _monitor(self):

        while True:

            for datapath in list(
                self.datapaths.values()
            ):

                try:

                    self._request_flow_stats(
                        datapath
                    )

                except Exception as e:

                    self.logger.error(
                        "RouteSense: Failed to request "
                        "flow stats: %s",
                        e
                    )

            hub.sleep(
                FLOW_STATS_INTERVAL
            )
