import sqlite3
from pathlib import Path

import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh


# ============================================================
# RouteSense AI — Real-Time Security Operations Dashboard
# ============================================================

st.set_page_config(
    page_title="RouteSense AI | Security Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ============================================================
# Configuration
# ============================================================

DATABASE_PATH = Path(__file__).resolve().parent.parent / "routesense.db"

REFRESH_INTERVAL_MS = 2000


# ============================================================
# Auto Refresh
# ============================================================

st_autorefresh(
    interval=REFRESH_INTERVAL_MS,
    key="routesense_dashboard_refresh",
)


# ============================================================
# Database
# ============================================================

@st.cache_resource
def get_connection():

    return sqlite3.connect(
        DATABASE_PATH,
        check_same_thread=False,
    )


def load_events():

    connection = get_connection()

    query = """
        SELECT
            id,
            timestamp,
            source_mac,
            destination_mac,
            total_packets,
            total_bytes,
            duration_us,
            packets_per_sec,
            bytes_per_sec,
            avg_packet_size,
            rf_prediction,
            rf_confidence,
            anomaly_score,
            anomaly_threshold,
            detection
        FROM detection_events
        ORDER BY id DESC
        LIMIT 500
    """

    return pd.read_sql_query(
        query,
        connection,
    )


# ============================================================
# Styling
# ============================================================

st.markdown(
    """
    <style>

    .stApp {
        background-color: #0b1120;
        color: #e5e7eb;
    }

    [data-testid="stHeader"] {
        background-color: #0b1120;
    }

    [data-testid="stSidebar"] {
        background-color: #0f172a;
        border-right: 1px solid #1e293b;
    }

    .block-container {
        padding-top: 1.5rem;
        padding-bottom: 2rem;
        max-width: 1600px;
    }

    .rs-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding: 18px 22px;
        margin-bottom: 20px;
        background: #111827;
        border: 1px solid #1e293b;
        border-radius: 12px;
    }

    .rs-title {
        font-size: 28px;
        font-weight: 700;
        color: #f8fafc;
        margin: 0;
    }

    .rs-subtitle {
        font-size: 13px;
        color: #94a3b8;
        margin-top: 4px;
    }

    .system-status {
        display: flex;
        align-items: center;
        gap: 8px;
        background: #052e1b;
        border: 1px solid #14532d;
        padding: 8px 14px;
        border-radius: 20px;
        color: #4ade80;
        font-size: 13px;
        font-weight: 600;
    }

    .status-dot {
        width: 8px;
        height: 8px;
        background: #22c55e;
        border-radius: 50%;
    }

    .metric-card {
        background: #111827;
        border: 1px solid #1e293b;
        border-radius: 12px;
        padding: 18px;
        min-height: 105px;
    }

    .metric-label {
        color: #94a3b8;
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: 0.08em;
    }

    .metric-value {
        color: #f8fafc;
        font-size: 28px;
        font-weight: 700;
        margin-top: 8px;
    }

    .metric-description {
        color: #64748b;
        font-size: 11px;
        margin-top: 4px;
    }

    .section-title {
        color: #f8fafc;
        font-size: 16px;
        font-weight: 600;
        margin-top: 24px;
        margin-bottom: 12px;
    }

    .footer {
        text-align: center;
        color: #475569;
        font-size: 11px;
        margin-top: 40px;
        padding-top: 15px;
        border-top: 1px solid #1e293b;
    }

    </style>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# Sidebar
# ============================================================

with st.sidebar:

    st.markdown("## 🛡️ RouteSense AI")

    st.caption(
        "Security Operations Console"
    )

    st.divider()

    page = st.radio(
        "Navigation",
        [
            "Overview",
            "Live Detection",
            "Threats",
            "Traffic Analysis",
            "Mitigation",
        ],
    )

    st.divider()

    st.markdown("### System")

    st.caption("Ryu Controller")
    st.success("● Online")

    st.caption("OpenFlow")
    st.success("● Connected")

    st.caption("ML Engine")
    st.success("● Ready")

    if DATABASE_PATH.exists():
        st.caption("Database")
        st.success("● Connected")
    else:
        st.caption("Database")
        st.error("● Offline")


# ============================================================
# Load Data
# ============================================================

try:

    events = load_events()

except Exception as error:

    st.error(
        f"Unable to read RouteSense database: {error}"
    )

    st.stop()


# ============================================================
# Header
# ============================================================

st.markdown(
    """
    <div class="rs-header">

        <div>
            <div class="rs-title">
                RouteSense AI
            </div>

            <div class="rs-subtitle">
                Real-Time SDN Intrusion Detection & Response
            </div>
        </div>

        <div class="system-status">
            <span class="status-dot"></span>
            LIVE MONITORING
        </div>

    </div>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# No Data
# ============================================================

if events.empty:

    st.warning(
        "Waiting for RouteSense detection events..."
    )

    st.stop()


# ============================================================
# Statistics
# ============================================================

total_events = len(events)

benign_events = int(
    (events["detection"] == "BENIGN").sum()
)

attack_events = int(
    (events["detection"] == "ATTACK").sum()
)

anomaly_events = int(
    (events["detection"] == "ANOMALY").sum()
)


# ============================================================
# Overview
# ============================================================

if page == "Overview":

    st.markdown(
        '<div class="section-title">Security Overview</div>',
        unsafe_allow_html=True,
    )

    col1, col2, col3, col4 = st.columns(4)

    with col1:

        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">
                    Events
                </div>
                <div class="metric-value">
                    {total_events}
                </div>
                <div class="metric-description">
                    Recent detection events
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col2:

        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">
                    Benign
                </div>
                <div class="metric-value">
                    {benign_events}
                </div>
                <div class="metric-description">
                    Normal traffic
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col3:

        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">
                    Attacks
                </div>
                <div class="metric-value">
                    {attack_events}
                </div>
                <div class="metric-description">
                    Classified attacks
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with col4:

        st.markdown(
            f"""
            <div class="metric-card">
                <div class="metric-label">
                    Anomalies
                </div>
                <div class="metric-value">
                    {anomaly_events}
                </div>
                <div class="metric-description">
                    Unusual traffic
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )


    # --------------------------------------------------------
    # Traffic
    # --------------------------------------------------------

    left, right = st.columns([2, 1])

    with left:

        st.markdown(
            '<div class="section-title">Live Network Activity</div>',
            unsafe_allow_html=True,
        )

        chart_df = events.copy()

        chart_df["timestamp"] = pd.to_datetime(
            chart_df["timestamp"]
        )

        chart_df = chart_df.sort_values(
            "timestamp"
        )

        chart_df = chart_df[
            [
                "timestamp",
                "packets_per_sec",
                "bytes_per_sec",
            ]
        ]

        chart_df = chart_df.set_index(
            "timestamp"
        )

        st.line_chart(
            chart_df,
            height=320,
        )


    with right:

        st.markdown(
            '<div class="section-title">Detection Distribution</div>',
            unsafe_allow_html=True,
        )

        distribution = pd.DataFrame(
            {
                "Status": [
                    "BENIGN",
                    "ATTACK",
                    "ANOMALY",
                ],
                "Events": [
                    benign_events,
                    attack_events,
                    anomaly_events,
                ],
            }
        )

        st.bar_chart(
            distribution.set_index("Status"),
            height=320,
        )


    # --------------------------------------------------------
    # Latest Detection
    # --------------------------------------------------------

    latest = events.iloc[0]

    st.markdown(
        '<div class="section-title">Latest Detection</div>',
        unsafe_allow_html=True,
    )

    c1, c2, c3, c4 = st.columns(4)

    with c1:
        st.metric(
            "Source",
            latest["source_mac"],
        )

    with c2:
        st.metric(
            "Destination",
            latest["destination_mac"],
        )

    with c3:
        st.metric(
            "RF Prediction",
            latest["rf_prediction"],
        )

    with c4:
        st.metric(
            "Detection",
            latest["detection"],
        )


# ============================================================
# Live Detection
# ============================================================

elif page == "Live Detection":

    st.markdown(
        '<div class="section-title">Live Detection Stream</div>',
        unsafe_allow_html=True,
    )

    display_df = events[
        [
            "timestamp",
            "source_mac",
            "destination_mac",
            "rf_prediction",
            "rf_confidence",
            "anomaly_score",
            "detection",
        ]
    ].copy()

    display_df["rf_confidence"] = (
        display_df["rf_confidence"] * 100
    ).round(2)

    display_df.columns = [
        "Time",
        "Source",
        "Destination",
        "RF Prediction",
        "Confidence %",
        "Anomaly Score",
        "Detection",
    ]

    st.dataframe(
        display_df,
        use_container_width=True,
        hide_index=True,
    )


# ============================================================
# Threats
# ============================================================

elif page == "Threats":

    st.markdown(
        '<div class="section-title">Threat Activity</div>',
        unsafe_allow_html=True,
    )

    threats = events[
        events["detection"] != "BENIGN"
    ].copy()

    if threats.empty:

        st.success(
            "No active threats detected."
        )

    else:

        st.dataframe(
            threats[
                [
                    "timestamp",
                    "source_mac",
                    "destination_mac",
                    "rf_prediction",
                    "rf_confidence",
                    "anomaly_score",
                    "detection",
                ]
            ],
            use_container_width=True,
            hide_index=True,
        )


# ============================================================
# Traffic Analysis
# ============================================================

elif page == "Traffic Analysis":

    st.markdown(
        '<div class="section-title">Traffic Analysis</div>',
        unsafe_allow_html=True,
    )

    latest = events.iloc[0]

    c1, c2, c3, c4 = st.columns(4)

    with c1:
        st.metric(
            "Packets",
            f"{int(latest['total_packets']):,}",
        )

    with c2:
        st.metric(
            "Bytes",
            f"{int(latest['total_bytes']):,}",
        )

    with c3:
        st.metric(
            "Packets/sec",
            f"{latest['packets_per_sec']:.2f}",
        )

    with c4:
        st.metric(
            "Bytes/sec",
            f"{latest['bytes_per_sec']:.2f}",
        )

    st.dataframe(
        events[
            [
                "timestamp",
                "source_mac",
                "destination_mac",
                "total_packets",
                "total_bytes",
                "packets_per_sec",
                "bytes_per_sec",
                "avg_packet_size",
            ]
        ],
        use_container_width=True,
        hide_index=True,
    )


# ============================================================
# Mitigation
# ============================================================

elif page == "Mitigation":

    st.markdown(
        '<div class="section-title">Mitigation Center</div>',
        unsafe_allow_html=True,
    )

    st.info(
        "Automatic mitigation will be connected "
        "after the detection dashboard is verified."
    )


# ============================================================
# Footer
# ============================================================

st.markdown(
    """
    <div class="footer">
        RouteSense AI • Real-Time SDN Intrusion Detection & Response
    </div>
    """,
    unsafe_allow_html=True,
)
