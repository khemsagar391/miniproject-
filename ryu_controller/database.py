# ============================================================
# RouteSense Database
# ============================================================

import sqlite3
from pathlib import Path
from datetime import datetime


DATABASE_PATH = Path(__file__).resolve().parent / "routesense.db"


def get_connection():
    connection = sqlite3.connect(
        DATABASE_PATH,
        check_same_thread=False,
    )

    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS detection_events (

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

    connection.commit()
    connection.close()


def insert_detection_event(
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
    detection,
):

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT INTO detection_events (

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

        )

        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            datetime.now().isoformat(
                timespec="seconds"
            ),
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
            detection,
        ),
    )

    connection.commit()

    connection.close()


def get_recent_events(limit=100):

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM detection_events
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    )

    rows = cursor.fetchall()

    connection.close()

    return rows
