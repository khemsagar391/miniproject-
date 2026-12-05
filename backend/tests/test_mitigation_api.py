import os
import sys
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(BACKEND_DIR))

from backend.main import app
from ryu_controller import database as ryu_db

client = TestClient(app)


@pytest.fixture
def ryu_test_db(tmp_path, monkeypatch):
    db_path = tmp_path / "test_ryu_mitigation.db"
    monkeypatch.setenv("ROUTESENSE_RYU_DB_PATH", str(db_path))
    ryu_db.initialize_database(db_path)
    return db_path


def test_mitigation_config_defaults_and_updates(ryu_test_db):
    res = client.get("/api/mitigation/config")
    assert res.status_code == 200
    data = res.json()
    assert data["mitigation_enabled"] is True
    assert data["dry_run"] is True

    upd = client.post(
        "/api/mitigation/config",
        json={"dry_run": False, "mitigation_enabled": True, "consecutive_windows": 4},
    )
    assert upd.status_code == 200
    upd_data = upd.json()
    assert upd_data["dry_run"] is False
    assert upd_data["consecutive_windows"] == 4


def test_mitigation_history_blocked_stats_and_unblock(ryu_test_db):
    ryu_db.insert_detection_event(
        source_mac="00:00:00:00:00:01",
        destination_mac="00:00:00:00:00:02",
        total_packets=1200,
        total_bytes=120000,
        duration_us=1_000_000,
        packets_per_sec=1200.0,
        bytes_per_sec=120000.0,
        avg_packet_size=100.0,
        rf_prediction="DDoS",
        rf_confidence=0.94,
        anomaly_score=0.75,
        anomaly_threshold=0.6868,
        detection="ATTACK",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=5001,
        dst_port=80,
        protocol=6,
        protocol_name="TCP",
        flow_key="10.0.0.1:5001->10.0.0.2:80/TCP",
        db_path=ryu_test_db,
    )

    ryu_db.insert_mitigation_action(
        flow_key="10.0.0.1:5001->10.0.0.2:80/TCP",
        canonical_key="10.0.0.1:5001<->10.0.0.2:80/TCP",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=5001,
        dst_port=80,
        protocol=6,
        protocol_name="TCP",
        attack_type="DDoS",
        detection_type="ATTACK",
        rf_confidence=0.94,
        anomaly_score=0.75,
        if_supported=True,
        consecutive_hits=3,
        mode="dry_run",
        result="Proposed",
        action="PROPOSE_BLOCK",
        reason="DRY-RUN proposed block",
        block_duration_sec=60,
        db_path=ryu_test_db,
    )

    blocked_id = ryu_db.upsert_blocked_flow(
        flow_key="10.0.0.1:5001->10.0.0.2:80/TCP",
        canonical_key="10.0.0.1:5001<->10.0.0.2:80/TCP",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=5001,
        dst_port=80,
        protocol=6,
        protocol_name="TCP",
        attack_type="DDoS",
        rf_confidence=0.94,
        anomaly_score=0.75,
        mode="dry_run",
        status="Proposed",
        block_duration_sec=60,
        db_path=ryu_test_db,
    )

    stats = client.get("/api/mitigation/stats")
    assert stats.status_code == 200
    s = stats.json()
    assert s["total_attacks_detected"] == 1
    assert s["total_mitigation_actions"] == 1
    assert s["proposed_active_count"] == 1

    blocked = client.get("/api/mitigation/blocked")
    assert blocked.status_code == 200
    assert len(blocked.json()) == 1

    history = client.get("/api/mitigation/history")
    assert history.status_code == 200
    assert len(history.json()) == 1
    assert history.json()[0]["result"] == "Proposed"

    events = client.get("/api/events")
    assert events.status_code == 200
    assert len(events.json()) == 1
    assert events.json()[0]["src_ip"] == "10.0.0.1"
    assert events.json()[0]["dst_port"] == 80

    unblock = client.post(f"/api/mitigation/unblock/{blocked_id}")
    assert unblock.status_code == 200
    assert unblock.json()["status"] == "Unblocked"

    blocked_after = client.get("/api/mitigation/blocked")
    assert blocked_after.status_code == 200
    assert len(blocked_after.json()) == 0


def test_topology_endpoint_states_isolation_and_recovery(ryu_test_db):
    ryu_db.upsert_topology_switch("1", "connected", db_path=ryu_test_db)
    ryu_db.upsert_topology_host("10.0.0.1", "00:00:00:00:00:01", "1", 1, db_path=ryu_test_db)
    ryu_db.upsert_topology_host("10.0.0.2", "00:00:00:00:00:02", "1", 2, db_path=ryu_test_db)

    # Normal BENIGN event
    ryu_db.insert_detection_event(
        source_mac="00:00:00:00:00:01",
        destination_mac="00:00:00:00:00:02",
        total_packets=20,
        total_bytes=2000,
        duration_us=1_000_000,
        packets_per_sec=20.0,
        bytes_per_sec=2000.0,
        avg_packet_size=100.0,
        rf_prediction="BENIGN",
        rf_confidence=0.98,
        anomaly_score=0.45,
        anomaly_threshold=0.6868,
        detection="BENIGN",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=12345,
        dst_port=443,
        protocol=6,
        protocol_name="TCP",
        flow_key="10.0.0.1:12345->10.0.0.2:443/TCP",
        db_path=ryu_test_db,
    )

    res = client.get("/api/topology")
    assert res.status_code == 200
    topo = res.json()
    assert topo["ryu_connected"] is True
    assert len(topo["hosts"]) == 2
    assert all(h["status"] == "connected" for h in topo["hosts"])

    # Active 5-tuple flow block on 10.0.0.1 -> flow_blocked (NOT host_isolated)
    flow_id = ryu_db.upsert_blocked_flow(
        flow_key="10.0.0.1:5555->10.0.0.2:80/UDP",
        canonical_key="10.0.0.1:5555<->10.0.0.2:80/UDP",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=5555,
        dst_port=80,
        protocol=17,
        protocol_name="UDP",
        attack_type="DoS GoldenEye",
        rf_confidence=0.95,
        anomaly_score=0.62,
        mode="active",
        status="Blocked",
        block_duration_sec=60,
        dpid="1",
        cookie=123,
        db_path=ryu_test_db,
    )
    topo_blocked = client.get("/api/topology").json()
    by_ip = {h["ip"]: h for h in topo_blocked["hosts"]}
    assert by_ip["10.0.0.1"]["status"] == "flow_blocked"
    assert by_ip["10.0.0.2"]["status"] == "connected"
    assert topo_blocked["active_blocks"][0]["block_state"] == "FLOW BLOCKED"

    # Unblock -> enters verifying_recovery until post-expiry traffic confirms reachability
    ryu_db.mark_flow_unblocked(flow_id=flow_id, db_path=ryu_test_db)
    topo_recovering = client.get("/api/topology").json()
    by_ip_rec = {h["ip"]: h for h in topo_recovering["hosts"]}
    assert by_ip_rec["10.0.0.1"]["status"] == "verifying_recovery"
