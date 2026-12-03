import asyncio
import os
import sqlite3
import sys
import tempfile

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ai_agents  # noqa: E402
import ledger  # noqa: E402
import main  # noqa: E402
from ml_engine import MLThreatDetector, RssiTrendTracker, build_threat_graph, cluster_randomized_macs  # noqa: E402
from scanners import classify_sdp_risks, decode_bt_cod  # noqa: E402


@pytest.fixture()
def temp_db(monkeypatch):
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
        path = tf.name
    monkeypatch.setattr(ledger, "DB_PATH", path)
    monkeypatch.setattr(main, "DB_PATH", path)
    monkeypatch.setattr(ai_agents, "DB_PATH", path)
    monkeypatch.setattr(main, "API_TOKEN", "")
    ledger.last_alert_times.clear()
    asyncio.run(ledger.init_db())
    yield path
    for ext in ("", "-wal", "-shm"):
        if os.path.exists(path + ext):
            os.remove(path + ext)


def test_ledger_hash_chain_and_tamper_detection(temp_db):
    asyncio.run(ledger.log_forensic_alert(90, "HIGH", "T1464", "Test", "Alert 1", "Detail 1", bypass_cooldown=True))
    asyncio.run(ledger.log_forensic_alert(95, "CRITICAL", "T1465", "Test", "Alert 2", "Detail 2", bypass_cooldown=True))

    res = asyncio.run(ledger.verify_ledger_chain())
    assert res["valid"] is True
    assert res["checked"] == 2

    # Tamper with priority_score in SQLite — must be caught
    conn = sqlite3.connect(temp_db)
    conn.execute("UPDATE alerts SET priority_score=10 WHERE id=1")
    conn.commit()
    conn.close()

    tampered = asyncio.run(ledger.verify_ledger_chain())
    assert tampered["valid"] is False
    assert tampered["broken_at_id"] == 1


def test_async_vendor_resolution_and_randomized_mac():
    assert ledger.is_randomized_mac("02:11:22:33:44:55") is True
    assert ledger.is_randomized_mac("00:0D:F0:58:73:B7") is False
    vendor = asyncio.run(ledger.resolve_vendor("02:11:22:33:44:55"))
    assert vendor == "Randomized / Private MAC"


def test_mesh_safe_evil_twin_detection():
    mesh_devices = [
        {"mac": "AA:BB:CC:00:00:01", "protocol": "Wi-Fi", "name": "Campus_Mesh", "vendor": "Aruba", "security": "WPA3-SAE (PMF-Required)", "rssi": -55, "distance": 2.5, "trust": "UNKNOWN"},
        {"mac": "AA:BB:CC:00:00:02", "protocol": "Wi-Fi", "name": "Campus_Mesh", "vendor": "Aruba", "security": "WPA3-SAE (PMF-Required)", "rssi": -62, "distance": 4.5, "trust": "UNKNOWN"},
    ]
    g_mesh = build_threat_graph(mesh_devices)
    assert len(g_mesh["evil_twin_ssids"]) == 0

    evil_devices = mesh_devices + [
        {"mac": "DE:AD:00:11:22:33", "protocol": "Wi-Fi", "name": "Campus_Mesh", "vendor": "Espressif", "security": "Open / Unencrypted", "rssi": -40, "distance": 0.8, "trust": "UNKNOWN"},
    ]
    g_evil = build_threat_graph(evil_devices)
    assert len(g_evil["evil_twin_ssids"]) == 1
    assert g_evil["evil_twin_ssids"][0]["ssid"] == "Campus_Mesh"


def test_ml_detector_ecod_dbscan_and_rssi_trend():
    detector = MLThreatDetector(min_samples=16)
    # Before 16 real samples, returns 0 (no synthetic baseline)
    for i in range(15):
        assert detector.observe_and_score(-60.0 - (i % 3), 20, 0, 3.0) == 0
    # At 16+ real samples, PyOD ECOD trains and scores
    score = detector.observe_and_score(-32.0, 90, 1, 0.5)
    assert 0 <= score <= 100

    tracker = RssiTrendTracker()
    assert tracker.update("11:22:33:44:55:66", -70.0) == "Stable"
    assert tracker.update("11:22:33:44:55:66", -60.0) == "Approaching"

    clusters = cluster_randomized_macs([
        {"mac": "02:00:00:00:00:01", "rssi": -55.0, "distance": 2.0},
        {"mac": "02:00:00:00:00:02", "rssi": -56.0, "distance": 2.2},
    ])
    assert clusters["private_mac_count"] == 2
    assert clusters["estimated_physical_clusters"] == 1


def test_bt_cod_decoder_and_sdp_risks():
    assert "Phone" in decode_bt_cod("0x5a020c") or "Smartphone" in decode_bt_cod("0x5a020c")
    assert decode_bt_cod("0x240404") == "Audio / Headset"
    risks = classify_sdp_risks(["Service Name: OBEX Object Push", "Protocol: RFCOMM"])
    assert len(risks) == 2


def test_api_endpoints_and_token_auth(temp_db, monkeypatch):
    with TestClient(main.app) as client:
        res_verify = client.get("/api/ledger/verify")
        assert res_verify.status_code == 200
        assert res_verify.json()["valid"] is True

        res_blocked = client.post("/api/purpleteam/execute", json={"test_type": "PMF_RESILIENCE", "target_mac": "AA:BB:CC:DD:EE:FF", "authorized_owner": False})
        assert res_blocked.status_code == 200
        assert res_blocked.json()["status"] == "BLOCKED"

        res_csv = client.get("/api/export/devices.csv")
        assert res_csv.status_code == 200
        assert "MAC,Protocol,Name" in res_csv.text

        asyncio.run(ledger.log_forensic_alert(90, "HIGH", "T1464", "Test", "Ack Alert", "Detail", bypass_cooldown=True))
        assert client.post("/api/alerts/1/ack").status_code == 200

        # Enable API_TOKEN and verify Bearer enforcement across all protected endpoints
        monkeypatch.setattr(main, "API_TOKEN", "secret-test-token")
        assert client.post("/api/devices/AA:BB:CC:DD:EE:FF/trust", json={"status": "TRUSTED"}).status_code == 401
        assert client.post("/api/copilot", json={"context": "x", "question": "y"}).status_code == 401
        assert client.post("/api/ai/purple-cycle").status_code == 401
        assert client.post("/api/alerts/1/ack").status_code == 401

        auth = client.post(
            "/api/devices/AA:BB:CC:DD:EE:FF/trust",
            json={"status": "TRUSTED"},
            headers={"Authorization": "Bearer secret-test-token"},
        )
        assert auth.status_code == 200
        assert auth.json()["trust_status"] == "TRUSTED"
