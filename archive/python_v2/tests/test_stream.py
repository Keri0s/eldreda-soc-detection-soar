import json
import pytest
from pathlib import Path
from src.stream import LiveLogTailer

def test_live_log_tailer_reads_existing(tmp_path):
    log_file = tmp_path / "test_eve.json"
    dummy_event = {
        "timestamp": "2026-11-02T14:00:00+0700",
        "flow_id": 9999,
        "event_type": "alert",
        "src_ip": "1.2.3.4",
        "src_port": 1234,
        "dest_ip": "5.6.7.8",
        "dest_port": 80,
        "proto": "TCP",
        "alert": {"signature_id": 111, "signature": "Test Alert"}
    }
    with open(log_file, "w", encoding="utf-8") as f:
        f.write(json.dumps(dummy_event) + "\n")

    tailer = LiveLogTailer(log_file, from_start=True)
    events = list(tailer.stream_alerts(max_events=1, continuous=False))
    assert len(events) == 1
    assert events[0].flow_id == 9999
    assert events[0].alert.signature == "Test Alert"

def test_live_log_tailer_ignores_non_alerts(tmp_path):
    log_file = tmp_path / "test_eve.json"
    dns_event = {
        "timestamp": "2026-11-02T14:00:00+0700",
        "flow_id": 8888,
        "event_type": "dns",
        "src_ip": "1.2.3.4",
        "src_port": 1234,
        "dest_ip": "5.6.7.8",
        "dest_port": 53,
        "proto": "UDP"
    }
    with open(log_file, "w", encoding="utf-8") as f:
        f.write(json.dumps(dns_event) + "\n")

    tailer = LiveLogTailer(log_file, from_start=True)
    events = list(tailer.stream_alerts(continuous=False))
    assert len(events) == 0
