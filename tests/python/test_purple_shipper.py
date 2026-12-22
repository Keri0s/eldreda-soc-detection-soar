"""scripts/purple_shipper.py: log lines -> OCSF, offsets, and per-sensor tokens."""
import gzip
import json

import pytest


def test_load_tokens_requires_both_sensor_tokens(shipper, monkeypatch):
    monkeypatch.delenv(shipper.WAF_TOKEN_ENV, raising=False)
    monkeypatch.setenv(shipper.COWRIE_TOKEN_ENV, "c" * 64)
    with pytest.raises(SystemExit, match=shipper.WAF_TOKEN_ENV):
        shipper.load_tokens()
    monkeypatch.setenv(shipper.WAF_TOKEN_ENV, " " + "w" * 64 + " ")
    assert shipper.load_tokens() == {shipper.WAF_TOKEN_ENV: "w" * 64, shipper.COWRIE_TOKEN_ENV: "c" * 64}


@pytest.mark.parametrize(
    "uri, status, severity, blocked",
    [
        ("/rest/products/search?q=union select 1", 200, "HIGH", False),
        ("/assets/main.js", 200, "INFO", False),
        ("/admin", 403, "HIGH", True),
    ],
)
def test_nginx_line_to_ocsf(shipper, uri, status, severity, blocked):
    line = json.dumps({"src_ip": "198.51.100.99", "method": "GET", "uri": uri, "status": status, "user_agent": "curl/8"})
    evt = shipper.nginx_line_to_ocsf(line, 1)
    assert evt["payload"]["source_type"] == "WafNginxEvent"
    assert evt["severity"] == severity
    assert evt["payload"]["data"]["blocked_by_waf"] is blocked
    assert evt["payload"]["data"]["src_ip"] == "198.51.100.99"


def test_invalid_json_lines_are_skipped(shipper):
    assert shipper.nginx_line_to_ocsf("{not json", 1) is None
    assert shipper.cowrie_line_to_ocsf("{not json", 1) is None


def test_cowrie_only_forwards_interesting_events(shipper):
    login = json.dumps({"eventid": "cowrie.login.failed", "src_ip": "198.51.100.99", "username": "root", "session": "s1"})
    evt = shipper.cowrie_line_to_ocsf(login, 2)
    assert evt["payload"]["source_type"] == "CowrieHoneypot"
    assert evt["severity"] == "CRITICAL"
    assert shipper.cowrie_line_to_ocsf(json.dumps({"eventid": "cowrie.session.closed"}), 3) is None


def test_read_new_lines_tracks_offset_and_handles_truncation(shipper, tmp_path):
    log = tmp_path / "access.json"
    log.write_text('{"a": 1}\n{"a": 2}\n', encoding="utf-8")
    lines, offset = shipper.read_new_lines(log, 0)
    assert lines == ['{"a": 1}', '{"a": 2}']
    assert shipper.read_new_lines(log, offset) == ([], offset)
    log.write_text('{"a": 3}\n', encoding="utf-8")  # rotated / truncated
    lines, _ = shipper.read_new_lines(log, offset)
    assert lines == ['{"a": 3}']
    assert shipper.read_new_lines(tmp_path / "missing.json", 10) == ([], 0)


class FakeResponse:
    def __init__(self, body):
        self._body = body

    def read(self):
        return json.dumps(self._body).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_send_gzip_batch_uses_the_given_sensor_token(shipper, monkeypatch):
    sent = []

    def fake_urlopen(req, timeout):
        sent.append(req)
        return FakeResponse({"sigma_hits": 1, "deduplicated": 0})

    monkeypatch.setattr(shipper.urllib.request, "urlopen", fake_urlopen)
    events = [{"event_id": "e1"}, {"event_id": "e2"}]
    shipper.send_gzip_batch(events, "cowrie-token", "cowrie")
    assert len(sent) == 1
    req = sent[0]
    assert req.get_header("Authorization") == "Bearer cowrie-token"
    assert req.get_header("Content-encoding") == "gzip"
    assert json.loads(gzip.decompress(req.data)) == events

    shipper.send_gzip_batch([], "cowrie-token", "cowrie")
    assert len(sent) == 1, "Batch rỗng không được gửi"
