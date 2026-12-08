import pytest
from src.cti_client import check_cti_health, lookup_ip_cti


def test_check_cti_health():
    """Kiểm tra kết nối tới Mock CTI Server."""
    health = check_cti_health()
    assert health["status_code"] == 200
    assert "response_json" in health or "body" in health
    body = health.get("response_json") or health.get("body")
    assert body["status"] == "online"


def test_lookup_malicious_ip():
    """Kiểm tra tra cứu IP kẻ tấn công SQL Injection."""
    result = lookup_ip_cti("198.51.100.45")
    assert result["status"] == "found"
    assert result["abuse_score"] == 95
    assert result["verdict"] == "MALICIOUS"
    assert result["is_whitelisted"] is False


def test_lookup_benign_ip():
    """Kiểm tra tra cứu IP không có tiền án trong CTI."""
    result = lookup_ip_cti("8.8.8.8")
    assert result["status"] == "not_found"
    assert result["abuse_score"] == 0
    assert result["verdict"] == "BENIGN"


def test_lookup_rate_limited():
    """Kiểm tra xử lý tình huống bị Rate Limit (429)."""
    result = lookup_ip_cti("rate-limit-test")
    assert result["status"] == "rate_limited"
    assert "429" in result["note"] or "Rate Limit" in result["note"]
