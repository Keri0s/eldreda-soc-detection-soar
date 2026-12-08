import pytest
from src.soar_client import block_ip_on_firewall, get_firewall_rules


def test_block_ip_on_firewall():
    """Kiểm tra gửi lệnh HTTP POST để chặn một IP kẻ tấn công mới."""
    test_ip = "203.0.113.199"
    res = block_ip_on_firewall(test_ip, reason="Automated test SQL injection attack")
    assert res["status"] in ["success", "already_blocked"]
    if res["status"] == "success":
        assert res["action_taken"] == "DROP"
        assert "rule_id" in res
        assert res["ip"] == test_ip


def test_block_ip_already_blocked():
    """Kiểm tra tính bất biến (idempotency): Chặn lại một IP đã chặn trước đó."""
    test_ip = "203.0.113.199"
    # Gọi lần 2 với cùng một IP
    res = block_ip_on_firewall(test_ip, reason="Duplicate block test")
    assert res["status"] in ["success", "already_blocked"]
    assert res["ip"] == test_ip


def test_get_firewall_rules():
    """Kiểm tra truy vấn danh sách quy tắc đang active trên Firewall."""
    rules_data = get_firewall_rules()
    assert "total_blocked" in rules_data
    assert "rules" in rules_data
    assert isinstance(rules_data["rules"], list)
    assert rules_data["total_blocked"] >= 1
