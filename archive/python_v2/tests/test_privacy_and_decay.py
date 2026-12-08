from src.harness import PIIMasker
from src.cti_client import apply_ioc_ttl_decay


def test_pii_masker_redacts_sensitive_data():
    raw = (
        '{"email":"admin@corp.vn","password_hash":"$2a$12$abc123xyz",'
        '"auth":"Bearer eyJhbGciOiJIUzI1NiJ9","card":"4111-2222-3333-4444"}'
    )
    masked, count = PIIMasker.mask(raw)
    assert count == 4
    assert "admin@corp.vn" not in masked
    assert "$2a$12$abc123xyz" not in masked
    assert "eyJhbGciOiJIUzI1NiJ9" not in masked
    assert "4111-2222-3333-4444" not in masked
    assert "[REDACTED_EMAIL]" in masked
    assert "[REDACTED_HASH]" in masked


def test_ioc_decay_fresh_ip_vs_10_year_old_ip():
    # Trường hợp 1: IP độc hại mới ghi nhận 1 ngày trước (score 95) -> còn tươi, cho phép cảnh báo cao
    fresh = apply_ioc_ttl_decay(base_score=95, age_days=1, ttl_days=30)
    assert fresh["ioc_status"] == "fresh"
    assert fresh["effective_score"] > 90.0
    assert fresh["allow_tier0_autoblock"] is True
    assert fresh["needs_fresh_reevaluation"] is False

    # Trường hợp 2: Chính bài toán bạn từng hỏi — IP độc hại từ 10 năm trước (3650 ngày)!
    old_10y = apply_ioc_ttl_decay(base_score=95, age_days=3650, ttl_days=30)
    assert old_10y["ioc_status"] == "historical_expired"
    assert old_10y["effective_score"] == 0.0
    assert old_10y["allow_tier0_autoblock"] is False
    assert old_10y["needs_fresh_reevaluation"] is True