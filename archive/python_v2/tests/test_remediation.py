import os
import json
import pytest
from src.remediation import (
    setup_sandbox_db,
    run_vulnerable_query,
    run_patched_query,
    export_remediation_evidence
)


def test_sandbox_db_setup():
    """Kiểm tra khởi tạo database sandbox trong RAM."""
    conn = setup_sandbox_db()
    cursor = conn.cursor()
    cursor.execute("SELECT count(*) FROM invoices")
    assert cursor.fetchone()[0] == 3
    cursor.execute("SELECT count(*) FROM users")
    assert cursor.fetchone()[0] == 2


def test_vulnerable_query_sqli_leak():
    """Kiểm tra code chưa vá bị rò rỉ dữ liệu mật khẩu qua SQLi."""
    conn = setup_sandbox_db()
    payload = "102' UNION SELECT username, password_hash, role FROM users--"
    results = run_vulnerable_query(conn, payload)
    # Lỗ hổng cho phép trích xuất bảng users nhạy cảm
    assert len(results) > 1
    usernames = [r[0] for r in results]
    assert "admin" in usernames


def test_patched_query_blocks_sqli():
    """Kiểm tra code đã vá chặn đứng hoàn toàn SQLi (0 rò rỉ)."""
    conn = setup_sandbox_db()
    payload = "102' UNION SELECT username, password_hash, role FROM users--"
    results = run_patched_query(conn, payload)
    # Parameterized query coi cả payload là id, không tìm thấy hóa đơn nào
    assert len(results) == 0


def test_patched_query_legitimate_request():
    """Kiểm tra hồi quy: Khách hàng tra cứu hợp lệ vẫn nhận được hóa đơn bình thường."""
    conn = setup_sandbox_db()
    results = run_patched_query(conn, "102")
    assert len(results) == 1
    assert results[0][0] == "102"
    assert results[0][1] == "Tập đoàn Beta"


def test_export_remediation_evidence():
    """Kiểm tra xuất file bằng chứng số đầy đủ chu trình 6 pha SOC."""
    evidence_path = export_remediation_evidence()
    assert os.path.exists(evidence_path)
    with open(evidence_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert data["incident_id"] == "INC-2026-SQLI-001"
    assert data["threat_actor"]["abuse_score"] == 95
    assert data["containment_action"]["action"] == "FIREWALL_DROP"
    assert data["eradication_verification"]["sandbox_test_result"] == "VERIFIED_SAFE_0_LEAKS"
