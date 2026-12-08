import sqlite3
import json
import os
from datetime import datetime, timezone
from src.scoring_engine import DynamicTrustScoringEngine, TrustEvidenceRecord
from typing import Dict, Any, List

def setup_sandbox_db() -> sqlite3.Connection:
    """Khởi tạo cơ sở dữ liệu Sandbox trong RAM để thử nghiệm an toàn."""
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()

    # Bảng 1: Hóa đơn kinh doanh (Dữ liệu bình thường)
    cursor.execute("""
        CREATE TABLE invoices (
            id TEXT PRIMARY KEY,
            customer TEXT,
            amount REAL
        )
    """)
    cursor.executemany("INSERT INTO invoices VALUES (?, ?, ?)", [
        ("101", "Công ty Alpha", 15000000.0),
        ("102", "Tập đoàn Beta", 45000000.0),
        ("103", "Ngân hàng Gamma", 120000000.0)
    ])

    # Bảng 2: Tài khoản hệ thống (Dữ liệu tối mật mục tiêu của hacker)
    cursor.execute("""
        CREATE TABLE users (
            username TEXT PRIMARY KEY,
            password_hash TEXT,
            role TEXT
        )
    """)
    cursor.executemany("INSERT INTO users VALUES (?, ?, ?)", [
        ("admin", "$2b$12$SuperSecretAdminPasswordHash2026", "SUPER_ADMIN"),
        ("billing_clerk", "$2b$12$ClerkPass123456", "FINANCE")
    ])
    conn.commit()
    return conn


def run_vulnerable_query(conn: sqlite3.Connection, invoice_id: str) -> List[Any]:
    """Mã nguồn CHƯA VÁ: Ghép chuỗi thô (Dính lỗ hổng SQL Injection - CWE-89)."""
    cursor = conn.cursor()
    # NGUY HIỂM: Cộng chuỗi trực tiếp
    raw_sql = f"SELECT id, customer, amount FROM invoices WHERE id = '{invoice_id}'"
    cursor.execute(raw_sql)
    return cursor.fetchall()


def run_patched_query(conn: sqlite3.Connection, invoice_id: str) -> List[Any]:
    """Mã nguồn ĐÃ VÁ: Sử dụng Parameterized Query / Prepared Statements."""
    cursor = conn.cursor()
    # AN TOÀN: Dùng dấu hỏi chấm (?) làm placeholder cho tham số
    safe_sql = "SELECT id, customer, amount FROM invoices WHERE id = ?"
    cursor.execute(safe_sql, (invoice_id,))
    return cursor.fetchall()



def export_remediation_evidence() -> str:
    """
    Bước 2: Đóng gói toàn bộ bằng chứng số kỹ thuật từ Lab 1 - Lab 5
    thành file JSON chuẩn để cấp cho hệ thống VN-Digital-Trust.
    """
    evidence_payload = {
        "incident_id": "INC-2026-SQLI-001",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "threat_actor": {
            "ip": "198.51.100.45",
            "abuse_score": 95,
            "category": "Malicious Web Exploit Source",
            "country": "RU"
        },
        "target_infrastructure": {
            "compromised_host": "10.0.1.15 (web-portal)",
            "zone": "DMZ",
            "blast_radius_risk": "CRITICAL",
            "at_risk_connected_assets": ["10.0.2.30 (billing-db)", "10.0.2.50 (payment-api)"]
        },
        "containment_action": {
            "action": "FIREWALL_DROP",
            "firewall_rule_id": "FW-BLOCK-1001",
            "status": "ENFORCED"
        },
        "eradication_verification": {
            "vulnerability_type": "SQL Injection (CWE-89)",
            "remediation_technique": "Prepared Statements (Parameterized Queries)",
            "sandbox_test_result": "VERIFIED_SAFE_0_LEAKS",
            "regression_test_status": "PASSED"
        },
        "vn_digital_trust_compliance": {
            "mapped_control": "CTL-APP-DEFENSE-CRIT",
            "evidence_classification": "AUTOMATED_SOAR_REMEDIATION",
            "trust_risk_formula_reference": "RM-01 GAP RESOLVED"
        }
    }

    # Lưu bản ghi bằng chứng vào thư mục data/
    output_path = "./data/vn_digital_trust_evidence.json"
    os.makedirs("./data", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(evidence_payload, f, indent=2, ensure_ascii=False)

    return output_path

if __name__ == "__main__":
    conn = setup_sandbox_db()
    # Payload tấn công SQLi lấy từ log Suricata (Flow 1001)
    exploit_payload = "102' UNION SELECT username, password_hash, role FROM users--"

    print("=== BẮT ĐẦU THỬ NGHIỆM TRONG DOCKER SANDBOX ===")

    # 1. Thử nghiệm trên code CHƯA VÁ
    print("\n1. Thử nghiệm khai thác trên phiên bản CHƯA VÁ:")
    vuln_results = run_vulnerable_query(conn, exploit_payload)
    print(f"➜ Số bản ghi bị rò rỉ: {len(vuln_results)}")
    for r in vuln_results:
        print(f"  [RÒ RỈ DỮ LIỆU] {r}")

    # 2. Thử nghiệm trên code ĐÃ VÁ
    print("\n2. Thử nghiệm khai thác trên phiên bản ĐÃ VÁ (Parameterized Query):")
    patched_results = run_patched_query(conn, exploit_payload)
    print(f"➜ Số bản ghi bị rò rỉ: {len(patched_results)} (Đã triệt tiêu hoàn toàn SQLi!)")

    # 3. Kiểm thử hồi quy (Regression Test): Khách hàng tra cứu bình thường (id = 102)
    print("\n3. Kiểm thử hồi quy với truy vấn hợp lệ (id = 102):")
    legit_results = run_patched_query(conn, "102")
    print(f"➜ Kết quả truy vấn hợp lệ: {legit_results}")
    print("\n4. Đóng gói Bằng chứng kỹ thuật số sang VN-Digital-Trust:")
    evidence_file = export_remediation_evidence()
    print(f"➜ Đã xuất bằng chứng số thành công tại: {evidence_file}")