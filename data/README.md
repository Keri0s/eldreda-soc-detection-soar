# HƯỚNG DẪN PHÂN LOẠI DỮ LIỆU TRONG `data/`

Thư mục `data/` giữ nguyên cấu trúc đường dẫn gốc để bảo toàn **100% unit tests Python (`56/56`), Rust (`eldreda/Cargo.toml`) và các Docker volume mounts** (`compose.yaml`, `compose.purple.yaml`). Tuy nhiên, bên trong được chia rõ làm **2 nhóm hoàn toàn khác nhau**:

---

## Nhóm 1: Tri thức Chuẩn & Dataset Gốc (Git-Tracked — Nguồn sự thật duy nhất)

Đây là dữ liệu nền dùng chung cho cả **Eldreda Rust v3.0** và **Python v2.0**:

| Đường dẫn | Vai trò | Ai được sửa? |
| :--- | :--- | :--- |
| `data/knowledge/sigma_rules/*.yml` | Luật phát hiện **Detection-as-Code** (Suricata, Sysmon, WinSec, Cowrie, Nginx WAF, AWS CloudTrail) dùng bởi cả Tier 0 Sigma Engine & Tier 1 Hybrid RAG | Chat 1 (Builder) + Học viên |
| `data/knowledge/playbooks/*.yml` | Playbook xử lý sự cố ánh xạ theo `sigma_rule_id` | Chat 1 (Builder) + Học viên |
| `data/knowledge/mitre_attack.json` | Metadata MITRE ATT&CK phục vụ Hybrid RAG & làm giàu ngữ cảnh | Chat 1 (Builder) + Học viên |
| `data/knowledge/suricata_rules.json` | Danh mục Suricata SID & điều kiện False Positive | Chat 1 (Builder) |
| `data/datasets/ground_truth_eval.jsonl` | Bộ 100 sự kiện Suricata có nhãn Ground-Truth để đo F1/FNR | Chỉ đọc / Benchmark |
| `data/sample_eve.json` | Log mẫu Suricata EVE JSON cho kiểm thử cục bộ | Chỉ đọc / Test |

---

## Nhóm 2: Dữ liệu Runtime / Sinh tự động khi chạy hệ thống (KHÔNG sửa tay)

Các tệp và thư mục dưới đây được tạo hoặc ghi đè tự động khi chạy Docker, SOAR, Benchmark hoặc Pipeline (phần lớn đã được cấu hình trong `.gitignore`):

| Đường dẫn | Thành phần tạo ra | Ghi chú |
| :--- | :--- | :--- |
| `data/waf_blocklist.conf` | **Eldreda SOAR (`soar.rs`)** | Nginx Edge WAF đọc file này mỗi 2 giây để tự chặn IP (`deny <IP>;`) |
| `data/purple_logs/` | **Nginx Edge WAF & Cowrie Honeypot** | Log sống từ Stage 2 Purple Team Range (`nginx_access.json`, `cowrie/cowrie.json`) |
| `data/archive_parquet/` | **ColdParquetArchiver** | Kho lưu trữ lạnh Apache Parquet + Zstd phân vùng theo ngày |
| `data/knowledge/chroma_db/` | **ChromaDB (Python v2.0)** | Vector index tự sinh từ `data/knowledge/` |
| `data/audit_hitl.db`, `data/benchmark_audit.db` | **SQLite Audit Store** | Nhật ký phán quyết Tier 0/Tier 1 & nhãn HITL override |
| `data/topology_kuzu_db` | **Kùzu Graph DB** | Đồ thị kết nối mạng nội bộ (Blast Radius) |
| `data/vn_digital_trust_evidence.json` | **Remediation / Evidence Exporter** | Bằng chứng số đầu ra cho dự án VN-Digital-Trust |
