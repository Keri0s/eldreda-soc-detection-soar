# BỨC TRANH TOÀN CẢNH KIẾN TRÚC: WAZUH SIEM/XDR + ELDREDA v3.0 SIDECAR + HYBRID AWS

**Thời điểm cập nhật:** 2026-12-01  
**Định vị kiến trúc:** Chuẩn SOC Doanh nghiệp (**Wazuh SIEM/XDR** làm trung tâm điều tra & săn tìm mối đe dọa + **Eldreda Pure Rust v3.0** làm **AI Triage & TSRO Bounded-Authority SOAR Sidecar** cắm qua Webhook API + **AWS S3/Athena** làm Kho lưu trữ lạnh)  
**Trạng thái kiểm thử lõi:** **63 / 63 `cargo test` PASS (0 warnings)** | Bản lịch sử Python v2.0 lưu tại [archive/python_v2](../../archive/python_v2/README.md) (`56/56 pytest`)

> **Mẹo xem sơ đồ:** Mở file này trong VS Code rồi nhấn `Ctrl + Shift + V` để xem trực quan 2 sơ đồ kiến trúc bên dưới.

---

## 1. Hệ Thống Đã Làm Được Gì & Đang Ở Đâu?

| Hạng mục / Giai đoạn | Trạng thái | Giá trị Đạt được |
| :--- | :---: | :--- |
| **Nền tảng Lịch sử Python v2.0** | ✅ Đã đóng gói vào `archive/python_v2/` | Kiểm chứng SLM cục bộ `qwen2.5:3b` (`2.90 GB VRAM`, `F1 100% / FNR 0%`), thư mục gốc nay hoàn toàn sạch gọn không còn 2 thư mục `src/`. |
| **Lõi Eldreda Pure Rust v3.0 Sidecar** | ✅ HOÀN THÀNH (`63/63 PASS`) | Binary `14.49 MB`, `1.89M EPS`, 8 Sigma YAML, Correlator 5 phút, **PIR-as-Code** (`pirs.yml`), **TSRO Bounded Authority 3 tầng** (`response_authority.yml`) & **HITL Auto-Rollback** (`POST /api/v1/hitl/override`). |
| **Chiến trường Purple Team Live** | ✅ HOÀN THÀNH | 8 container Docker (`Juice Shop`, `Nginx WAF`, `Cowrie Honeypot`, `Eldreda`, `Prometheus/Grafana`), chặn thật `403 Forbidden` & xuất báo cáo 6 pha SANS PICERL. |
| **Chặng Mới: Wazuh SIEM & Deep Investigation Cases (45–60p/Case)** | 🚀 BẮT ĐẦU NGAY | Chuyển trọng tâm sang **năng lực SOC Analyst L2 / Threat Hunter thực chiến**: dựng **Wazuh SIEM**, nối Webhook sang **Eldreda Sidecar**, tự săn chuỗi tấn công đa bước & viết hồ sơ tại `docs/investigations/`. |
| **Chặng Hybrid AWS Cloud (< \$5/tháng)** | 🔄 Lab 3.1 ✅ / Case 03 ⏳ | Đã xong code OCSF CloudTrail + Athena DDL (`athena.rs`); sẽ thực chiến thành **Case 03 (Điều tra CloudTrail & S3 Breach trên AWS Athena)**. |

---

## 2. Sơ Đồ Kiến Trúc Chuẩn Doanh Nghiệp: Wazuh SIEM + Eldreda SOAR Sidecar

```mermaid
flowchart TB
    subgraph S1["Tầng 1: Hạ Tầng Doanh Nghiệp & Cảm Biến (Endpoints, DMZ & Cloud)"]
        EP["Windows Endpoints (Sysmon ID 1/3/10/11 + WinSec 4624/4625/4672/4698)"]
        DMZ["DMZ Range: Juice Shop + Nginx Edge WAF + Cowrie Honeypot"]
        CLOUD["AWS CloudTrail & S3 Telemetry (T1098, T1530, T1562.008)"]
    end

    subgraph S2["Tầng 2: Trung Tâm Điều Tra Của SOC Analyst (Wazuh SIEM/XDR)"]
        WAZUH_MGR["Wazuh Manager (Logcollector, Decoders & Custom XML Rules)"]
        WAZUH_DASH["Wazuh Indexer & Dashboard (Threat Hunting & Timeline Analysis)"]
        ANALYST_HUNT["SOC Analyst L2 Hunting -> Hồ sơ docs/investigations/case_XX.md"]
        EP --> WAZUH_MGR
        DMZ --> WAZUH_MGR
        CLOUD --> WAZUH_MGR
        WAZUH_MGR --> WAZUH_DASH --> ANALYST_HUNT
    end

    subgraph S3["Tầng 3: Eldreda Pure Rust v3.0 Sidecar (AI Triage & TSRO SOAR)"]
        WEBHOOK["Wazuh Custom Integration Webhook -> POST /api/v1/ingest"]
        CORE["Dedup (DashMap) + MultiSourceSigma + Correlator + PIR-as-Code"]
        AI["Local SLM qwen2.5:3b + Hybrid RAG + InputSanitizer/PIIMasker"]
        TSRO["TSRO Bounded Authority (RECOMMEND / PREPARE_HITL / AUTO_EXECUTE)"]
        WAZUH_MGR -->|"Alert Level >= 7 JSON"| WEBHOOK --> CORE --> AI --> TSRO
        CORE --> TSRO
    end

    subgraph S4["Tầng 4: Phản Ứng Có Kiểm Soát, HITL Rollback & Lakehouse"]
        WAF_BLOCK["SoarBlocklist -> waf_blocklist.conf (Nginx 403 + TTL)"]
        HITL["SQLite Audit & POST /api/v1/hitl/override (Auto-Rollback + Verify)"]
        LAKE["Cold Parquet Zstd -> AWS S3 + Amazon Athena SQL Hunting"]
        GRAF["Prometheus (:9090) -> Grafana Live Metrics (:3000)"]
        TSRO -->|"AUTO_EXECUTE"| WAF_BLOCK
        TSRO -->|"PREPARE_HITL"| HITL
        HITL -->|"FALSE_POSITIVE Rollback"| WAF_BLOCK
        HITL --> LAKE
        CORE --> GRAF
    end
```

---

## 3. Lộ Trình 3 Ca Điều Tra Chuyên Sâu (Case-Based Deep Labs 45–60p)

Mỗi Case dưới đây là một ca trực thực chiến khép kín (không mớm code từng dòng; bạn tự điều tra log thô, tự viết rule, tự kiểm chứng và tự lập hồ sơ điều tra tại `docs/investigations/`):

```mermaid
flowchart LR
    C1["Case 01: Dựng Wazuh SIEM + Nối Eldreda Sidecar + Điều tra Chuỗi Webshell -> Dump LSASS (T1003)"] --> C2["Case 02: Điều tra Lateral Movement & Evasion trên Wazuh + Kiểm chứng PIR & TSRO HITL Rollback"]
    C2 --> C3["Case 03: Hybrid AWS Cloud (<$5/tháng) - Điều tra CloudTrail IAM/S3 Breach trên Amazon Athena"]
```

| Ca trực (Case) | Trọng tâm Điều tra (Analyst L2) | Trọng tâm Kỹ thuật (Detection & SecOps) | Hồ sơ Đầu ra Của Bạn |
| :--- | :--- | :--- | :--- |
| **Case 01** | Đọc chuỗi sự kiện trên **Wazuh**: kẻ tấn công đi từ Web Exploit (`T1190`) ➔ sinh Webshell (`w3wp.exe -> cmd/powershell`) ➔ đánh cắp thông tin xác thực LSASS (`T1003.001`) ➔ tạo Scheduled Task bám trụ (`T1053.005`). | Dựng Wazuh tinh gọn, viết **Custom Wazuh Rule + Sigma Rule**, nối Webhook từ Wazuh sang **Eldreda Sidecar**. | `docs/investigations/case_01_web_to_lsass_chain.md` |
| **Case 02** | Phân biệt quản trị viên dùng PsExec/SMB hợp lệ với kẻ tấn công **Lateral Movement (`T1021.002`)** & xóa log/tắt phòng thủ (`T1562.001`) giữa tập log doanh nghiệp ồn ào. | Tinh chỉnh `configs/pirs.yml` & `configs/response_authority.yml`, thực hành chặn `AUTO_EXECUTE` và gỡ chặn `PREPARE_HITL` / `Rollback` từ cảnh báo Wazuh thật. | `docs/investigations/case_02_lateral_movement_tsro.md` |
| **Case 03** | Khóa bảo mật tài khoản AWS (IAM, MFA, Budgets \$10), đẩy Parquet lên **S3** và dùng **Amazon Athena SQL** săn tìm chuỗi chiếm quyền `Root/IAM` (`T1098`) ➔ lộ S3 (`T1530`). | Vận hành `athena.rs` Hive Partitioning + CloudTrail Sigma Rules trên AWS thật (< \$5/tháng). | `docs/investigations/case_03_aws_cloudtrail_athena_hunt.md` |
