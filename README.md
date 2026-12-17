# Eldreda v3.0 — Enterprise SOC Investigation Lab & Pure Rust TSRO SOAR Sidecar

**Enterprise Security Operations Center (SOC) Lab & Autonomous Triage/SOAR Sidecar** combining **Wazuh SIEM/XDR**, a **Pure Rust v3.0 Engine** (`eldreda/`), **Sigma Detection-as-Code**, **Local Privacy-Preserving SLM (`Qwen2.5-3B` + Hybrid RAG)**, **TSRO Bounded Authority + HITL Auto-Rollback**, and a **Serverless AWS S3 + Glue + Amazon Athena Parquet Lakehouse** — empirically validated on **`splunk/attack_data`** and **`1,939,207` real AWS CloudTrail logs (`flaws.cloud`)**.

[![Rust Tests](https://img.shields.io/badge/Cargo%20Tests-75%2F75%20PASS-brightgreen)](#4-l%E1%BB%87nh-ch%E1%BA%A1y-ki%E1%BB%83m-th%E1%BB%AD--kh%E1%BB%9Fi-%C4%91%E1%BB%99ng-nhanh)
[![Sigma Rules](https://img.shields.io/badge/Sigma%20YAML-13%20Rules-blue)](data/knowledge/sigma_rules)
[![Real-World Logs](https://img.shields.io/badge/Real%20CloudTrail-1.94M%20Events-orange)](docs/reports/real_world_validation_benchmark.md)
[![AWS FinOps](https://img.shields.io/badge/AWS%20Lakehouse-Parquet%20Zstd%20%3C%240.01-lightgrey)](docs/architecture/stage3_aws_cloud_architecture.md)

---

## Executive Summary (For Recruiters & Technical Reviewers)

Instead of reinventing a SIEM, this project mirrors a real **SOC Analyst L2 / Detection Engineer / SecOps** architecture:

* **Wazuh SIEM/XDR + Custom Detection Rules (`100601–100608`):** Central log collection, multi-stage incident hunting (Web RCE ➔ LSASS Dump ➔ Lateral Movement ➔ Cloud IAM/EC2 Breach), and **0 False Positives** against approved change windows (`CHG-2026-884`, `CHG-2026-910`).
* **Eldreda Pure Rust v3.0 Sidecar (`14.49 MB` single binary, `75/75 cargo test`):**
  * **High-Throughput Triage & Dedup:** `1,897,857 EPS` (`P50 = 0.40 us`) in-memory benchmark, and **`42,218 – 46,973 EPS`** end-to-end streaming directly from `.tar` ➔ `.json.gz` ➔ **Zstd Apache Parquet** across **1.94M real CloudTrail events** (`84.96%` `DashMap` deduplication).
  * **Operationalized PIR-as-Code & TSRO Bounded Authority:** Lock-free `ArcSwap` YAML policy hot-reload (`configs/pirs.yml`, `configs/response_authority.yml`) enforcing `RECOMMEND` ➔ `PREPARE_HITL` ➔ `AUTO_EXECUTE` (`<= 24h` TTL) with live **HITL Auto-Rollback** (`POST /api/v1/hitl/override`) on Nginx WAF.
  * **Privacy-Preserving Local AI (`OWASP LLM01/06/08`):** Quantized `Qwen2.5-3B` + Hybrid RAG (`2.90 GB / 4 GB VRAM`, `F1 100% / FNR 0%` on closed eval, `0%` Prompt Injection bypass via deterministic harness overrides).
* **Real-World Detection Validation & Tuning (`Case 04`):**
  * **`splunk/attack_data` (Endpoint Recall):** Tuned behavioral `CommandLine` rules raising recall by **`+342.8%` (`7 ➔ 31` hits, `0 FP`)** against `createdump.exe`, renamed `notregsvr32.exe` masquerading, AsyncRAT `schtasks`/`wmic`, and `reg.exe` ETW Defender tampering.
  * **`flaws.cloud` (`1.94M` AWS Logs):** Suppressed **`98.88%` of alert storms (`41,605 ➔ 465` matches)** via `errorCode` and read-only Root filtering, and hunted **IMDSv1 SSRF (`651` distinct IPs on 1 EC2 instance role)** + **`559` EBS Snapshot clones** in **Amazon Athena (`< 1s`, `55.48 MB` scanned)**.

> **Full Project Index / Bản đồ Điều hướng:** **[docs/00_INDEX.md](docs/00_INDEX.md)**
> * **Closed-Loop Architecture:** [docs/architecture/eldreda_v3_closed_loop_overview.md](docs/architecture/eldreda_v3_closed_loop_overview.md)
> * **Real-World Validation (`1.94M` logs):** [docs/reports/real_world_validation_benchmark.md](docs/reports/real_world_validation_benchmark.md)
> * **SOC Case Investigation Reports (`Case 01–04`):** [docs/investigations/README.md](docs/investigations/README.md)

---

## 1. Hồ Sơ Điều Tra & Thực Nghiệm Đã Hoàn Thành (4/4 Cases)

| Case | Trọng tâm Điều tra & Detection Engineering | Kết quả Đã Kiểm Chứng | Hồ sơ Chi tiết |
| :--- | :--- | :--- | :--- |
| **Case 01** | **Web Exploit (`T1190`) ➔ `comsvcs.dll #24` LSASS (`T1003.001`) ➔ Squiblydoo (`T1218.010`) ➔ `DB-PAYMENT-01` (`T1021.002`)** | Wazuh Rules `100601–100603` + Sigma YAML + `PIR-005` (`0 FP`). | [case_01_web_to_lsass_chain.md](docs/investigations/case_01_web_to_lsass_chain.md) |
| **Case 02** | **Night-Shift Lateral Movement (`adm_tuan`), Defender Disable (`T1685`, formerly `T1562.001`), `ntdsutil` (`T1003.003`), Event Log Clear (`1102`) & Live TSRO HITL Rollback** | Wazuh Rules `100604–100608` + live Nginx `waf_blocklist.conf` rollback (`CHG-2026-884`). | [case_02_lateral_movement_tsro.md](docs/investigations/case_02_lateral_movement_tsro.md) |
| **Case 03** | **Hybrid AWS Cloud Breach (`svc-ci-deployer` ➔ `AdministratorAccess` ➔ eKYC Data ➔ `us-east-1` GPU `T1496`)** | `3` Cloud Sigma Rules + `PIR-002`, `6/6 CRITICAL` trên Amazon Athena (`0.14 KB / 406 ms`, `0 FP` trước `CHG-2026-910`). | [case_03_aws_cloudtrail_athena_hunt.md](docs/investigations/case_03_aws_cloudtrail_athena_hunt.md) |
| **Case 04** | **Kiểm chứng Dữ liệu Thật Kép: `splunk/attack_data` + `flaws.cloud` (`1,939,207` sự kiện thật)** | **`7 ➔ 31` hits (`+342.8%` Recall)**; **`41,605 ➔ 465` (`-98.88%` nhiễu)**; `42k–47k EPS`, săn `IMDSv1` SSRF trên Athena. | [real_world_validation_benchmark.md](docs/reports/real_world_validation_benchmark.md) |

---

## 2. Chỉ Số Kỹ Thuật Đã Kiểm Chứng

| Hạng mục | Kết quả Thực tế | Chi tiết |
| :--- | :---: | :--- |
| **Pure Rust v3.0 Sidecar Binary** | **`14.49 MB`** (`75/75 cargo test PASS`) | `0` compiler warnings; nhúng sẵn Axum, `ArcSwap`, `RegexSet` Sigma, SQLite WAL, Arrow Parquet Zstd, streaming `.tar/.json.gz`. |
| **Thông lượng Tier 0 (In-Memory)** | **`1,897,857 EPS` (`P50 = 0.40 us`)** | Nhanh gấp ~150 lần P50 bản mẫu Python; giảm `99.97%` cảnh báo trùng trong bão 50.000 sự kiện. |
| **Streaming `flaws.cloud` (`1.94M` events)** | **`42,218 – 46,973 EPS`** (`84.96%` Dedup) | Giải nén streaming `.tar` ➔ `.json.gz`, đánh giá 13 Sigma + PIR, nén còn `50.71 MB` Parquet Zstd trong `41.28s–45.93s`. |
| **Local SLM Accuracy & GPU Budget** | **`F1 100% / FNR 0%` (`2.90 GB VRAM`)** | Chạy `qwen2.5:3b` (`Q4_K_M`, GBNF JSON 100%) trên RTX 3050 Laptop 4GB VRAM, tiết kiệm `81%` lượt gọi GPU. |
| **Detection-as-Code & Hot-Reload** | **13 Sigma YAML + 3 `ArcSwap` Policies** | Cập nhật luật Sigma và chính sách `tier0_policies.yml`, `pirs.yml`, `response_authority.yml` không cần restart. |

---

## 3. Cấu Trúc Thư Mục (Single-Engine Repository Layout)

```text
eldreda-soc-detection-soar/
├── STATUS.md                     # Tiến độ tổng thể & trạng thái Case 01–04
├── compose.case01.yaml           # Stack Wazuh Manager tinh gọn + Eldreda Sidecar
├── compose.purple.yaml           # Chiến trường Purple Team 8 containers (Juice Shop, WAF, Cowrie, Eldreda, Grafana)
├── eldreda/                      # Lõi duy nhất Eldreda Pure Rust v3.0 Sidecar (Cargo.toml + src/*.rs, 75/75 tests)
├── configs/                      # tier0_policies.yml, pirs.yml, response_authority.yml, Wazuh XML, WAF, Grafana
├── data/knowledge/               # 13 Sigma YAML rules, Playbooks, MITRE ATT&CK JSON
├── scripts/                      # Shipper, replay Case 01–02, fetch_splunk_attack_data.py, fetch_flaws_cloudtrail.ps1
├── docs/
│   ├── 00_INDEX.md               # Bản đồ điều hướng tổng toàn dự án
│   ├── investigations/           # Hồ sơ điều tra các Ca trực SOC thực chiến (Case 01–03)
│   ├── architecture/             # Sơ đồ kiến trúc Wazuh + Eldreda Sidecar + AWS Cloud FinOps
│   ├── reports/                  # Báo cáo kiểm chứng dữ liệu thật (1.94M), Python vs Rust & Incident Reports
│   └── research/notes/           # Tóm tắt nghiên cứu ngành AI SOC & CTI 2026 (SACR & Forrester)
└── archive/
    └── python_v2/                # Lưu trữ nguyên vẹn bản mẫu Python v2.0 lịch sử (56/56 pytest)
```

---

## 4. Lệnh Chạy Kiểm Thử & Khởi Động Nhanh

```powershell
# 1. Chạy toàn bộ 67 bài kiểm thử tự động của Eldreda Rust v3.0 Sidecar
cargo test --manifest-path eldreda/Cargo.toml --offline --lib

# 2. Chạy đo hiệu năng 50.000 sự kiện OCSF đa nguồn
cargo run --manifest-path eldreda/Cargo.toml --release -- bench 50000

# 3. Đánh giá bộ luật Sigma trên tập dữ liệu OCSF (VD: Splunk attack_data)
cargo run --manifest-path eldreda/Cargo.toml --release -- evaluate-ocsf data/real_datasets/splunk_attack_data/splunk_ocsf.jsonl

# 4. Streaming .tar/.json.gz triệu dòng -> Apache Parquet Zstd + sinh Amazon Athena DDL
cargo run --manifest-path eldreda/Cargo.toml --release -- ingest-cloudtrail-archive data/real_datasets/flaws_cloud/flaws_cloudtrail_logs.tar data/real_datasets/flaws_lakehouse_out eldreda-soc-lakehouse-demo

# 5. Khởi chạy Eldreda Sidecar HTTP Server ở cổng 8002
cargo run --manifest-path eldreda/Cargo.toml --release -- serve 8002
```
