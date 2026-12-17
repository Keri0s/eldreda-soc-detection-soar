# BẢN ĐỒ ĐIỀU HƯỚNG TỔNG DỰ ÁN ELDREDA (`docs/00_INDEX.md`)

Trang mục lục duy nhất giúp điều hướng nhanh toàn bộ tài liệu kiến trúc, báo cáo kiểm chứng và hồ sơ điều tra sự cố của dự án.

---

## 1. Tài Liệu Gốc & Kho Lưu Trữ Lịch Sử
| File / Thư mục | Vai trò |
| :--- | :--- |
| [README.md](../README.md) | Tổng quan kiến trúc **Wazuh SIEM + Eldreda Rust v3.0 Sidecar** & hướng dẫn chạy nhanh |
| [STATUS.md](../STATUS.md) | Bảng tiến độ nền tảng & 4 Hồ sơ Điều tra / Thực nghiệm (Case 01–04) |
| [data/README.md](../data/README.md) | Phân biệt rõ Tri thức chuẩn (`knowledge/`) vs Dữ liệu Runtime trong `data/` |
| [archive/python_v2/README.md](../archive/python_v2/README.md) | Kho lưu trữ lịch sử bản mẫu Python v2.0 (`56/56 pytest`, `F1 100%`) |

---

## 2. Ngăn `docs/investigations/` — Hồ Sơ Điều Tra Ca Trực SOC Thực Chiến
| File | Nội dung |
| :--- | :--- |
| [case_03_aws_cloudtrail_athena_hunt.md](investigations/case_03_aws_cloudtrail_athena_hunt.md) | **Hồ sơ Case 03:** AWS CloudTrail Breach (`svc-ci-deployer` ➔ `AdministratorAccess` ➔ eKYC & GPU `us-east-1`) + Athena SQL |
| [case_02_lateral_movement_tsro.md](investigations/case_02_lateral_movement_tsro.md) | **Hồ sơ Case 02:** `adm_tuan` Lateral Movement ➔ Defender Disable ➔ `ntds.dit` & TSRO HITL Rollback |
| [case_01_web_to_lsass_chain.md](investigations/case_01_web_to_lsass_chain.md) | **Hồ sơ Case 01:** Web SSTI/XSLT RCE ➔ LSASS `comsvcs.dll #24` ➔ Squiblydoo ➔ `DB-PAYMENT-01` |
| [investigations/README.md](investigations/README.md) | Hướng dẫn cấu trúc hồ sơ điều tra chuẩn SOC L2 / Detection Engineer |
| [TEMPLATE_CASE_REPORT.md](investigations/TEMPLATE_CASE_REPORT.md) | Mẫu báo cáo chuẩn ca trực (Timeline UTC, MITRE Kill Chain, Wazuh/Athena Query, Custom Rule, Active Recall) |

---

## 3. Ngăn `docs/architecture/` — Kiến trúc & Thiết kế Hệ thống
| File | Nội dung |
| :--- | :--- |
| [eldreda_v3_closed_loop_overview.md](architecture/eldreda_v3_closed_loop_overview.md) | **Bức tranh toàn cảnh:** Wazuh SIEM + Eldreda Rust v3.0 Sidecar + Closed-Loop SOAR |
| [stage3_aws_cloud_architecture.md](architecture/stage3_aws_cloud_architecture.md) | Thiết kế Hybrid Cloud AWS FinOps (< \$5/tháng), S3/Athena & Packet Tracer |
| [stage2_purple_team_architecture.md](architecture/stage2_purple_team_architecture.md) | Kiến trúc Purple Team Docker Range (Juice Shop + Nginx WAF + Cowrie + Eldreda) |
| [eldreda_rust_architecture.md](architecture/eldreda_rust_architecture.md) | Thiết kế chi tiết lõi thuần Rust v3.0 (Single-Binary) |
| [enterprise_soc_architecture.md](architecture/enterprise_soc_architecture.md) | Kiến trúc 6 tầng nền tảng & bài toán dự toán dung lượng/băng thông |
| [knowledge_graph_eldreda.md](architecture/knowledge_graph_eldreda.md) | Đồ thị tri thức Eldreda & mối liên hệ lý thuyết SOC |
| [workflow_v25_detection_as_code_pcap.md](architecture/workflow_v25_detection_as_code_pcap.md) | Tài liệu chuyển đổi Detection-as-Code |

---

## 4. Ngăn `docs/reports/` — Báo cáo Thực nghiệm & Sự cố
| File | Nội dung |
| :--- | :--- |
| [real_world_validation_benchmark.md](reports/real_world_validation_benchmark.md) | **Báo cáo Case 04 (Dữ liệu thật):** Rule Tuning (`7 ➔ 31` Recall, `41.605 ➔ 465` giảm 98,88% nhiễu), `42k–47k EPS` & `IMDSv1` SSRF |
| [python_vs_rust_benchmark.md](reports/python_vs_rust_benchmark.md) | Đối đầu hiệu năng Python v2.0 vs Rust v3.0 (`1.89M EPS`, `P50 = 0.40 us`) |
| [stage2_incident_report.md](reports/stage2_incident_report.md) | Báo cáo sự cố 6 pha SANS PICERL từ bài tập Purple Team live |
| [benchmark_report.md](reports/benchmark_report.md) | Báo cáo benchmark SLM `qwen2.5:3b` trên RTX 3050 (`F1 100% / FNR 0%`) |
| [lab_rerun_checklist_2026-12-17.md](reports/lab_rerun_checklist_2026-12-17.md) | Checklist chạy lại lab sau đợt vá bảo mật (token API, tách mạng Docker, rollback HITL) |

---

## 5. Ngăn `docs/research/notes/` — Nghiên cứu Ngành AI SOC & CTI (2026)
| File | Nội dung |
| :--- | :--- |
| [ai_soc_technoscope_sacr_2026.md](research/notes/ai_soc_technoscope_sacr_2026.md) | Tổng hợp SACR AI SOC 2026 (TSRO Bounded Authority & Action Gap) |
| [cti_forrester_wave_2026.md](research/notes/cti_forrester_wave_2026.md) | Tổng hợp Forrester Wave ETI Q3 2026 (Operationalized PIR-as-Code) |
---
## 6. Ngăn `docs/security/` — Mô Hình Mối Đe Dọa Của Chính Hệ Thống
| File | Nội dung |
| :--- | :--- |
| [threat-model.md](security/threat-model.md) | Threat model của Eldreda v3.0 Sidecar & Enterprise Lab: principal & tài sản cần bảo vệ, 6 bề mặt tấn công (S1 HTTP API, S2 SOAR/TSRO & WAF, S3 AI Triage, S4 SIEM Bridge & Log Shipper, S5 Storage/Athena, S6 Container & Supply Chain) và các bất biến toàn cục |
