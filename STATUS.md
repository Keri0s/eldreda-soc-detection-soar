# TRẠNG THÁI DỰ ÁN: Enterprise SOC (Wazuh SIEM + Eldreda v3.0 Sidecar + Hybrid AWS)

**Thời điểm cập nhật:** 2026-12-18  
**Định vị kiến trúc:** **Wazuh SIEM/XDR** (Trung tâm Điều tra & Threat Hunting) + **Eldreda Pure Rust v3.0 Sidecar** (Sigma + PIR-as-Code, TSRO Bounded Authority & HITL Rollback; AI Triage bằng LLM là prototype, **chưa nối vào pipeline chạy thật**) + **AWS S3/Athena Lakehouse**  
**Kiểm thử tự động (CI mỗi lần push):** **99 Rust `cargo test`** + **29 Python `pytest`** (shipper, Wazuh bridge, script dataset), `rustfmt`, `clippy -D warnings`, `sigma check` | Bản lịch sử Python v2.0 (`56/56 pytest`) lưu tại [`archive/python_v2/`](archive/python_v2/README.md)  
**Tài liệu cốt lõi:** [00_INDEX.md](docs/00_INDEX.md) | [Sơ đồ Kiến trúc Toàn cảnh](docs/architecture/eldreda_v3_closed_loop_overview.md) | [Kho Hồ sơ Điều tra (`investigations/`)](docs/investigations/README.md)

---

## 1. CÁC NỀN TẢNG KỸ THUẬT ĐÃ HOÀN THÀNH (100% XANH)

| Hạng mục | Thành quả Đã Kiểm Chứng | Vị trí Lưu trữ | Trạng thái |
| :--- | :--- | :--- | :---: |
| **Bản mẫu Python v2.0 (Lịch sử)** | Kiểm chứng `qwen2.5:3b` trên RTX 3050 (`2.90 GB VRAM`, `F1 100% / FNR 0%`), `56/56 pytest PASS`. | [`archive/python_v2/`](archive/python_v2/README.md) | ✅ ĐÃ LƯU TRỮ |
| **Lõi Eldreda Pure Rust v3.0 Sidecar** | `13` Sigma YAML, Streaming `.tar/.json.gz` CloudTrail (`42k–47k EPS` trên 1,94M sự kiện thật), Correlator 5 phút, SQLite WAL, Arrow Parquet Zstd, Athena Hive DDL. Fast-path trong bộ nhớ ~`1,9M EPS` (bão 50.000 sự kiện tổng hợp, chủ yếu đo dedup). | [`eldreda/`](eldreda/) | ✅ 99/99 PASS |
| **Purple Team Range & Live SOAR** | 8 container Docker (`Juice Shop`, `Nginx WAF`, `Cowrie`, `Eldreda`, `Prometheus/Grafana`), chặn sống `403 Forbidden`. | [`compose.purple.yaml`](compose.purple.yaml), [`stage2_incident_report.md`](docs/reports/stage2_incident_report.md) | ✅ HOÀN THÀNH |
| **Closed-Loop 2026 (PIR + TSRO)** | `PIR-as-Code` (`configs/pirs.yml`) + `TSRO Bounded Authority` (`configs/response_authority.yml`) + `POST /api/v1/hitl/override` Auto-Rollback. | [`configs/pirs.yml`](configs/pirs.yml), [`configs/response_authority.yml`](configs/response_authority.yml) | ✅ HOÀN THÀNH |

---

## 1b. HARDENING SAU SECURITY REVIEW (2026-12-17 → 2026-12-18)

| Hạng mục | Thay đổi | Kiểm chứng |
| :--- | :--- | :--- |
| **Xác thực API** | Token admin + **token riêng cho từng sensor** (`waf_shipper`, `cowrie_shipper`, `wazuh_bridge`); mỗi sensor chỉ được gửi loại payload của nó; nguồn zero-FP và quyền AUTO_EXECUTE theo danh tính token. | Test 403 khi gửi sai loại payload; Cowrie chuyển tiếp qua Wazuh chỉ ra `PREPARE_HITL`. |
| **HITL Rollback** | Khóa bao trọn kiểm tra + gỡ chặn; ghi file WAF trước, audit sau; audit lỗi thì khôi phục lệnh chặn; file blocklist ghi nguyên tử (temp + rename). | Test chặn mới cùng IP, ghi WAF lỗi, ghi audit lỗi. |
| **Giới hạn tài nguyên** | Body 2 MiB, gzip 16 MiB, 5.000 sự kiện/batch; queue, dedup, correlator có trần bộ nhớ; worker nền xả queue và dọn block hết TTL. | Test gzip bomb, batch quá lớn, timestamp tương lai. |
| **Lab Docker** | Mạng `dmz_net` (internal) / `app_net` (internal) / `ingress_net` / `soc_net`; image chạy UID 10001, build `--locked`; secrets trong `.env`. | [`lab_rerun_checklist_2026-12-17.md`](docs/reports/lab_rerun_checklist_2026-12-17.md) |

Đã sửa thêm: địa chỉ IPv4-mapped IPv6 (`::ffff:a.b.c.d`) được đổi về IPv4 trước mọi bước kiểm tra protected CIDR / loopback / máy quét. Còn mở: container Nginx vẫn đọc được toàn bộ `./data`; token WAF/Cowrie bị lộ vẫn tự chặn được IP public trong TTL. Chi tiết: [threat model](docs/security/threat-model.md).

---

## 2. HỒ SƠ ĐIỀU TRA & KIỂM CHỨNG THỰC NGHIỆM (4/4 HOÀN THÀNH)

| Ca trực | Mục tiêu Điều tra & Kỹ thuật | Hồ sơ Đầu ra | Trạng thái |
| :--- | :--- | :--- | :---: |
| **Case 01** | Dựng **Wazuh SIEM** tinh gọn + Nối Webhook sang **Eldreda Sidecar** + Điều tra chuỗi tấn công **Web Exploit (`T1190`) ➔ Webshell (`T1505.003`) ➔ `comsvcs.dll #24` LSASS Dump (`T1003.001`) ➔ `schtasks`/Squiblydoo (`T1053.005`/`T1218.010`) ➔ Lateral Movement `DB-PAYMENT-01` (`T1021.002`)**. | [`case_01_web_to_lsass_chain.md`](docs/investigations/case_01_web_to_lsass_chain.md) | ✅ HOÀN THÀNH |
| **Case 02** | Thực chiến **TSRO Bounded Authority & HITL Auto-Rollback** sống từ Cowrie Webhook + Điều tra chuỗi **Lateral Movement (`T1021.002`), Remote Service (`T1569.002`), Defender Tampering (`T1685`, trước đây `T1562.001`), NTDS Dump (`T1003.003`) & Event Log Clear (`T1685.005`, trước đây `T1070.001`)**. | [`case_02_lateral_movement_tsro.md`](docs/investigations/case_02_lateral_movement_tsro.md) | ✅ HOÀN THÀNH |
| **Case 03** | Bảo mật AWS (Root MFA/IAM/Budgets \$10), đẩy Parquet Zstd lên **S3** & dùng **Amazon Athena SQL** điều tra chuỗi **Cloud Breach đa bước** + viết Cloud Sigma Rules (`0 FP`). | [`case_03_aws_cloudtrail_athena_hunt.md`](docs/investigations/case_03_aws_cloudtrail_athena_hunt.md) | ✅ HOÀN THÀNH |
| **Case 04 (Real Data)** | Kiểm chứng thực nghiệm kép trên dữ liệu thật: **Vòng 4A (`Splunk attack_data`)** nâng Recall `+342,8%` (`7 ➔ 31`, `0 FP`) + **Vòng 4B (`flaws.cloud` 1,94M events)** giảm `-98,88%` nhiễu (`41.605 ➔ 465`), `42k–47k EPS`, săn `IMDSv1` SSRF trên Athena. | [`real_world_validation_benchmark.md`](docs/reports/real_world_validation_benchmark.md) | ✅ HOÀN THÀNH |
