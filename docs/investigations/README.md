# HỒ SƠ ĐIỀU TRA SỰ CỐ & THREAT HUNTING (`docs/investigations/`)

Nơi lưu trữ các **Báo cáo Điều tra Ca Trực Thực Chiến (Case Investigation Reports)** được thực hiện trên **Wazuh SIEM**, **Amazon Athena** và **Eldreda Rust Sidecar**.

Mỗi hồ sơ trình bày đầy đủ quá trình đọc log thô, dựng lại **Attack Timeline (UTC)**, ánh xạ **MITRE ATT&CK Kill Chain**, viết **Custom Wazuh / Sigma Rules** đảm bảo `0 False Positive` trước Change Requests, và kiểm chứng phản ứng **TSRO Bounded Authority**.

## Danh Sách Hồ Sơ Đã Hoàn Thành
* [case_01_web_to_lsass_chain.md](case_01_web_to_lsass_chain.md) — Web Exploit (`T1190`) ➔ `comsvcs.dll #24` LSASS (`T1003.001`) ➔ Squiblydoo (`T1218.010`) ➔ `DB-PAYMENT-01`
* [case_02_lateral_movement_tsro.md](case_02_lateral_movement_tsro.md) — Night-Shift Lateral Movement (`adm_tuan`), Defender Disable, `ntdsutil` (`T1003.003`), Event Log Clear (`1102`) & Live TSRO HITL Rollback
* [case_03_aws_cloudtrail_athena_hunt.md](case_03_aws_cloudtrail_athena_hunt.md) — Hybrid AWS Cloud Breach (`svc-ci-deployer` ➔ `AdministratorAccess` ➔ eKYC Data ➔ `us-east-1` GPU `T1496`)
* [real_world_validation_benchmark.md](../reports/real_world_validation_benchmark.md) — Kiểm chứng dữ liệu thật trên `splunk/attack_data` & `flaws.cloud` (`1,94M` events)

## Chuẩn Lập Hồ Sơ
* Tham khảo mẫu chuẩn tại [TEMPLATE_CASE_REPORT.md](TEMPLATE_CASE_REPORT.md) và cập nhật đường dẫn vào [00_INDEX.md](../00_INDEX.md).
