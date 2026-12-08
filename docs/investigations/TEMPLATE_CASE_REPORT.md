# CASE [XX]: [Tên Chiến Dịch / Sự Cố Ngắn Gọn]

- **Ngày điều tra:** YYYY-MM-DD
- **Người phân tích:** Kerios (SOC Analyst L2 / Detection Engineer)
- **Nguồn Telemetry:** (VD: Wazuh SIEM / Windows Sysmon / Nginx WAF / AWS CloudTrail)
- **Mức độ nghiêm trọng cuối cùng:** (`P0Critical` / `P1High`)

---

## 1. Tóm Tắt Điều Hành (Executive Summary — 3 đến 5 dòng)
*(Chuyện gì đã xảy ra? Kẻ tấn công xâm nhập từ đâu, chiếm được tài sản nào, đã gây thiệt hại gì và bị chặn ở bước nào?)*

---

## 2. Dòng Thời Gian Tấn Công (Attack Timeline — UTC)

| Thời gian (UTC) | Host / Tài khoản | Hành vi Quan sát được trong Log | Kỹ thuật MITRE ATT&CK | Pha Cyber Kill Chain |
| :--- | :--- | :--- | :--- | :--- |
| `HH:MM:SS` | `...` | `...` | `Txxxx` | Initial Access / Execution / ... |

---

## 3. Bằng Chứng Log Trọng Yếu & Phân Tích Chuyên Sâu (Analyst Deep-Dive)
- **Truy vấn tìm kiếm đã dùng (Wazuh Query / Athena SQL):**
  ```text
  (Dán câu truy vấn bạn tự viết để lọc ra kẻ tấn công giữa đống nhiễu)
  ```
- **Trích đoạn trường Log quyết định (Key Artifacts — Pyramid of Pain):**
  - *Parent Process ➔ Child Process / CommandLine / EventID / UserIdentity:* ...
  - *Tại sao khẳng định đây là True Positive chứ không phải hành vi quản trị bình thường?* ...

---

## 4. Detection Engineering & Phản Ứng Qua Eldreda Sidecar
- **Luật phát hiện tự viết (Custom Wazuh Rule / Sigma YAML):** Link tới file rule và giải thích cách tránh False Positive trên tập log sạch.
- **Kết quả xử lý qua Eldreda Sidecar:**
  - **PIR-as-Code khớp:** (`PIR-xxx` ➔ nâng lên `P0/P1`)
  - **TSRO Bounded Authority:** (`RECOMMEND` / `PREPARE_HITL` / `AUTO_EXECUTE` + lý do)
  - **Kiểm chứng Rollback (nếu có):** ...

---

## 5. Bài Học Tự Đúc Kết (Active Recall — Viết bằng lời của chính bạn)
1. ...
2. ...
