# WORKFLOW NÂNG CẤP v2.5-A: DETECTION-AS-CODE 100% & REAL SURICATA 7 PCAP TELEMETRY

**Phiên bản:** v2.5-A (Hướng A — Kế hoạch Thực chiến Chờ Phê duyệt)  
**Tài liệu nền tảng:** [README.md](../../README.md) | [enterprise_soc_architecture.md](enterprise_soc_architecture.md) | [STATUS.md](../../STATUS.md)  
**Môi trường:** 100% Cục bộ trên Laptop (Windows, Docker Desktop, Python 3.13, GPU RTX 3050 4GB VRAM, Ổ `D:`)  
**Khung chuẩn đối chiếu:** SANS PICERL (Pha 1 Preparation & Pha 2 Identification) | Pyramid of Pain (Network Artifacts & TTPs) | Cyber Kill Chain

---

## 1. TỔNG QUAN & MỤC TIÊU NÂNG CẤP v2.5-A

Ở phiên bản **v2.0**, **Eldreda** đã chứng minh hiệu quả của kiến trúc Neuro-Symbolic Hybrid (`100% F1`, `0% FNR` trên bộ 100 cảnh báo mẫu). Tuy nhiên, để đứng vững trước sự soi xét của các Senior Detection Engineer và tách biệt hoàn toàn khỏi 95% dự án demo thông thường, **v2.5-A** giải quyết triệt để **2 khoảng trống lớn nhất còn lại**:

1. **Chuyển từ Hardcode sang Detection-as-Code 100%:**
   * Gỡ bỏ hoàn toàn các chuỗi và IP cấu hình cứng trong Python (`AUTHORIZED_SCANNERS = {"192.168.1.50"}`, `"access denied"`, `"nginx"` trong [`src/two_tier_triage.py`](../../archive/python_v2/src/two_tier_triage.py)).
   * Đưa toàn bộ luật vận hành Tier 0 ra **`configs/tier0_policies.yml`**, được bảo vệ bởi **Pydantic Validation** và cơ chế **Atomic Hot-Reload (Last Known Good Config)** qua REST API — sửa luật không cần sửa code Python hay khởi động lại container.
   * Kích hoạt **`SigmaMatcherEngine`** chạy trực tiếp các file YAML trong `data/knowledge/sigma_rules/*.yml` lên `SuricataEvent`, tự động gắn thẻ kỹ thuật MITRE ATT&CK và Playbook ID trước khi gọi `Qwen2.5-3B`.

2. **Chuyển từ Dữ liệu Mô phỏng sang Telemetry Suricata 7 (`ET Open`) Sinh từ PCAP Thật:**
   * Thêm container **`jasonish/suricata:7.0`** (chạy theo Docker Compose profile `pcap`) kết hợp bộ luật miễn phí **Emerging Threats (`ET Open`)** lưu trên ổ `D:`.
   * Đọc trực tiếp các file **`.pcap` tấn công công khai thực tế** để sinh file `eve.json` thật 100% (trộn lẫn `flow`, `dns`, `tls`, `stats`, `alert`, gói `ICMP`, `payload_printable`).
   * Đẩy toàn bộ `eve.json` thật qua **Fluent Bit ➔ FastAPI ➔ Deduplicator ➔ PriorityQueue ➔ Two-Tier SLM ➔ SQLite/Parquet ➔ DuckDB**, xuất báo cáo thực nghiệm tại `docs/pcap_evaluation_report.md`.

---

## 2. SƠ ĐỒ WORKFLOW END-TO-END v2.5-A

```mermaid
flowchart TD
    subgraph ControlPlane["Luồng 1: Detection-as-Code Control Plane"]
        CP_YAML["configs/tier0_policies.yml"] --> CP_Val["Pydantic Tier0PolicyConfig Validator"]
        CP_Val --> CP_Reload["Atomic Hot-Reload - Last Known Good Fallback"]
        CP_SigmaFiles["data/knowledge/sigma_rules/*.yml"] --> CP_Matcher["Sigma Rule Matcher Engine"]
    end

    subgraph DataPlane["Luồng 2: Real PCAP Telemetry Data Plane"]
        DP_PCAP["Public Attack PCAPs on Drive D"] --> DP_Suricata["Docker Suricata 7.0 + ET Open Rules"]
        DP_Suricata --> DP_EVE["Real eve.json - alert, flow, dns, tls, stats"]
        DP_EVE --> DP_FB["Fluent Bit - grep ^alert$, Disk Buffer, Gzip"]
        DP_FB --> DP_Ingest["FastAPI /ingest + Dedup + PriorityQueue"]
    end

    CP_Reload --> Engine["TwoTierTriageEngine - Tier 0 Policy + Tier 1 Sigma Context + Hybrid RAG + Qwen2.5-3B"]
    CP_Matcher --> Engine
    DP_Ingest --> Engine
    Engine --> Store["Hot SQLite HITL + Cold Parquet Zstd + DuckDB + Grafana"]
```

---

## 3. SƠ ĐỒ CƠ CHẾ ATOMIC HOT-RELOAD POLICY AN TOÀN

```mermaid
sequenceDiagram
    autonumber
    participant Analyst as SOC Analyst
    participant File as configs/tier0_policies.yml
    participant API as FastAPI /api/v1/policies/reload
    participant Loader as PolicyLoader + Pydantic
    participant Engine as TwoTierTriageEngine (Running)

    Analyst->>File: Sửa danh sách Scanner IP hoặc WAF rules
    Analyst->>API: Gửi POST /api/v1/policies/reload
    API->>Loader: Đọc YAML và chạy Tier0PolicyConfig.model_validate()
    alt YAML hợp lệ và IP/Status qua kiểm duyệt an toàn
        Loader->>Engine: Atomic Swap sang PolicyConfig mới (0 downtime)
        API-->>Analyst: Trả về 200 OK kèm hash/phiên bản policy mới
    else Lỗi cú pháp YAML hoặc chứa IP wildcard nguy hiểm 0.0.0.0/0
        Loader-->>Engine: Giữ nguyên Last Known Good Policy đang chạy
        API-->>Analyst: Trả về 422 Unprocessable Entity + chi tiết lỗi validation
    end
```

---

## 4. LỘ TRÌNH CHI TIẾT 4 BÀI HANDS-ON LABS (~15 PHÚT / BÀI)

Tuân thủ nguyên tắc **Mentor Code of Conduct**: đi từng bài lab ngắn, có unit test nghiệm thu riêng trước khi chuyển bước tiếp theo.

### 🧪 Lab A.1 — Detection-as-Code Tier 0 Policy & Atomic Hot-Reload
* **Mục tiêu:** Chấm dứt việc hardcode IP/WAF signature trong code Python; quản lý tập trung qua YAML với cơ chế chống cấu hình lỗi làm sập SOC.
* **File sẽ tạo / nâng cấp:**
  * Tạo `configs/tier0_policies.yml` quản lý 4 nhóm: `authorized_scanners` (IP, label, `allowed_statuses`), `waf_block_rules` (`status`, `snippet_keywords`), `benign_404_banners` (`status`, `banner_keywords`), và `low_severity_404_threshold`.
  * Tạo `src/policy_loader.py` với schema Pydantic v2 `Tier0PolicyConfig`: kiểm tra chuẩn IPv4/IPv6 cho từng scanner, **chủ động từ chối IP/CIDR quá rộng** (như `0.0.0.0/0`, `0.0.0.0`), và hỗ trợ `reload()` nguyên tử giữ lại **Last Known Good Policy** nếu file mới bị lỗi.
  * Nâng cấp [`src/two_tier_triage.py`](../../archive/python_v2/src/two_tier_triage.py) dùng `PolicyLoader` thay cho biến cứng `AUTHORIZED_SCANNERS` & chuỗi `"access denied"`/`"nginx"`.
  * Thêm endpoint `POST /api/v1/policies/reload` và `GET /api/v1/policies` trong [`src/api_server.py`](../../archive/python_v2/src/api_server.py).
* **Kiểm chứng:** Tạo `tests/test_policy_loader.py` test 3 kịch bản: (1) load policy chuẩn thành công, (2) reload file lỗi cú pháp hoặc `0.0.0.0` bị chặn và **giữ nguyên bản tốt trước đó**, (3) toàn bộ `tests/test_two_tier_triage.py` cũ vẫn pass 100%.

### 🧪 Lab A.2 — Live Sigma Rule Matcher Engine
* **Mục tiêu:** Biến các file `.yml` trong `data/knowledge/sigma_rules/` từ "tài liệu chỉ để RAG tìm đọc" thành **động cơ phát hiện thực thi trực tiếp** trên từng `SuricataEvent`.
* **File sẽ tạo / nâng cấp:**
  * Tạo `src/sigma_matcher.py` tự động nạp toàn bộ `data/knowledge/sigma_rules/*.yml`, biên dịch các khối `selection_*` (hỗ trợ khớp chính xác và modifier `|contains`, `|contains|all`) cùng khối loại trừ `not filter_*` (kể cả `1 of selection_*`).
  * Nâng cấp [`src/two_tier_triage.py`](../../archive/python_v2/src/two_tier_triage.py) chạy `SigmaMatcherEngine.match(event)` trước bước Tier 1 ➔ bơm thẳng `Matched Sigma Rules`, `MITRE tags` và `Linked Playbook` vào ngữ cảnh Prompt cho `Qwen2.5-3B`.
* **Kiểm chứng:** Tạo `tests/test_sigma_matcher.py` kiểm chứng đúng 3 ca kinh điển:
  1. SQLi HTTP `200` từ IP ngoài ➔ khớp luật `SQL Injection`.
  2. Scanner thật `192.168.1.50` có `Nessus` ➔ bị `filter_scanner` loại trừ hợp lệ.
  3. Máy nhân viên `10.0.5.99` giả mạo `User-Agent: Nessus/10.7.1` bắn SQLi HTTP `200` ➔ **vẫn bị bắt dính**, không lọt bộ lọc!

### 🧪 Lab A.3 — Real Suricata 7 Docker (`ET Open`) & Schema Hardening
* **Mục tiêu:** Dựng động cơ Suricata IDS thật chạy offline trên file `.pcap` công khai, sinh `eve.json` thật trên ổ `D:` và cứng hóa Pydantic schema cho các biến thể log ngoài đời thực.
* **File sẽ tạo / nâng cấp:**
  * Thêm service `suricata_pcap` (`jasonish/suricata:7.0`, dùng `profiles: ["pcap"]`) vào [`compose.yaml`](../../archive/python_v2/compose.yaml), gắn các volume trên ổ `D:`:
    * `./data/pcaps:/pcaps:ro`
    * `./data/suricata_rules:/var/lib/suricata/rules`
    * `./data/suricata_out:/var/log/suricata`
  * Chạy `suricata-update` kéo bộ luật **Emerging Threats Open (`ET Open`)** miễn phí vào `./data/suricata_rules`.
  * Nâng cấp `SuricataEvent` trong [`src/models.py`](../../archive/python_v2/src/models.py) và [`src/parser.py`](../../archive/python_v2/src/parser.py):
    * Đặt `src_port: Optional[int] = None` và `dest_port: Optional[int] = None` để không crash khi gặp gói **ICMP / ARP** vốn không có port TCP/UDP.
    * Bổ sung trường `payload_printable: Optional[str] = None` (trường chứa nội dung gói tin thật mà Suricata 7 xuất ra khi không có `response_snippet` tùy biến).
    * Đồng bộ cập nhật [`src/deduplicator.py`](../../archive/python_v2/src/deduplicator.py) xử lý an toàn khi `dest_port` là `None`.
  * Tải 1–2 file `.pcap` tấn công công khai nhẹ (từ Malware-Traffic-Analysis hoặc Wireshark/CIC-IDS WebAttack sample) vào `data/pcaps/` và chạy `suricata -r` tạo `data/suricata_out/eve.json`.
* **Kiểm chứng:** Tạo `tests/test_suricata_real_schema.py` test parse sự kiện thật Suricata 7 (có HTTP + `payload_printable`, có gói ICMP thiếu port) đảm bảo **0% crash validation**.

### 🧪 Lab A.4 — End-to-End Real PCAP Replay & Báo cáo Khoa học DuckDB
* **Mục tiêu:** Cho toàn bộ pipeline **Eldreda v2.5-A** nuốt trọn file `eve.json` thật từ Suricata 7, đo lường thực tế trên RTX 3050 và xuất báo cáo khoa học.
* **Hành động thực hành:**
  * Cấu hình Fluent Bit đọc `data/suricata_out/eve.json` thật ➔ quan sát tận mắt `[FILTER] grep ^alert$` lọc bỏ ~80–90% dòng nhiễu `flow`/`dns`/`tls`/`stats` ngay tại Edge trước khi nén Gzip đẩy sang FastAPI.
  * Chạy toàn bộ pipeline qua Deduplicator ➔ PriorityQueue ➔ Tier 0 Policy YAML + Sigma Matcher + Hybrid RAG + Qwen2.5-3B (RTX 3050) ➔ SQLite Audit & Parquet Archive.
  * Viết script đánh giá chạy **DuckDB SQL** trực tiếp trên Parquet/JSON thật sinh báo cáo **`docs/pcap_evaluation_report.md`** gồm: Tổng dòng raw trong `eve.json` thật vs số `alert` lọc ra, Tỷ lệ giảm tải Dedup, Tỷ lệ Tier 0 vs Tier 1, Top Suricata Signatures & MITRE Techniques phát hiện được, Latency và Peak VRAM.
  * Cập nhật điểm nhấn `v2.5-A` vào [`README.md`](../../README.md) và push hoàn chỉnh lên GitHub repo.

---

## 5. 4 CẠM BẪY THỰC TẾ (PRODUCTION PITFALLS) CẦN TRÁNH TRONG v2.5-A

| Cạm bẫy Thực tế | Điều gì xảy ra nếu chủ quan? | Cách Eldreda v2.5-A xử lý triệt để |
| :--- | :--- | :--- |
| **1. Gói tin ICMP / Non-TCP-UDP không có Port** | `SuricataEvent` hiện tại ép `src_port: int` và `dest_port: int` bắt buộc ➔ crash ngay khi Suricata thật bắn alert ICMP Ping/Scan. | Đổi sang `Optional[int] = None` trong `models.py` và dùng `event.dest_port or 0` trong `deduplicator.py` & `two_tier_triage.py`. |
| **2. Suricata 7 không có sẵn `http.response_snippet`** | Mẫu giả lập có `http.response_snippet`, còn Suricata 7 thật ghi payload gói tin ở `payload_printable` (cùng `http.status`, `http.length`). | Mở rộng `SuricataEvent` hỗ trợ cả `payload_printable` và cập nhật `TwoTierTriageEngine` lấy ngữ cảnh từ cả hai nguồn. |
| **3. Lỗi cấu hình Policy YAML gây "mù SOC"** | Analyst lỡ tay gõ sai indent YAML hoặc thêm `0.0.0.0/0` vào `authorized_scanners` ➔ API chết hoặc bỏ lọt 100% tấn công. | Pydantic validator cấm wildcard/broad CIDR; cơ chế **Last Known Good** giữ nguyên policy đang chạy và trả mã `422` khi reload lỗi. |
| **4. Quên mount thư mục Rules & PCAP ra ổ `D:`** | Chạy `suricata-update` bên trong container không mount volume sẽ phình ổ `C:` và mất sạch luật khi `--rm`. | Mount cứng `./data/suricata_rules:/var/lib/suricata/rules` và `./data/pcaps:/pcaps:ro` trên ổ `D:`. |

---

## 6. TIÊU CHÍ NGHIỆM THU (DEFINITION OF DONE) & CHECKPOINT GATE v2.5-A

### 6.1. Checklist Nghiệm thu Cuối Chặng v2.5-A
* [ ] Toàn bộ **56 tests cũ + tối thiểu 10 tests mới** (`test_policy_loader`, `test_sigma_matcher`, `test_suricata_real_schema`) đạt **100% PASSED**.
* [ ] Chứng minh được **0-downtime Hot-Reload**: sửa `configs/tier0_policies.yml` ➔ gọi API reload ăn ngay; cố tình đưa YAML sai / `0.0.0.0` ➔ API trả `422`, hệ thống không gián đoạn.
* [ ] Có file `data/suricata_out/eve.json` thật do **Suricata 7 (`ET Open`)** sinh ra từ `.pcap` công khai và báo cáo **`docs/pcap_evaluation_report.md`** xuất qua **DuckDB**.

### 6.2. Checkpoint Gate v2.5-A (Sau khi hoàn tất 4 Labs)
Vẫn giữ nguyên cam kết đồng hành — kết thúc Lab A.4, bạn sẽ vượt qua **3 câu hỏi thực chiến** (phân tích 1 alert thật trích từ `eve.json` của PCAP, giải thích cơ chế Atomic Hot-Reload & Sigma Matcher, và xử lý sự cố cấu hình sai / log dị dạng) trước khi đóng gói phiên bản **v2.5-A** lên GitHub!
