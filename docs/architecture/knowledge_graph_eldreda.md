# SƠ ĐỒ GRAPH TRI THỨC & BẢN ĐỒ LÀM CHỦ HỆ THỐNG: Eldreda
## Từ Tư duy SOC Analyst (GUI) đến SecOps / Detection Engineer (Code & Kiến trúc)

**Tài liệu liên quan:** [enterprise_soc_architecture.md](enterprise_soc_architecture.md)  
**Triết lý học tập:** Làm chủ lý do tồn tại (*Why*) của từng mảnh ghép trước khi đụng vào dòng code (*How*).

---

## 1. MỤC ĐÍCH CỦA SƠ ĐỒ GRAPH TRI THỨC

* **Sơ đồ Kiến trúc ([enterprise_soc_architecture.md](enterprise_soc_architecture.md))** trả lời câu hỏi **"Dữ liệu chảy từ hộp nào sang hộp nào?"** (luồng kỹ thuật).
* **Sơ đồ Graph Tri thức (tài liệu này)** trả lời câu hỏi **"TẠI SAO thành phần đó phải tồn tại?"** và **"Nó nối thẳng với kiến thức SOC Analyst bạn đã học ở TryHackMe / IBM như thế nào?"**.

Mỗi mũi tên trong đồ thị dưới đây là một mối quan hệ nhân – quả trong an ninh mạng. Khi đi phỏng vấn, người ta không hỏi bạn thuộc lòng cú pháp thư viện; người ta hỏi bạn tại sao phải nối các mắt xích này lại với nhau.

---

## 2. SƠ ĐỒ GRAPH TRI THỨC TOÀN DỰ ÁN (5 MIỀN TRI THỨC)

```mermaid
flowchart TD
    subgraph Domain1["Miền 1: Tư duy SOC Analyst (Nền tảng sẵn có của bạn)"]
        M1_Fatigue["Alert Fatigue (70-80% False Positive)"]
        M1_PICERL["SANS PICERL (6 Pha Incident Response)"]
        M1_PoP["Pyramid of Pain (IP ở đáy - TTPs ở đỉnh)"]
        M1_HTTP["Kiểm chứng HTTP 200 vs 404/403 và Flow Bytes"]
        M1_T1070["MITRE T1070 (Kẻ tấn công xóa log cục bộ)"]
        M1_KillChain["Cyber Kill Chain (Recon vs Exploit vs Lateral)"]
    end

    subgraph Domain2["Miền 2: Kỹ thuật Dữ liệu và Lưu trữ (Data Engineering)"]
        M2_FB["Fluent Bit (Edge Disk Buffer + Nén Gzip)"]
        M2_Dedup["Sliding-Window Dedup + Async PriorityQueue"]
        M2_Storage["Hot SQLite + Cold Parquet Zstd + DuckDB"]
    end

    subgraph Domain3["Miền 3: Detection và Threat Intelligence"]
        M3_Sigma["Custom Sigma Rules + SigmaHQ (Phát hiện gì)"]
        M3_Playbook["Triage Playbooks (Điều tra ra sao)"]
        M3_RAG["Hybrid RAG (ChromaDB CPU + BM25 + RRF)"]
        M3_Kuzu["Kuzu Graph DB (Blast Radius và Lateral Movement)"]
        M3_Decay["CTI Client + IOC TTL Decay (Không tin IP 10 năm)"]
    end

    subgraph Domain4["Miền 4: Local AI và An ninh cho chính AI"]
        M4_Law["Nghị định 13, NĐ 53, GDPR (Cấm rò rỉ dữ liệu lên Cloud)"]
        M4_SLM["Local SLM Qwen2.5-3B Q4_K_M trên RTX 3050"]
        M4_Split["Tách Embedding lên CPU / Dành 3.2GB VRAM cho SLM"]
        M4_GBNF["Structured Outputs GBNF (Chống OWASP LLM02 lỗi JSON)"]
        M4_Harness["Security Harness + XML Isolation + PIIMasker (Chống LLM01 và LLM06)"]
    end

    subgraph Domain5["Miền 5: Kiểm chứng và Vận hành SOC"]
        M5_Dataset["Ground-Truth Dataset + ARTEX Machine-Speed Burst"]
        M5_Bench["Empirical Benchmark (F1, FNR, Latency P99, Peak VRAM)"]
        M5_Obs["Prometheus + Grafana (Live SOC Monitoring)"]
        M5_HITL["FastAPI /docs HITL Override (Analyst làm chủ AI)"]
    end

    M1_T1070 -->|"đòi hỏi đẩy log khỏi máy nguồn ngay"| M2_FB
    M1_Fatigue -->|"gây nghẽn GPU khi bão cảnh báo"| M2_Dedup
    M2_FB -->|"bơm batch Gzip an toàn vào"| M2_Dedup

    M4_Law -->|"cấm giữ PII vô thời hạn và cấm đẩy ra ngoài"| M2_Storage
    M4_Law -->|"bắt buộc suy luận hoàn toàn on-prem"| M4_SLM

    M1_PoP -->|"IP xoay vòng nhanh nên phải có"| M3_Decay
    M1_PoP -->|"TTPs bền vững được chuẩn hóa thành"| M3_Sigma
    M3_Sigma -->|"ánh xạ 1-1 quy trình sang"| M3_Playbook
    M3_Playbook -->|"nạp cùng MITRE ATT&CK vào"| M3_RAG
    M1_KillChain -->|"truy vết lây lan đa bước bằng"| M3_Kuzu

    M1_HTTP -->|"tạo luật lọc nhanh Tier 0 và logic cho"| M4_SLM
    M2_Dedup -->|"chuyển ca nghi ngờ qua giáp bảo vệ"| M4_Harness
    M4_Harness -->|"ngăn hacker thao túng phán quyết của"| M4_SLM
    M4_Split -->|"tránh tràn bộ nhớ CUDA OOM cho"| M4_SLM
    M4_SLM -->|"ép khuôn 100% đầu ra chuẩn Pydantic nhờ"| M4_GBNF

    M3_RAG -->|"cung cấp tri thức phát hiện và ứng cứu cho"| M4_SLM
    M3_Kuzu -->|"cung cấp bán kính thiệt hại cho"| M4_SLM
    M3_Decay -->|"cung cấp độ tin cậy IOC tươi cho"| M4_SLM

    M4_GBNF -->|"ghi phán quyết chuẩn hóa vào"| M2_Storage
    M5_Dataset -->|"đưa vào kiểm chứng thực nghiệm tại"| M5_Bench
    M4_GBNF -->|"đo Precision, Recall, F1 và FNR tại"| M5_Bench
    M2_Storage -->|"cấp telemetry trực tiếp lên"| M5_Obs
    M1_PICERL -->|"Pha 6 đúc kết và kiểm soát quyết định qua"| M5_HITL
    M5_HITL -->|"lưu nhãn sửa của Analyst vào"| M2_Storage
```

---

## 3. BẢN ĐỒ CHUYỂN ĐỔI TƯ DUY: SOC ANALYST (GUI) ➔ SECOPS ENGINEER (CODE & API)

Bảng này nối trực tiếp **những thao tác bạn đã làm quen ở SOC L1/L2** sang **chính xác module bạn sẽ xây dựng trong Eldreda**:

| Thói quen của SOC Analyst L1/L2 (Làm tay trên GUI) | Nỗi đau khi vận hành quy mô lớn | Giải pháp Tự động hóa trong Eldreda |
| :--- | :--- | :--- |
| Mở Kibana/Splunk đọc từng dòng `eve.json`, lọc bỏ alert scan 404 lặp đi lặp lại. | Hàng nghìn alert/ngày gây kiệt sức; scanner lặp lại làm ngập hàng đợi. | **Fluent Bit** (đẩy batch Gzip) ➔ **`deduplicator.py` + `queue_worker.py`** (gộp trùng lặp, đẩy P0 lên trước) ➔ **Tier 0 Fast-Path**. |
| Kiểm tra payload SQLi/LFI có đi kèm `HTTP 200` + dữ liệu trả về hay bị WAF chặn (`403`/`404`). | Xem tay từng gói HTTP stream trên Wireshark mất 10–15 phút/alert. | **`parser.py` + `triage_agent.py`** ép Local SLM đối chiếu trực tiếp `http.status`, `response_snippet`, `flow.bytes_toclient` trong < 3 giây. |
| Mở tab trình duyệt copy IP dán lên VirusTotal / AbuseIPDB để xem uy tín IP. | Chậm, vi phạm chính sách nếu lộ IP nội bộ, dễ tin nhầm IP độc hại từ nhiều năm trước. | **`cti_client.py`** gọi REST API tự động kèm **IOC TTL Decay** (gắn `historical_expired` nếu IP quá hạn 30 ngày). |
| Mở file PDF Playbook công ty & trang web MITRE ATT&CK để tìm bước điều tra tiếp theo. | Mất thời gian tra cứu, tìm sai mã `CVE`/`SID` nếu chỉ dùng AI nhớ vẹt. | **Custom Sigma Rules ➔ Playbooks** kết hợp **`hybrid_rag.py`** (ChromaDB CPU + BM25 + RRF) tìm đúng Playbook & kỹ thuật MITRE. |
| Hỏi team Hạ tầng xem Web Server `10.0.1.15` có nối thẳng vào Database quan trọng không. | Mất hàng giờ vẽ sơ đồ mạng trong đầu trong khi hacker đang di chuyển ngang. | **`topology_graph.py` (Kùzu Graph DB)** chạy Cypher query tìm chính xác Blast Radius trong mili-giây. |
| Bấm tay trên giao diện Firewall chặn IP khi xác nhận sự cố nghiêm trọng. | Phản ứng chậm (MTTR cao), dễ sai sót khi hoảng loạn. | **`soar_client.py`** sẵn sàng gửi HTTP `POST` chặn IP và kiểm chứng ngược lại danh sách rule. |
| Che tay mật khẩu, email, thẻ tín dụng trước khi xuất báo cáo cho bộ phận khác. | Nguy cơ rò rỉ dữ liệu nhạy cảm (Nghị định 13/GDPR) và bị kẻ tấn công tiêm lệnh ẩn vào AI. | **`harness.py` (`InputSanitizer` + `PIIMasker` + `OutputGuard`)** chặn Prompt Injection & che dữ liệu nhạy cảm tự động. |
| Đếm tay số ca True/False Positive cuối tháng làm báo cáo Excel cho SOC Manager. | Không đo được độ chính xác định lượng và độ trễ hệ thống. | **`audit_store.py` (SQLite HITL) + `archiver.py` (Parquet/DuckDB) + `benchmark.py` + Prometheus & Grafana**. |

---

## 4. KIẾN TRÚC ĐẾN ĐÂY ĐÃ KẾT THÚC CHƯA? (RANH GIỚI v2.0 CORE VS PRODUCTION v3.0+)

**Câu trả lời thẳng thắn: CHƯA KẾT THÚC.**

Trong kỹ thuật phần mềm và an ninh mạng, bản thiết kế v2.0 hiện tại được gọi là **Core Architecture được khoanh vùng có chủ đích (Scope-Frozen Core)**: đủ sâu để giải quyết trọn vẹn bài toán Alert Fatigue & Data Privacy trên 1 laptop RTX 3050 trong 1–2 tuần, đồng thời tránh bẫy "ôm đồm quá mức rồi bỏ dở".

Khi hệ thống này đi vào **một tập đoàn lớn (Enterprise Production v3.0+)** với hàng chục nghìn máy trạm và yêu cầu SLA 99.99%, bạn sẽ cần mở rộng thêm **5 mảnh ghép** ở vùng bên phải dưới đây:

```mermaid
flowchart LR
    subgraph Core["Vùng Core v2.0 (Scope-Frozen - Làm chủ trong 1-2 tuần trên Laptop)"]
        C1["Suricata eve.json + Alert Storm Replay"]
        C2["Fluent Bit + FastAPI + Dedup + Async PriorityQueue"]
        C3["Sigma + Playbooks + Hybrid RAG + Kuzu + IOC Decay"]
        C4["Two-Tier Triage + Qwen2.5-3B + Security Harness"]
        C5["SQLite + Parquet/DuckDB + Benchmark + Grafana/HITL"]
        C1 --> C2 --> C3 --> C4 --> C5
    end

    subgraph Prod["5 Mảnh ghép Production Enterprise v3.0+ (Mở rộng sau khi vững Core)"]
        P1["1. Multi-Source Correlation (EDR Sysmon, Wazuh, AD, DNS, CloudTrail)"]
        P2["2. HA Distributed Pipeline (Kafka/Redis Streams, DLQ, PostgreSQL/ClickHouse, vLLM)"]
        P3["3. Automated Active Learning and Model Drift Detection"]
        P4["4. Case Management and Human-on-the-Loop SOAR Approval (TheHive, Jira, Auto-Rollback)"]
        P5["5. Security of the SOC (mTLS, RBAC/SSO, WORM Audit Log)"]
    end

    C1 -.->|"Mở rộng đa nguồn Telemetry"| P1
    C2 -.->|"Scale HA và chống mất gói khi crash"| P2
    C5 -.->|"Đưa nhãn HITL vào vòng huấn luyện"| P3
    C4 -.->|"Quy trình duyệt trước khi chặn thật"| P4
    C2 -.->|"Xác thực cảm biến và chống giả mạo log"| P5
```

### Chi tiết 5 Mảnh ghép v3.0+ (Vũ khí trả lời câu *"Nếu đưa lên Production thật bạn sẽ mở rộng gì?"*):
1. **Multi-Source Correlation (Tương quan đa nguồn):** v2.0 tập trung vào Network IDS (`Suricata`). Production thật phải gộp thêm Endpoint/EDR (`Sysmon`, `Wazuh`), Identity/AD (`Windows Event 4624/4625/4768`), DNS và CloudTrail để ghép nối chuỗi tấn công từ mạng vào tới tiến trình bên trong hệ điều hành.
2. **High Availability, Distributed Queue & Dead Letter Queue (DLQ):** `asyncio.PriorityQueue` nằm trong RAM — nếu tiến trình Python crash đột ngột, các alert đang chờ trong hàng đợi sẽ mất. Production phải thay bằng **Kafka hoặc Redis Streams** (lưu bền vững trên đĩa + phân vùng đa worker) kèm **Dead Letter Queue (DLQ)** cho gói tin lỗi, chuyển `SQLite` sang **PostgreSQL / ClickHouse**, và thay Ollama đơn luồng bằng cụm **vLLM** đa GPU.
3. **Automated Active Learning & Model Drift Detection:** v2.0 mới dừng ở lưu phản hồi sửa nhãn (HITL Override) của Analyst vào SQLite. v3.0+ biến kho dữ liệu đó thành vòng lặp tự động cập nhật bộ **Dynamic Few-Shot Examples** (hoặc **LoRA Fine-tuning** định kỳ) và cảnh báo **Model Drift** khi hacker đổi kỹ thuật tấn công mới khiến F1-score sụt giảm.
4. **Case Management & Human-on-the-Loop SOAR Approval:** Không chỉ dừng ở gọi API chặn IP thử nghiệm, doanh nghiệp thật tích hợp hai chiều với **TheHive / Jira / Slack / Microsoft Teams** theo cơ chế phê duyệt 1-click (*Human-on-the-Loop*) và có **Auto-Rollback** tự gỡ lệnh chặn nếu lỡ chặn nhầm cổng thanh toán hoặc đối tác.
5. **Security of the SOC (Bảo vệ chính hạ tầng SOC):** Đặt chứng chỉ **mTLS** hai chiều giữa Fluent Bit và FastAPI (ngăn kẻ tấn công bơm log giả làm lụt hệ thống — Log Spoofing), phân quyền **RBAC/SSO** cho Analyst, và bật **WORM Storage (Write-Once-Read-Many / S3 Object Lock)** hoặc chuỗi băm kiểm toán để không ai (kể cả quản trị viên nội bộ) sửa được dấu vết audit.

---

## 5. CAM KẾT ĐỒNG HÀNH & CỔNG KIỂM ĐỊNH CUỐI MỖI GIAI ĐOẠN (CHECKPOINT GATE)

Để bảo đảm **bạn là người cầm lái thực sự** chứ không phải bị code dắt đi, chúng ta thống nhất 2 quy tắc xuyên suốt 5 giai đoạn sắp tới:

### 5.1. Trong lúc thực hành từng bài Lab
* Bất cứ lúc nào gặp một trường log lạ (ví dụ: `flow.state`, `bytes_toserver`, mã trạng thái HTTP, cấu trúc YAML Sigma, công thức RRF hay lỗi container), bạn cứ dừng lại hỏi ngay — chúng ta sẽ mổ xẻ bản chất bài toán đó trước khi bước tiếp.

### 5.2. Cổng Kiểm định Cuối Mỗi Giai đoạn (Checkpoint Gate — 3 Câu hỏi Thực chiến)
Sau khi hoàn tất mỗi giai đoạn (từ Giai đoạn 1 đến Giai đoạn 5), trước khi mở khóa giai đoạn tiếp theo, mình sẽ kiểm tra lại độ nắm vững của bạn bằng đúng **3 câu hỏi theo đúng vai trò SOC Analyst / SecOps Engineer**:

1. **Câu 1 — Thực chiến Triage Sự kiện thật (Role SOC Analyst):** Đưa ra 1 mẩu log Suricata thật hoặc chuỗi tấn công cụ thể (kèm HTTP header/flow/payload) để bạn tự đọc, xác định `TRUE_POSITIVE` / `FALSE_POSITIVE` / `BENIGN_PROBE` và chỉ ra bằng chứng then chốt.
2. **Câu 2 — Hiểu bản chất Hệ thống (System Comprehension):** Hỏi lý do thiết kế hoặc đường đi của dữ liệu trong chính các file/module bạn vừa dựng ở giai đoạn đó (không kiểm tra thuộc lòng cú pháp, chỉ kiểm tra tư duy).
3. **Câu 3 — Xử lý Sự cố & Tình huống Biên (Failure Mode / Edge-Case):** Giả lập một tình huống lỗi thực tế (ví dụ: *Fluent Bit mất kết nối 10 phút*, *IP từng độc hại 10 năm trước xuất hiện kèm HTTP 200*, *GPU tràn VRAM*, hoặc *hacker giấu câu lệnh vào `User-Agent`*) để bạn chọn hướng xử lý chuẩn xác.
