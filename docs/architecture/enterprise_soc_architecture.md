# KIẾN TRÚC KHUNG CÔNG NGHỆ ENTERPRISE: Eldreda (v2.0)
## Dự án: Local SLM-Powered Privacy-Preserving SOC Triaging Engine

**Phiên bản tài liệu:** 2.0 (Production-Aligned Local Architecture — Chờ phê duyệt)  
**Bối cảnh hạ tầng:** 100% Cục bộ trên máy cá nhân (Windows, Docker Desktop, Python 3.13, GPU NVIDIA RTX 3050 4GB VRAM, Ổ đĩa `D:`)  
**Tiêu chuẩn & Pháp lý đối chiếu:** SANS PICERL | Pyramid of Pain | Cyber Kill Chain | OWASP Top 10 for LLM | Nghị định 13/2023/NĐ-CP | Nghị định 53/2022/NĐ-CP | GDPR | PCI-DSS 4.0

---

## 1. TỔNG QUAN & ĐỊNH VỊ BÀI TOÁN TOÀN CẦU (v2.0)

### 1.1. Hai bài toán cốt lõi được giải quyết song song
1. **Alert Fatigue (Khủng hoảng Quá tải Cảnh báo):** Các trung tâm SOC doanh nghiệp tiếp nhận hàng chục nghìn cảnh báo mỗi ngày, trong đó 70–80% là False Positive hoặc quét thăm dò vô hại. Khi xảy ra "bão cảnh báo" (Alert Storm) hoặc tấn công tốc độ máy (machine-speed bursts), Analyst dễ kiệt sức và bỏ sót các cuộc tấn công chí mạng thực sự (True Positive).
2. **Data Sovereignty & Privacy (Chủ quyền Dữ liệu & Tuân thủ):** Luật bảo vệ dữ liệu cá nhân và lưu trữ dữ liệu trong nước (Nghị định 13/2023/NĐ-CP, Nghị định 53/2022/NĐ-CP, GDPR, PCI-DSS 4.0) nghiêm cấm gửi raw log (chứa IP nội bộ, URL, payload, thông tin định danh) lên các Cloud LLM bên thứ ba.

### 1.2. Định vị kiến trúc — **Eldreda v2.0**
Phiên bản 2.0 nâng cấp pipeline từ mô hình script cục bộ thành kiến trúc tiệm cận hệ thống Production doanh nghiệp:
* **Detection-First:** Xây dựng **Sigma Rules** trước, sau đó ánh xạ sang **Triage Playbooks**.
* **Enterprise Log Shipping:** Tách biệt Edge Log Shipper (**Fluent Bit**) với Central Triage Engine (**FastAPI + Async Priority Queue**).
* **Tiered Data Lifecycle:** Phân tầng lưu trữ nóng (**SQLite + Prometheus**) và lưu trữ lạnh nén cột (**Apache Parquet + Zstd**, sẵn sàng chuẩn S3 API), kèm cơ chế suy giảm độ tin cậy IOC theo thời gian (**IOC TTL Decay**).
* **Observability Chuẩn Công Nghiệp:** Giám sát thời gian thực bằng **Prometheus + Grafana**, kết hợp **FastAPI `/docs`** cho thao tác Human-in-the-Loop (HITL).

### 1.3. Ánh xạ trực tiếp sang Khung chuẩn Quốc tế
| Khung chuẩn | Phạm vi ánh xạ trong Eldreda v2.0 |
| :--- | :--- |
| **SANS PICERL** | • **Pha 1 (Preparation):** Security Harness, PII Redaction, xây dựng Custom Sigma Rules & Playbooks, nạp Hybrid RAG, Kùzu Network Topology.<br/>• **Pha 2 (Identification & Triage):** Fluent Bit Shipper, Deduplication, Priority Queue, Two-Tier Triage (Tier 0 Fast-Path + Tier 1 SLM Reasoning), CTI với IOC TTL Decay & Blast Radius.<br/>• **Pha 3 (Containment — Mở rộng):** Kích hoạt SOAR Firewall API khi Verdict là `TRUE_POSITIVE` + `CRITICAL` và qua ngưỡng xác nhận.<br/>• **Pha 6 (Lessons Learned):** Lưu Hot/Cold Storage (SQLite HITL + Parquet Archive), đo Benchmark metrics, hiển thị Grafana và đóng gói Bằng chứng số. |
| **Pyramid of Pain** | Phân định rạch ròi tuổi thọ IOC: IP ở tầng đáy chỉ có TTL ngắn (7–30 ngày, không tin nhãn IP cũ 10 năm); giá trị cốt lõi nằm ở **Network Artifacts** (URI, HTTP Status, User-Agent, Flow Bytes) và **TTPs** (Sigma Rules + MITRE ATT&CK). |
| **Cyber Kill Chain** | Phân biệt giữa pha **Reconnaissance** (thăm dò 404/403, scanner) với **Exploitation** (HTTP 200 kèm rò rỉ dữ liệu) và **Lateral Movement** (truy vấn Kùzu Graph DB). |
| **OWASP Top 10 for LLM** | • **LLM01 (Prompt Injection):** Ngăn chặn Indirect Prompt Injection giấu trong HTTP Header/URL/Payload bằng `InputSanitizer` & XML Data Isolation.<br/>• **LLM02 (Insecure Output Handling):** Ép khuôn 100% JSON Schema qua Ollama Structured Outputs (GBNF) + `OutputGuard` & `ToolGatekeeper`.<br/>• **LLM06 (Sensitive Info Disclosure):** Lọc và che (PII Redaction) thông tin nhạy cảm trước khi lưu Hot/Cold Audit Log. |

---

## 2. SƠ ĐỒ KIẾN TRÚC TỔNG THỂ 6 TẦNG (v2.0)

```mermaid
flowchart TD
    Source["Telemetry Sources - Suricata eve.json and Alert Storm Replay"] --> Edge_FB["Fluent Bit Shipper - Tail, Grep, Disk Buffer, Gzip Push"]

    Edge_FB --> T1_API

    subgraph Layer1["Tầng 1: Central Ingestion and Alert Storm Buffer"]
        T1_API["FastAPI Ingest Endpoint"] --> T1_Dedup["Sliding-Window Deduplicator"]
        T1_Dedup --> T1_Queue["Async Priority Queue - P0 P1 P2"]
    end

    T1_Queue --> T2_PII

    subgraph Layer2["Tầng 2: Security Harness and Privacy Guardrails"]
        T2_PII["PII Redaction and Masker"] --> T2_Inject["Prompt Injection Scanner - OWASP LLM01"]
        T2_Inject --> T2_XML["XML Data-Instruction Isolation"]
    end

    T2_XML --> Tier0

    subgraph Layer4["Tầng 4: Two-Tier Triage and Local SLM Inference"]
        Tier0["Tier 0: Fast Deterministic Filter"]
        Tier0 -->|"Chắc chắn vô hại (dưới 1ms)"| Tier0_Out["Fast Verdict - BENIGN_PROBE or FALSE_POSITIVE"]
        Tier0 -->|"Nghi ngờ hoặc Phức tạp"| Tier1_SLM["Tier 1: Ollama Qwen2.5-3B Q4_K_M on RTX 3050"]
        Tier1_SLM --> Tier1_Schema["Structured Outputs GBNF - Pydantic JSON"]
    end

    subgraph Layer3["Tầng 3: Detection-First Hybrid RAG and Context Enrichment"]
        T3_Sigma["Custom Sigma Rules and SigmaHQ to Triage Playbooks"]
        T3_Vec["ChromaDB Vector on CPU - bge-small or MiniLM"]
        T3_BM25["BM25 Lexical Search - CVE SID MITRE ID"]
        T3_RRF["Reciprocal Rank Fusion - RRF"]
        T3_Graph["Kuzu Graph DB - Blast Radius"]
        T3_CTI["CTI REST Client with IOC TTL Decay"]
        T3_Sigma --> T3_Vec
        T3_Sigma --> T3_BM25
        T3_Vec --> T3_RRF
        T3_BM25 --> T3_RRF
    end

    T3_RRF --> Tier1_SLM
    T3_Graph --> Tier1_SLM
    T3_CTI --> Tier1_SLM

    Tier0_Out --> T5_Hot
    Tier1_Schema --> T5_Hot

    subgraph Layer5["Tầng 5: Tiered Storage, Evaluation and HITL"]
        T5_Hot["Hot Tier: SQLite Audit and HITL Store"]
        T5_Prom["Prometheus Metrics Exporter"]
        T5_Cold["Cold Archive: Apache Parquet and Zstd on Drive D or S3-Ready"]
        T5_Bench["Empirical Benchmark Engine - F1 FNR Latency VRAM"]
        T5_Hot -->|"Batch Rollover"| T5_Cold
    end

    T5_Hot --> T6_Control
    T5_Prom --> T6_Grafana
    T5_Hot --> T6_Grafana
    T5_Bench --> T6_Grafana

    subgraph Layer6["Tầng 6: Observability and Interactive Control"]
        T6_Grafana["Grafana Live SOC and GPU Dashboard"]
        T6_Control["FastAPI Swagger UI - HITL Override and Storm Control"]
    end
```

---

## 3. SƠ ĐỒ LUỒNG XỬ LÝ ALERT STORM, FLUENT BIT & TIERED STORAGE (v2.0)

```mermaid
sequenceDiagram
    autonumber
    participant Suricata as Suricata / Alert Storm
    participant FB as Fluent Bit (Edge Buffer)
    participant Ingest as FastAPI + Dedup + PQueue (Layer 1)
    participant Tier0 as Tier 0 Filter (Layer 4)
    participant Harness as Security Harness (Layer 2)
    participant RAG as Hybrid RAG Sigma + CTI TTL + Graph (Layer 3)
    participant SLM as Ollama Qwen2.5-3B GPU (Layer 4)
    participant Storage as Hot SQLite/Prom & Cold Parquet (Layer 5)
    participant Console as Grafana & FastAPI Docs (Layer 6)

    Suricata->>FB: Ghi 500 alerts/phút ra eve.json (trộn Exploit thật và Scan lặp)
    FB->>FB: Tail log, lọc event_type=alert, nén Gzip, giữ Disk Buffer chống nghẽn
    FB->>Ingest: HTTP POST Batch nén Gzip vào FastAPI /ingest
    Ingest->>Ingest: Deduplicate 5-tuple + SID, đẩy PriorityQueue (P0 Exploit > P1 > P2)

    Ingest->>Tier0: Pop cảnh báo ưu tiên cao nhất
    alt Khớp luật Tier 0 (Scanner nội bộ đã biết và HTTP 404)
        Tier0->>Storage: Ghi Fast Verdict (dưới 1ms) vào Hot Tier, bỏ qua GPU
    else Nghi ngờ / Payload phức tạp / HTTP 200
        Tier0->>Harness: Chuyển sang luồng phân tích sâu Tier 1
        Harness->>Harness: Che PII + Quét Prompt Injection + Bọc XML cách ly
        Harness->>RAG: Truy vấn Sigma Rule + Playbook (RRF), Kuzu Graph & CTI TTL Decay
        RAG-->>Harness: Trả MITRE, Playbook, Blast Radius & Cờ trạng thái IOC (Fresh hay Expired)
        Harness->>SLM: Gửi Prompt an toàn + JSON Schema bắt buộc (GBNF)
        SLM-->>Storage: Trả TriageVerdict JSON chuẩn 100% + Latency/VRAM metrics
    end

    Storage->>Storage: Cập nhật SQLite, Prometheus Exporter & Rollover nén Parquet+Zstd (Cold)
    Storage->>Console: Grafana hiển thị biểu đồ Live SOC & GPU VRAM
    Console->>Storage: Analyst thao tác Approve / Override qua FastAPI /docs (HITL)
```

---

## 4. MA TRẬN KHUNG CÔNG NGHỆ 6 TẦNG (v2.0) & PHÂN TÍCH TRADE-OFF

| Tầng Kiến trúc | Thành phần | Công nghệ Đề xuất | Vai trò trong SOC | Lý do chọn & Trade-off (Điểm ăn tiền phỏng vấn) |
| :--- | :--- | :--- | :--- | :--- |
| **Tầng 1: Ingestion & Alert Storm Buffer** | Edge Shipper, Dedup & Queue | `Fluent Bit` (~15–20 MB RAM) + `FastAPI` + Sliding-Window Dedup + `asyncio.PriorityQueue` | Thu thập log chuẩn công nghiệp, chống mất gói bằng disk buffer, gộp trùng lặp và sắp xếp ưu tiên P0/P1/P2. | **Trade-off:** Tách rõ **Fluent Bit** làm Log Shipper nén Gzip & giữ disk buffer ở mép ngoài (xử lý log rotation bằng C siêu nhẹ) và **asyncio.PriorityQueue** ở bên trong Engine để deduplicate & xếp hàng ưu tiên không tốn RAM container Redis. Có thể thay `QueueBackend` bằng Redis Streams khi scale multi-worker. |
| **Tầng 2: Security & Privacy Harness** | Sanitizer & PII Masker | Kế thừa `src/harness.py` + `PIIMasker` (Regex/Tokenizer) + Docker Localhost Binding (`127.0.0.1`) | Chống Indirect Prompt Injection (OWASP LLM01) và che PII/mật khẩu/token trước khi lưu audit. | **Trade-off:** Dùng rule-based regex + XML Data-Instruction Separation thay vì chạy thêm 1 Guard LLM thứ 2 (vì RTX 3050 chỉ có 4GB VRAM, tránh tăng gấp đôi độ trễ và OOM). Bảo đảm 0 byte log rời khỏi localhost. |
| **Tầng 3: Detection-First Hybrid RAG** | Sigma Rules, Playbooks, Vector + Lexical + Graph + CTI | **Custom Sigma Rules + SigmaHQ ➔ Playbooks** + `ChromaDB` (CPU Embedding) + `rank-bm25` + RRF + `Kùzu` + `CTI Client (IOC TTL Decay)` | Phát hiện hành vi (Sigma), ánh xạ quy trình ứng cứu (Playbook), kiểm tra tuổi thọ IOC và đo Blast Radius. | **Trade-off:** Viết **Sigma Rules trước** để định nghĩa rõ *phát hiện gì*, rồi viết **Playbooks** định nghĩa *điều tra ra sao*. Kết hợp **BM25 + Vector (RRF)** khắc phục lỗi tìm sai mã `CVE`/`SID`/`T-code`. Bổ sung **IOC TTL Decay** tránh false positive từ IP cũ quá hạn. |
| **Tầng 4: Inference & Constrained Reasoning** | Two-Tier Triage & SLM | Tier 0 Deterministic Filter + `Ollama` (`qwen2.5:3b` `Q4_K_M`) Structured Outputs (`format` JSON Schema) | Tier 0 lọc nhanh nhiễu rõ ràng (<1ms); Tier 1 suy luận ngữ cảnh với 100% đầu ra JSON chuẩn Pydantic. | **Trade-off:** Dùng **Grammar-Constrained Decoding (Structured Outputs)** ép token theo JSON Schema, triệt tiêu 100% lỗi parse JSON thường gặp ở SLM 3B. Two-Tier giúp tiết kiệm VRAM/GPU trong bão cảnh báo. |
| **Tầng 5: Tiered Storage, Benchmark & HITL** | Hot/Cold Storage & Eval | Hot: `SQLite` + `Prometheus`<br/>Cold: `Apache Parquet + Zstd` (`DuckDB` query, S3/MinIO-ready)<br/>Eval: `src/benchmark.py` | Lưu nóng để tra cứu nhanh, nén lạnh 10:1 tiết kiệm đĩa, đo lường F1/FNR/P99/VRAM và lưu phản hồi HITL. | **Trade-off:** Dùng **SQLite** cho Hot Tier + **Parquet/Zstd** cho Cold Archive thay vì cụm Elasticsearch/Splunk ngốn hàng chục GB RAM. Lưu chuẩn Parquet cho phép truy vấn trực tiếp bằng DuckDB và đẩy thẳng lên AWS S3 / MinIO sau này mà không cần sửa schema. |
| **Tầng 6: Observability & Control** | Dashboard & HITL API | `Prometheus` + `Grafana` (Read-only Monitoring) + `FastAPI /docs` (Interactive HITL & Replay) | Theo dõi trực quan KPI SOC, tình trạng GPU RTX 3050 và cung cấp giao diện REST để Analyst duyệt/sửa nhãn. | **Trade-off:** Chọn **Prometheus + Grafana** thay cho Streamlit vì đây là chuẩn công nghiệp thực tế của SecOps/SRE. Giữ Grafana đúng vai trò giám sát chỉ đọc và tách thao tác tương tác (Approve/Override, Storm Replay) sang FastAPI `/docs`. |

---

## 5. KIẾN TRÚC VÒNG ĐỜI DỮ LIỆU, LƯU TRỮ PHÂN TẦNG & DỰ TOÁN TÀI NGUYÊN

### 5.1. Lưu log trên máy Local (Edge) hay chuyển về Central Server?
**Nguyên tắc bất biến của SOC:** **Tuyệt đối không lưu trữ log dài hạn trên chính máy sinh log (Edge / Endpoint / Sensor).**
1. **Rủi ro MITRE ATT&CK `T1070` (Indicator Removal):** Nếu kẻ tấn công chiếm được máy trạm hoặc Web Server, hành động đầu tiên của chúng là xóa hoặc sửa file log cục bộ để phi tang dấu vết.
2. **Giới hạn dung lượng & Tương quan chéo:** Máy trạm không đủ đĩa lưu log nhiều tháng, và SOC không thể phát hiện tấn công di chuyển ngang (Lateral Movement) nếu log nằm rời rạc trên từng máy.
3. **Cách triển khai trong kiến trúc:**
   * **Tại Edge Sensor:** Chỉ giữ vùng đệm vòng (Ring Buffer) tạm thời từ **24–72 giờ** thông qua **Fluent Bit Filesystem Buffer** để không mất sự kiện khi đứt mạng hoặc server bảo trì.
   * **Tại Central SOC Server:** Fluent Bit nén batch Gzip và đẩy gần thời gian thực (near real-time) về FastAPI Ingest. Trong Docker Compose cục bộ, ta tách rõ container `suricata/shipper` và container `central_soc` để mô phỏng chuẩn kiến trúc phân tách này.

### 5.2. Thời hạn lưu giữ Log (Hot / Warm / Cold Retention Policy)
Log không tồn tại mãi mãi vì 2 lý do: **chi phí lưu trữ** và **nghĩa vụ pháp lý về quyền riêng tư (Nghị định 13/2023/NĐ-CP & GDPR không cho phép giữ dữ liệu định danh vô thời hạn)**. Hệ thống áp dụng vòng đời 3 tầng:

| Tầng Lưu trữ | Thời hạn (Retention) | Mục đích & SLA Truy vấn | Công nghệ trong Dự án |
| :--- | :---: | :--- | :--- |
| **Hot Tier** | **7 – 30 ngày** | Triage thời gian thực, điều tra sự cố đang diễn ra, hiển thị biểu đồ Live Grafana (truy vấn mili-giây). | `SQLite` (Audit + HITL) & `Prometheus` TSDB |
| **Warm Tier** | **30 – 90 ngày** | Threat Hunting truy vết chuỗi tấn công ẩn nấp dài ngày (phủ trọn thời gian nằm vùng — Dwell Time của APT). | `Apache Parquet` truy vấn nhanh qua `DuckDB` |
| **Cold Archive** | **1 – 5 năm** *(tùy ngành)* | Tuân thủ kiểm toán & Pháp lý (PCI-DSS 4.0: tối thiểu 1 năm; Luật ANM / Nghị định 53: thường 12–24 tháng; Ngân hàng/Tài chính: 3–5 năm). | `Apache Parquet + Zstd` trên ổ `D:` *(hoặc MinIO / AWS S3 Glacier)* |
| **Purge / Hủy dữ liệu** | **Sau thời hạn quy định** | Tự động xóa file phân vùng theo ngày (`date=YYYY-MM-DD`) hoặc hủy khóa mã hóa (Crypto-shredding) để tuân thủ Nghị định 13 / GDPR. | Automated Lifecycle Cron Job |

### 5.3. Vòng đời IOC & Bài toán "IP độc hại từ 10 năm trước"
> *Câu hỏi kiến trúc: Nếu một IP từng bị đánh dấu nguy hiểm cách đây 10 năm xuất hiện lại hôm nay, hệ thống có kết luận ngay là độc hại không hay phải đánh giá lại từ đầu?*

**Câu trả lời dứt khoát: TUYỆT ĐỐI KHÔNG tự động kết luận nguy hiểm hay auto-block dựa trên nhãn IP từ 10 năm trước — bắt buộc phải đánh giá lại từ đầu (Fresh Re-evaluation).**

1. **Bản chất theo Kim tự tháp Nỗi đau (Pyramid of Pain):**
   * **IP Address** nằm ở gần đáy kim tự tháp — là thứ dễ thay đổi và xoay vòng nhất trên Internet (Cloud Elastic IP trên AWS/GCP, DHCP của nhà mạng, CGNAT di động, VPS cho thuê lại). Một IP từng chạy Botnet C2 năm 2016 hoàn toàn có thể hôm nay được cấp phát lại cho một dịch vụ SaaS hoặc doanh nghiệp hợp pháp. Tin mù quáng nhãn IP 10 năm tuổi sẽ gây **False Positive thảm khốc** (chặn nhầm đối tác/khách hàng).
   * Ngược lại, **TTPs & Network Artifacts** ở đỉnh kim tự tháp (hành vi SQLi `UNION SELECT`, khai thác `${jndi:ldap://...}`, Sigma Rules) mới là thứ có giá trị bền vững qua nhiều năm.

2. **Bảng Tuổi thọ Hiệu lực IOC (IOC Half-Life / TTL Policy):**

| Tầng Pyramid of Pain | Loại IOC / Tri thức | Tuổi thọ Hiệu lực (TTL) | Chính sách Xử lý khi Quá hạn |
| :--- | :--- | :---: | :--- |
| Tầng 2 *(Đáy)* | **IP Address** | **7 – 30 ngày** *(tối đa 90 ngày với Tor/Bulletproof)* | Hết TTL ➔ Thu hồi trạng thái Auto-block, chuyển về cờ `historical_expired`. |
| Tầng 3 | **Domain / URL** | **30 – 180 ngày** | Kiểm tra lại bản ghi WHOIS / DNS / ngày đăng ký mới nhất (tránh domain hết hạn bị mua lại sạch). |
| Tầng 1 *(Đáy)* | **File Hash (SHA256)** | **Nhiều năm (gần vĩnh viễn)** | Hash khớp tuyệt đối đúng tệp mã độc cũ vẫn giá trị, nhưng không chặn được biến thể đổi 1 byte. |
| Tầng 4–6 *(Đỉnh)* | **Network Artifacts, Sigma Rules & TTPs** | **Bền vững nhiều năm** | Giữ hiệu lực dài hạn, cập nhật định kỳ khi có kỹ thuật lách mới. |

3. **Mô hình Suy giảm Độ tin cậy theo Thời gian (Exponential Confidence Decay):**

$$S(t) = S_0 \cdot e^{-\lambda t}$$

Trong đó: $S(t)$ là điểm độ tin cậy của IOC tại thời điểm hiện tại; $S_0$ là điểm rủi ro gốc lúc phát hiện; $t$ là số ngày đã trôi qua kể từ lần cuối ghi nhận hành vi xấu (`last_seen`); $\lambda$ là hằng số phân rã phụ thuộc từng loại IOC (với IP, $\lambda$ lớn nên $S(t)$ giảm nhanh về gần $0$ chỉ sau vài tuần).

4. **Cách thực thi trong Eldreda:**
   * Với trường hợp **IP từ 10 năm trước**: Giá trị $S(t) \approx 0$. `src/cti_client.py` chỉ trả về cờ tham khảo `status: historical_expired` (trọng số rất thấp), **tuyệt đối không cho phép đi qua Tier 0 Fast-Path**, mà đẩy thẳng sang **Tier 1** để AI đánh giá lại từ đầu dựa trên bằng chứng tươi sống hiện tại (Payload, HTTP Status 200 vs 404, Sigma Rule, Blast Radius và CTI mới nhất).
   * Trong khi đó, **Cold Archive** vẫn lưu vết điều tra của 10 năm trước nếu chính sách pháp lý yêu cầu giữ hồ sơ (nhưng tách biệt hoàn toàn khỏi tập luật chặn chủ động).

### 5.4. Công nghệ Lưu trữ Log: AWS S3 vs On-Prem Security Data Lakehouse
Việc đưa Cold Archive lên Object Storage kiểu **AWS S3** thực sự **rẻ hơn rất nhiều (thường rẻ hơn 10–50 lần)** so với việc mua thêm dung lượng SSD nóng và bản quyền dung lượng (GB/day ingestion license) của các nền tảng SIEM truyền thống (như Splunk hay cụm Elasticsearch lớn):
* AWS S3 Standard có giá khoảng **\$0.023/GB/tháng**, còn S3 Glacier Instant Retrieval chỉ khoảng **\$0.004/GB/tháng** (tức lưu 1 TB log cả năm chỉ tốn vài chục USD).

Tuy nhiên, một kỹ sư SecOps giỏi cần chỉ rõ **3 "cạm bẫy" thực tế của AWS S3** nếu thiết kế cẩu thả:
1. **Phí API `PUT` khi ghi lẻ:** S3 tính phí theo số lượng request (khoảng \$0.005 cho mỗi 1.000 lệnh `PUT`). Nếu đẩy từng sự kiện log riêng lẻ lên S3, hóa đơn API sẽ đắt gấp nhiều lần tiền ổ cứng. **Giải pháp bắt buộc:** Phải gom lô (batch) thành file lớn (10–100 MB) theo phân vùng ngày/giờ rồi mới upload.
2. **Phí Data Egress (Băng thông tải ra):** Đẩy log vào S3 miễn phí, nhưng khi kéo dữ liệu từ S3 về máy nội bộ để phân tích lại tốn phí ra khoảng **\$0.09/GB** (kéo 10 TB log để săn mối đe dọa mất ~\$900). **Giải pháp:** Dùng **AWS Athena** hoặc **DuckDB** truy vấn trực tiếp trên S3 và chỉ tải về phần kết quả đã lọc.
3. **Tuân thủ Chủ quyền Dữ liệu (Data Residency):** Theo Nghị định 53/2022/NĐ-CP và Nghị định 13/2023/NĐ-CP, log chứa dữ liệu người dùng Việt Nam thường phải lưu trữ tại hạ tầng trong nước hoặc On-Premise.

**Lựa chọn cho Dự án Cục bộ (Zero-Cost, S3-Ready):**
* Lưu trữ lạnh theo chuẩn **Security Data Lakehouse** bằng định dạng cột **Apache Parquet + nén Zstd** (tỷ lệ nén **~10:1**) ngay trên ổ `D:` (`data/archive_parquet/`).
* Dùng **DuckDB** để chạy câu lệnh SQL phân tích thẳng lên hàng triệu dòng Parquet trên đĩa chỉ trong tích tắc.
* Thiết kế trừu tượng hóa đường dẫn lưu trữ để có thể gắn **MinIO** (Object Storage cục bộ chạy Docker, tương thích 100% AWS S3 API) hoặc đẩy thẳng lên AWS S3 thật trong giai đoạn Cloud tiếp theo (bảo toàn nguyên vẹn **\$150 credit AWS** hiện tại).

### 5.5. Dự toán Băng thông Truyền tải (Bandwidth) & Dung lượng Lưu trữ (Capacity Planning)

**Tham số cơ sở thực tế (đối chiếu từ `data/sample_eve.json`):**
* **Kích thước 1 Suricata Alert JSON:** Mẫu hiện tại trong `sample_eve.json` dài ~400–850 bytes; lấy mức dự phòng doanh nghiệp **1.5 KB/event** (bao gồm đầy đủ HTTP headers, URL, response snippet và flow metadata).
* **Tỷ lệ nén đường truyền (Fluent Bit Gzip HTTP Batch):** **5:1** ➔ còn **~0.3 KB/event** qua mạng.
* **Tỷ lệ nén lưu trữ lạnh (Apache Parquet + Zstd):** **10:1** ➔ còn **~0.15 KB/event** trên ổ cứng.
* **Tỷ lệ giảm tầng Hot nhờ Deduplication:** Gộp trùng lặp giảm **70%**, giữ lại **30%** sự kiện duy nhất vào `SQLite` (~**2.5 KB/bản ghi** đã gồm cả Verdict AI, MITRE, Evidence và Index).

#### Bảng 1: Dự toán Băng thông Truyền tải (Fluent Bit ➔ FastAPI)

| Quy mô Môi trường | Tốc độ Cảnh báo | Lưu lượng Raw JSON | Lưu lượng Sau Nén Gzip (5:1) | Đánh giá Kỹ thuật |
| :--- | :---: | :---: | :---: | :--- |
| **Lab Stress-Test** | **500 alerts/phút** *(~8.33 EPS)* | ~12.5 KB/s *(~0.10 Mbps)* | **~2.5 KB/s** *(~0.02 Mbps)* | Cực nhẹ trên localhost loopback, không ảnh hưởng băng thông máy. |
| **Doanh nghiệp SME** | **100 EPS** *(8.64M events/ngày)* | ~150 KB/s *(~1.20 Mbps)* | **~30 KB/s** *(~0.24 Mbps)* | Chạy thoải mái qua đường truyền VPN site-to-site thông thường. |
| **Enterprise** | **1.000 EPS** *(86.4M events/ngày)* | ~1.5 MB/s *(~12.0 Mbps)* | **~300 KB/s** *(~2.40 Mbps)* | Dễ dàng đáp ứng trên hạ tầng mạng nội bộ 1 Gbps. |

> [!NOTE]
> **Điểm nhấn kiến trúc:** Băng thông để đẩy cảnh báo JSON đã lọc (`event_type=alert`) thực tế **rất nhỏ** (thứ tốn băng thông khổng lồ trong mạng chỉ là thu thập Full PCAP hoặc toàn bộ NetFlow thô). Do đó, **nút cổ chai của hệ thống không nằm ở băng thông mạng mà nằm ở năng lực xử lý của GPU** — đó là lý do bắt buộc phải có **Deduplicator** và **Two-Tier Triage**.

#### Bảng 2: Dự toán Dung lượng Lưu trữ Dự kiến (Hot 30 ngày & Cold 1 năm)

| Quy mô Môi trường | Raw Sinh ra / Ngày | Hot Tier 30 Ngày *(SQLite sau Dedup 70%)* | Cold Archive 1 Năm *(Parquet + Zstd 10:1 trên 100% Raw)* | Ghi chú Triển khai & Chi phí Tham chiếu |
| :--- | :---: | :---: | :---: | :--- |
| **Lab Stress-Test (24/7)**<br/>*(500 alerts/phút)* | ~1.08 GB/ngày *(720K events)* | **~16.2 GB** | **~39.4 GB/năm** | Nếu chỉ bật test thực tế **1 giờ/ngày**, tổng Hot 30 ngày chỉ **~0.68 GB** và Cold 1 năm chỉ **~1.64 GB**. |
| **Doanh nghiệp SME**<br/>*(100 EPS)* | ~12.96 GB/ngày *(8.64M events)* | **~194 GB SSD** | **~473 GB/năm** *(thay vì ~4.73 TB chưa nén)* | Với 473 GB trên S3 Glacier Instant Retrieval (~\$0.004/GB/tháng) chỉ tốn khoảng **~\$1.89/tháng**, hoặc nằm gọn trong 1 ổ cứng nội bộ. |
| **Enterprise**<br/>*(1.000 EPS)* | ~129.6 GB/ngày *(86.4M events)* | **~1.3 – 1.9 TB NVMe** *(tùy tỷ lệ dedup 70–80%)* | **~4.73 TB/năm** *(~23.65 TB cho 5 năm)* | Ở mức 1.000 EPS cần xoay vòng batch upload định kỳ sang NAS/MinIO/S3 và tách riêng node lưu trữ. |

---

## 6. NGÂN SÁCH PHẦN CỨNG CỤC BỘ (v2.0 — RTX 3050 4GB VRAM & SYSTEM RAM)

Việc tách rạch ròi tải **GPU VRAM** cho SLM và **CPU System RAM** cho các dịch vụ phụ trợ (Fluent Bit, Embedding, ChromaDB, Prometheus, Grafana) giúp toàn bộ kiến trúc v2.0 vận hành mượt mà trên laptop cá nhân:

| Thành phần Tài nguyên | Phân hệ Sử dụng | Mức tiêu thụ Ước tính | Ghi chú Tối ưu hóa |
| :--- | :--- | :---: | :--- |
| **GPU VRAM (4.0 GB Max)** | `qwen2.5:3b` (Quantized `Q4_K_M`) | ~2.0 GB | Mô hình SLM chính phân tích Triage Tier 1. |
| **GPU VRAM** | KV Cache (`num_ctx=4096`) | ~0.6 – 0.8 GB | Giữ context vừa đủ cho Alert + Top-3 Sigma/MITRE + Graph + CTI. |
| **GPU VRAM** | CUDA Context & Runtime Overhead | ~0.4 GB | Phần cố định của driver NVIDIA và Ollama runtime. |
| **➔ Tổng GPU VRAM sử dụng** | **Dành 100% cho Local SLM** | **~3.0 – 3.2 GB** | **Giữ khoảng đệm an toàn ~0.8 GB VRAM**, tránh tràn sang System RAM. |
| **CPU & System RAM** | Embedding Model (`bge-small-en-v1.5` / `all-MiniLM-L6-v2`) | ~150 – 300 MB RAM | **Ép chạy thuần CPU (`device="cpu"`)**, không tranh chấp VRAM. |
| **CPU & System RAM** | `ChromaDB` Persistent + `BM25` Index | ~200 MB RAM | Lưu trữ index trên ổ `D:`. |
| **CPU & System RAM** | `Kùzu` Graph DB + `SQLite` + `DuckDB` (khi query Parquet) | ~150 – 200 MB RAM | Chạy in-process, 0MB daemon khi nhàn rỗi. |
| **CPU & System RAM** | `Fluent Bit` (Log Shipper + Disk Buffer) | ~15 – 20 MB RAM | Viết bằng C, footprint cực nhỏ. |
| **CPU & System RAM** | `Prometheus` + `Grafana` | ~250 – 300 MB RAM | Thu thập metrics và dựng Dashboard SOC/GPU. |
| **CPU & System RAM** | `FastAPI` + `Async Priority Queue` | ~150 MB RAM | Gateway nhận batch log từ Fluent Bit và xử lý bất đồng bộ. |
| **➔ Tổng System RAM (Cả Stack)** | **Toàn bộ Pipeline Docker** | **~1.0 – 1.3 GB RAM** | Rất nhẹ, chạy tốt trên laptop 16GB/32GB RAM. |

---

## 7. KẾ THỪA MÃ NGUỒN HIỆN CÓ & CẤU TRÚC THƯ MỤC MỤC TIÊU (v2.0)

### 7.1. Bảng Kế thừa & Mở rộng Module
| Trạng thái | File / Thư mục | Vai trò & Hướng nâng cấp |
| :--- | :--- | :--- |
| **Kế thừa & Nâng cấp** | [`src/models.py`](../../archive/python_v2/src/models.py) | Bổ sung trường `dedup_count`, `tier_resolved`, `latency_ms`, `pii_masked`, `ioc_status`, `analyst_override`. |
| **Kế thừa & Nâng cấp** | [`src/parser.py`](../../archive/python_v2/src/parser.py) & [`src/stream.py`](../../archive/python_v2/src/stream.py) | Hỗ trợ chế độ Alert Storm Replayer và đẩy batch qua Fluent Bit / FastAPI. |
| **Kế thừa & Nâng cấp** | [`src/harness.py`](../../archive/python_v2/src/harness.py) | Giữ `InputSanitizer`, `ToolGatekeeper`, `OutputGuard`; bổ sung `PIIMasker` (che token, mật khẩu, email, thẻ tín dụng). |
| **Kế thừa & Nâng cấp** | [`src/cti_client.py`](../../archive/python_v2/src/cti_client.py) | Bổ sung cơ chế tính toán suy giảm độ tin cậy **IOC TTL Decay** (phân biệt `fresh` vs `historical_expired`). |
| **Kế thừa & Nâng cấp** | [`src/triage_agent.py`](../../archive/python_v2/src/triage_agent.py) | Tích hợp Tier 0 Fast-Path, truy vấn Hybrid RAG (Sigma + Playbook), dùng Ollama Structured Outputs (`format` JSON Schema). |
| **Kế thừa nguyên trạng** | [`src/topology_graph.py`](../../archive/python_v2/src/topology_graph.py), [`src/soar_client.py`](../../archive/python_v2/src/soar_client.py), [`src/tools.py`](../../archive/python_v2/src/tools.py), [`src/scoring_engine.py`](../../archive/python_v2/src/scoring_engine.py), [`src/remediation.py`](../../archive/python_v2/src/remediation.py), [`src/mock_cti_server.py`](../../archive/python_v2/src/mock_cti_server.py) | Bảo toàn toàn bộ năng lực làm giàu ngữ cảnh và phản ứng tự động đã qua 41 unit tests. |
| **Cấu hình mới** | `configs/fluent-bit/`, `configs/prometheus/`, `configs/grafana/` | Cấu hình Fluent Bit (`tail` + disk buffer + HTTP output), Prometheus scrape targets và Grafana provisioned dashboards. |
| **Tri thức Detection mới** | `data/knowledge/sigma_rules/` & `data/knowledge/playbooks/` | Kho Custom Sigma Rules (SQLi, Log4j, Traversal, ARTEX burst, Prompt Injection) + kho SigmaHQ + Playbooks ánh xạ 1-1. |
| **Module Python mới** | `src/deduplicator.py`, `src/queue_worker.py`, `src/hybrid_rag.py`, `src/audit_store.py`, `src/archiver.py`, `src/benchmark.py`, `src/api_server.py` | Hiện thực hóa hoàn chỉnh 6 tầng kiến trúc: Dedup, PriorityQueue, Hybrid RAG, SQLite HITL, Parquet/Zstd Archiver, Benchmark và FastAPI + Prometheus Exporter. |

### 7.2. Cấu trúc Thư mục Dự kiến (Target Workspace v2.0)
```text
D:\Projects\Log_Analyst\
├── compose.yaml                  # Ollama GPU + App (FastAPI) + Fluent Bit + Prometheus + Grafana + Mock CTI
├── requirements.txt              # chromadb, sentence-transformers, rank-bm25, fastapi, uvicorn, pyarrow, duckdb, prometheus-client
├── configs/
│   ├── fluent-bit/               # fluent-bit.conf & parsers.conf (disk buffer + gzip HTTP push)
│   ├── prometheus/               # prometheus.yml
│   └── grafana/                  # Provisioned datasource & SOC/GPU dashboard JSON
├── data/
│   ├── knowledge/
│   │   ├── sigma_rules/          # Custom Sigma Rules + bộ chọn lọc từ SigmaHQ
│   │   ├── playbooks/            # Triage Playbooks ánh xạ theo Sigma & MITRE
│   │   ├── mitre_enterprise.json # Bộ tri thức MITRE ATT&CK Enterprise
│   │   └── chroma_db/            # Vector Index lưu bền vững trên ổ D:
│   ├── datasets/
│   │   └── ground_truth_eval.jsonl # 100–150+ labeled alerts (PCAP thật + Edge-case + ARTEX burst + Prompt Injection)
│   ├── archive_parquet/          # Cold Archive phân vùng date=YYYY-MM-DD/*.parquet (Zstd, S3-ready)
│   ├── audit_hitl.db             # Hot Tier SQLite lưu Audit Trail & HITL Override
│   └── topology_kuzu_db/         # Kùzu Graph DB hiện có
├── docs/
│   ├── enterprise_soc_architecture.md  # Tài liệu thiết kế khung công nghệ v2.0 này
│   └── benchmark_report.md             # Báo cáo đánh giá khoa học sinh tự động
├── src/                          # Các module hiện có + 7 module mới
└── tests/                        # Mở rộng unit & integration tests
```

---

## 8. LỘ TRÌNH TRIỂN KHAI THỰC CHIẾN 5 GIAI ĐOẠN (v2.0 — 1 ĐẾN 2 TUẦN)

Mỗi giai đoạn được chia thành các bài **Hands-on Lab (10–15 phút)** để bạn tự tay cấu hình, kiểm thử `pytest` và nghiệm thu trước khi bước tiếp:

| Giai đoạn | Thời gian | Nội dung Kỹ thuật Trọng tâm | Tiêu chí Nghiệm thu (Definition of Done) |
| :--- | :--- | :--- | :--- |
| **Giai đoạn 1: Detection-First & Log Pipeline** | Ngày 1–2 | Viết Custom Sigma Rules ➔ Triage Playbooks; cấu hình **Fluent Bit** (disk buffer + gzip push) nối vào **FastAPI `/ingest`**; xây dựng `src/deduplicator.py` & `src/queue_worker.py` (`asyncio.PriorityQueue`) kèm Alert Storm Replayer (500 alerts/phút). | Fluent Bit đẩy batch Gzip vào FastAPI ổn định; Deduplicator gộp chính xác >70% alert trùng lặp; Priority Queue giữ P0 Exploit không bị nghẽn sau P2 Scan; pass unit tests. |
| **Giai đoạn 2: Hybrid RAG, Privacy & IOC Decay** | Ngày 3–5 | Xây dựng `src/hybrid_rag.py` (`ChromaDB` CPU + `rank-bm25` + RRF) nạp Sigma Rules, Playbooks và MITRE Enterprise; bổ sung `PIIMasker` vào `src/harness.py`; thêm **IOC TTL Decay** vào `src/cti_client.py`. | Truy vấn chính xác mã `CVE`, `SID`, `T-code` lẫn ngữ nghĩa hành vi; Embedding chạy 100% trên CPU; IP cũ quá hạn TTL bị hạ về `historical_expired` và không kích hoạt Tier 0. |
| **Giai đoạn 3: Two-Tier Triage & Constrained SLM** | Ngày 6–7 | Triển khai Tier 0 Fast Deterministic Filter + Tier 1 `Ollama` Structured Outputs (`format` JSON Schema) trong `src/triage_agent.py`. Profiling mức VRAM thực tế trên RTX 3050. | 0% lỗi parse JSON đầu ra (`TriageVerdict`), Tier 0 xử lý dưới 1ms cho benign scan rõ ràng, Peak VRAM giữ ổn định ~3.0–3.2 GB không tràn sang System RAM. |
| **Giai đoạn 4: Ground-Truth, Tiered Storage & Benchmark** | Ngày 8–10 | Tạo dataset chuẩn (từ Suricata đọc PCAP thật + kịch bản ARTEX burst + Prompt Injection); xây dựng `src/audit_store.py` (SQLite HITL), `src/archiver.py` (Apache Parquet + Zstd + DuckDB query) & `src/benchmark.py`. | Sinh báo cáo `docs/benchmark_report.md` (Confusion Matrix, Precision, Recall, F1, FNR, Latency P50/P95/P99, Peak VRAM) và kiểm chứng nén Parquet ~10:1 truy vấn qua DuckDB. |
| **Giai đoạn 5: Prometheus, Grafana & Đóng gói CV** | Ngày 11–14 | Xuất Prometheus metrics từ FastAPI; cấu hình **Grafana** Live SOC & GPU Dashboard; tích hợp toàn bộ trong `compose.yaml`; hoàn thiện README & số liệu đưa thẳng vào CV. | Một lệnh `docker compose up` dựng trọn hệ thống; demo mượt luồng Alert Storm ➔ Fluent Bit ➔ Two-Tier SLM ➔ Grafana Dashboard & FastAPI HITL Override. |
