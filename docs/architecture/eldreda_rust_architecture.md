# KIẾN TRÚC HỆ THỐNG THẬT: Eldreda (v3.0)
## 100% Pure Rust Single-Binary Multi-Source SOC Engine (Network Suricata + Windows Endpoint)

**Phiên bản tài liệu:** 3.0 (Bản thiết kế hệ thống thật — Chờ phê duyệt)  
**Vị trí mã nguồn dự kiến:** `D:\Projects\Log_Analyst\eldreda\` *(chạy song song với bản Python v2.0 để chạy Head-to-Head Benchmark)*  
**Môi trường thực thi:** 100% Cục bộ trên Laptop (Windows, Docker Desktop, GPU RTX 3050 4GB VRAM, Ổ đĩa `D:`)  
**Khung chuẩn đối chiếu:** SANS PICERL | Pyramid of Pain | Cyber Kill Chain | OCSF Telemetry Model | OWASP Top 10 for LLM

---

## 1. TẦM NHÌN HỆ THỐNG THẬT: TẠI SAO CHUYỂN TỪ PYTHON SANG PURE RUST?

Bản **v2.0 (Python)** đã chứng minh thành công tính đúng đắn của kiến trúc Neuro-Symbolic (`100% F1`, `0% FNR` trên bộ 100 cảnh báo mẫu). Để biến nó thành **một sản phẩm kỹ thuật an ninh mạng thực thụ (Systems Security Engineering)** đủ sức đứng top đầu thị trường việc làm, bản **v3.0 (Eldreda)** thực hiện 3 bước nhảy vọt:

1. **Pure Rust Single-Binary (~20–30 MB binary, ~50–100 MB RAM nền):**
   * Loại bỏ hoàn toàn **Python GIL** (nút cổ chai đa luồng), giảm footprint RAM xuống mức tối thiểu (không tính model ONNX), sẵn sàng xử lý **hàng chục nghìn EPS** trên một tiến trình duy nhất và bảo đảm an toàn bộ nhớ tuyệt đối ngay tại compile-time (**Ownership & Borrow Checker**).
2. **Đa nguồn Telemetry Thật (Multi-Source Correlation: Network + Endpoint):**
   * Không chỉ nhìn mỗi log mạng **Suricata 7 (`ET Open`)** từ PCAP/Live, hệ thống chuẩn hóa theo mô hình **OCSF (Open Cybersecurity Schema Framework)** để tiếp nhận đồng thời **Windows Sysmon (`Event ID 1, 3, 11, 22`)** và **Windows Security (`4624, 4625, 4688`)**.
   * Bổ sung **Cross-Source Attack Chain Correlator**: tự động ghép chuỗi tấn công từ ngoài mạng (`T1190`) vào tới tiến trình độc hại trên Endpoint (`T1059.001`) trong cửa sổ 5 phút theo từng Host.
3. **Head-to-Head Benchmark: Python v2.0 vs Rust v3.0:**
   * Giữ nguyên codebase Python hiện tại để chạy bài kiểm tra đối đầu trực tiếp trên cùng phần cứng RTX 3050 (so sánh **Throughput EPS**, **Latency µs ở Tier 0**, **RAM Footprint**, **Docker Image Size**) — một minh chứng kỹ thuật cực kỳ hiếm thấy trên CV kỹ sư SecOps.

---

## 2. SƠ ĐỒ KIẾN TRÚC MULTI-SOURCE PURE RUST (v3.0)

```mermaid
flowchart TD
    subgraph NetworkPlane["Nguồn 1: Network Telemetry Plane"]
        Net_Suricata["Suricata 7.0 + ET Open Rules - Real PCAP or Live"] --> Net_FB["Fluent Bit Linux - grep ^alert$, Gzip"]
    end

    subgraph EndpointPlane["Nguồn 2: Windows Endpoint Plane"]
        End_Sysmon["Windows Sysmon (ID 1, 3, 11, 22) and Security (4624, 4625, 4688)"] --> End_FB["Fluent Bit Windows winlog or EVTX Shipper"]
    end

    subgraph ControlPlane["Detection-as-Code Control Plane"]
        CP_Policy["configs/tier0_policies.yml - ArcSwap Lock-Free Hot-Reload"]
        CP_Sigma["Multi-Source Sigma Rules - Compiled RegexSet"]
    end

    subgraph RustBinary["Eldreda Single Binary - Axum + Tokio"]
        R_Ingest["Gzip Decode (flate2) + OCSF Rust Enum Normalizer"]
        R_Dedup["DashMap Sliding-Window Dedup + PriorityQueue (P0 P1 P2)"]
        R_Corr["Cross-Source Attack Chain Correlator - 5-min Host Window"]
        R_Harness["Security Harness + PIIMasker + XML Isolation"]
        R_Tier0["Tier 0 Fast Filter - dưới 0.2ms"]
        R_RAG["Pure Rust Hybrid RAG - fastembed ONNX CPU + BM25 + RRF"]
        R_SLM["Tier 1 reqwest + schemars GBNF to Ollama Qwen2.5-3B"]

        R_Ingest --> R_Dedup --> R_Corr --> R_Harness --> R_Tier0
        R_Tier0 -->|"Nghi ngờ hoặc Chuỗi Kill Chain"| R_SLM
        R_RAG --> R_SLM
    end

    Net_FB --> R_Ingest
    End_FB --> R_Ingest
    CP_Policy --> R_Tier0
    CP_Sigma --> R_Corr
    CP_Sigma --> R_RAG

    subgraph StorageObs["Tiered Storage and Observability"]
        S_SQLite["Hot SQLite HITL (rusqlite)"]
        S_Parquet["Cold Apache Parquet Zstd (arrow-rs) + DuckDB"]
        S_Prom["Prometheus /metrics to Grafana Live Dashboard"]
        S_SQLite -->|"Batch Rollover"| S_Parquet
    end

    R_Tier0 -->|"Chắc chắn vô hại (dưới 0.2ms)"| S_SQLite
    R_SLM --> S_SQLite
    S_SQLite --> S_Prom
```

---

## 3. SƠ ĐỒ TƯƠNG QUAN ĐA NGUỒN (CROSS-SOURCE KILL CHAIN CORRELATION)

Đây là kịch bản tấn công thực tế mà hệ thống chỉ đọc log mạng đơn lẻ không thể tự xác nhận 100%, nhưng **Eldreda** ghép được chỉ trong **dưới 0.2 ms**:

```mermaid
sequenceDiagram
    autonumber
    participant Suricata as Suricata 7 Network (10.0.1.15)
    participant Sysmon as Windows Sysmon Endpoint (10.0.1.15)
    participant Ingest as Axum + flate2 + OCSF Normalizer
    participant Sigma as Live Multi-Source Sigma Matcher
    participant Corr as Cross-Source Correlator (5-min Window)
    participant AI as Pure Rust Hybrid RAG + Ollama Qwen2.5-3B
    participant Store as SQLite HITL + Grafana Metrics

    Suricata->>Ingest: T+0s: SQLi / WebShell (198.51.100.45 -> 10.0.1.15:80, HTTP 200)
    Ingest->>Sigma: Khớp Sigma Network T1190 (Exploit Public-Facing App)
    Sigma->>Corr: Lưu sự kiện T1190 vào cửa sổ 5 phút của Host 10.0.1.15

    Sysmon->>Ingest: T+4s: Sysmon Event ID 1 trên Host 10.0.1.15 (w3wp.exe -> powershell.exe -enc)
    Ingest->>Sigma: Khớp Sigma Endpoint T1059.001 (Encoded PowerShell)
    Sigma->>Corr: Đẩy sự kiện T1059.001 vào Correlator cho Host 10.0.1.15

    Corr->>Corr: Ghép chuỗi T1190 + T1059.001 trong dưới 0.2ms -> CONFIRMED_COMPROMISE (P0)
    Corr->>AI: Đẩy P0 khẩn cấp kèm toàn bộ bằng chứng Network + Process Tree
    AI-->>Store: Trả TriageVerdict JSON chuẩn GBNF -> Ghi SQLite HITL và bắn Prometheus/Grafana
```

---

## 4. BẢN ĐỒ CHUYỂN ĐỔI PYTHON v2.0 ➔ PURE RUST v3.0 (CRATE STACK & KIẾN THỨC RUST)

Mỗi thành phần SOC quen thuộc bạn đã làm ở Python nay được ánh xạ sang crate Rust chuẩn công nghiệp — kèm đúng **khái niệm Rust cốt lõi** bạn sẽ làm chủ khi viết từng module:

| Thành phần SOC | Bản Python v2.0 | Crate Pure Rust v3.0 | Vai trò & Khái niệm Rust Bạn Sẽ Làm Chủ |
| :--- | :--- | :--- | :--- |
| **1. Schema & Validation** | `Pydantic v2` (`models.py`) | `serde` + `serde_json` + `serde_yaml` | **`struct`, `enum` Tagged Union (OCSF), `Option<T>`, `Result<T, E>`** — ép kiểm tra kiểu ngay lúc biên dịch, triệt tiêu lỗi `None` / thiếu port ICMP. |
| **2. Web API & Async Runtime** | `FastAPI` + `uvicorn` + `asyncio` | `tokio` + `axum` + `flate2` (Gzip) | **`async/await`, `Arc<AppState>`** chia sẻ dữ liệu an toàn giữa nhiều luồng CPU mà không sợ Race Condition. |
| **3. Deduplication & Correlator** | `dict` + `asyncio.PriorityQueue` | `dashmap` + `std::collections::BinaryHeap` | **Lock-free Concurrent HashMap (`DashMap`)**, cấu trúc `Ord`/`PartialOrd` tùy biến cho hàng đợi ưu tiên `P0 > P1 > P2`. |
| **4. Detection-as-Code Hot-Reload** | Chưa tách YAML / `PyYAML` | `arc-swap` + `ipnet` + `notify` | **`ArcSwap`** — hoán đổi cấu hình `tier0_policies.yml` nguyên tử (atomic lock-free), lỗi YAML giữ nguyên **Last Known Good**. |
| **5. Multi-Source Sigma Matcher** | Chưa thực thi trực tiếp | `regex::RegexSet` + `aho-corasick` | Biên dịch hàng loạt pattern Sigma thành **một máy trạng thái duy nhất** quét log với tốc độ nano-giây/event. |
| **6. Security Harness & PII Masker** | `re.subn` (`harness.py`) | `regex` + `Cow<str>` | **Zero-allocation (`Cow<str>`)** — chỉ cấp phát bộ nhớ mới khi thực sự phát hiện PII cần che. |
| **7. Hybrid RAG (CPU ONNX + BM25)** | `chromadb` + `rank-bm25` | `fastembed` (ONNX CPU) + `BM25` tự viết + `RRF` | Tính **Cosine Similarity** & **BM25 + RRF** bằng Pure Rust (`~150 dòng`), loại bỏ hoàn toàn Python + ChromaDB SQLite cồng kềnh. |
| **8. Local SLM Client (GBNF)** | `httpx` + `model_json_schema()` | `reqwest` + `schemars` | Macro `#[derive(JsonSchema)]` tự sinh JSON Schema gửi thẳng sang Ollama `format`, giữ nguyên `num_ctx=4096` trên RTX 3050. |
| **9. Tiered Storage (Hot & Cold)** | `sqlite3` + `pyarrow` + `duckdb` | `rusqlite` (`bundled`) + `arrow` / `parquet` (Zstd) | Ghi **Hot SQLite** và nén **Cold Apache Parquet Zstd** trực tiếp bằng Rust native, vẫn đọc chéo được bằng DuckDB/Athena. |
| **10. Observability & Logging** | `prometheus-client` + `print()` | `prometheus` + `tracing` + `tracing-subscriber` | Structured JSON logging chuẩn Production & xuất `/metrics` cắm thẳng vào Prometheus/Grafana hiện có. |

---

## 5. CHIẾN LƯỢC MÔI TRƯỜNG BUILD & THU THẬP LOG WINDOWS AN TOÀN (100% Ổ `D:`)

### 5.1. Chiến lược Build Rust không làm nặng ổ `C:`
Qua kiểm tra thực tế, máy Windows hiện tại chưa cài `rustc`/`cargo` (nếu cài bản native Windows MSVC truyền thống thường kéo theo ~6 GB Visual Studio Build Tools lên ổ `C:`). Ta có 2 phương án đều giữ 100% dữ liệu trên ổ `D:`:

1. **Phương án Khởi chạy Ngay (Docker Dev Container — Khuyên dùng trước):**
   * Dùng container **`rust:1.85-slim-bookworm`** trong [`compose.yaml`](../../archive/python_v2/compose.yaml), mount `./eldreda:/workspace` và cache thư viện vào `./.cargo-cache:/usr/local/cargo` trên ổ `D:`.
   * Chạy biên dịch & test gọn như Python: `docker compose run --rm rust_dev cargo test`.
   * Không đụng 1 MB nào tới ổ `C:`, build xong xuất ra 1 file binary Linux chạy trực tiếp trong container nhẹ ~40 MB.
2. **Phương án Nâng cao (Cài `rustup` lên ổ `D:` cho VS Code IntelliSense):**
   * Nếu muốn VS Code (`rust-analyzer`) gạch đỏ lỗi Ownership/Type ngay trong lúc gõ code, có thể cài thêm `rustup` với biến môi trường `RUSTUP_HOME=D:\.rustup` và `CARGO_HOME=D:\.cargo` bất cứ lúc nào.

### 5.2. Thu thập Log Endpoint (Sysmon / Windows Security) An toàn Tuyệt đối
* **Nguyên tắc vàng:** **Tuyệt đối không chạy mã độc hay công cụ khai thác thật lên máy Windows cá nhân** để lấy log test.
* Ta dùng kết hợp **2 nguồn an toàn 100%**:
  1. **Log Sạch Sống (Live Read-Only Telemetry):** Cài đặt **Fluent Bit Windows** (hoặc script đọc read-only) đẩy sự kiện `Windows Security (4624/4625)` và `Sysmon` phát sinh tự nhiên từ hoạt động bình thường để kiểm tra pipeline live và tốc độ lọc nhiễu nền.
  2. **Log Tấn công Thật Đã Đóng Băng (OTRF Security Datasets / Mordor):** Tải các tập log **Windows Sysmon JSON** ghi lại chuỗi tấn công thật (`WebShell -> PowerShell Encoded`, `Credential Dumping LSASS`, `Lateral Movement PsExec/WMI`) để Replay kết hợp cùng `eve.json` thật từ **Suricata 7 (`ET Open`)**.

---

## 6. LỘ TRÌNH PAIR-PROGRAMMING 6 CHẶNG (TỪ ZERO RUST ➔ HỆ THỐNG THẬT)

Áp dụng mô hình **Co-Engineer (Pair-Programming)**: ở mỗi Phase, mình dựng khung boilerplate Rust + giải thích rõ bản chất Ownership/Borrowing/Async tại từng điểm then chốt; bạn review, tự tay viết các phần logic nghiệp vụ SOC (`TODO`) và vượt qua **🚦 Checkpoint Gate (Rust + SOC)** trước khi sang Phase tiếp theo.

| Giai đoạn | Trọng tâm Kỹ thuật & Hệ thống | Kiến thức Rust làm chủ | Tiêu chí Nghiệm thu (Done) |
| :--- | :--- | :--- | :--- |
| **Phase 0: Khởi tạo Cargo & Khung Dự án** | Dựng `eldreda/`, `Dockerfile.rust`, thêm service `rust_dev` vào `compose.yaml` (cache ổ `D:`). | `Cargo.toml`, `mod`, `struct`, `enum`, `Result`, viết test đầu tiên với `#[test]`. | `docker compose run --rm rust_dev cargo test` chạy xanh, cache crate nằm trọn trên ổ `D:`. |
| **Phase 1: OCSF Multi-Source Model, Harness & IOC Decay** | Xây `NormalizedSecurityEvent` (`Suricata`, `Sysmon 1/3/11/22`, `WinSecurity 4624/4625`), `InputSanitizer`, `PIIMasker`, `apply_ioc_ttl_decay`. | `serde` Tagged Enums, `Option<T>` (chống lỗi ICMP thiếu port), `Cow<str>`, `Regex`. | `cargo test` pass toàn bộ suite parse đa nguồn + che PII + IP 10 năm tuổi hết TTL. |
| **Phase 2: Policy `ArcSwap` Hot-Reload & Multi-Source Sigma** | Tạo `configs/tier0_policies.yml`, `PolicyLoader` chặn `0.0.0.0/0` (`ArcSwap`), và `SigmaMatcherEngine` (Network + Sysmon Process Tree). | `Arc<T>`, `ArcSwap`, `ipnet::IpNet`, `regex::RegexSet`, Closure & Iterator. | Sửa YAML sai giữ nguyên Last Known Good; Sigma bắt dính cả SQLi giả `Nessus` lẫn `w3wp.exe -> powershell`. |
| **Phase 3: Axum + Tokio Ingest, `DashMap` Dedup & Cross-Source Correlator** | Dựng `Axum` server (`/api/v1/ingest` giải nén Gzip `flate2`, `/policies/reload`), `DashMap` Dedup, `BinaryHeap` PriorityQueue và **Correlator 5 phút**. | `tokio::spawn`, `axum::State`, `DashMap`, `BinaryHeap` (`Ord` trait), `mpsc`/`Mutex`. | Đẩy song song alert Suricata + Sysmon tạo ra `CONFIRMED_COMPROMISE (P0)` trong dưới 0.2 ms. |
| **Phase 4: Pure Rust Hybrid RAG (`fastembed` CPU) & Ollama `schemars` GBNF** | Nhúng `fastembed` ONNX thuần CPU + BM25 + RRF bằng Rust; gọi Ollama `Qwen2.5-3B` kèm `schemars` JSON Schema + Retry + Override + Fallback. | `schemars::JsonSchema`, `reqwest` async, Cosine similarity, xử lý lỗi `thiserror`/`anyhow`. | Chạy thật trên RTX 3050 (`2.9 GB VRAM`), 0% lỗi parse JSON, chặn 100% Prompt Injection. |
| **Phase 5: SQLite HITL, Parquet/Zstd, Real Suricata 7 PCAP + Sysmon & Benchmark** | Lưu `rusqlite`, nén `parquet` Zstd, `/metrics` nối Prometheus/Grafana; chạy Suricata 7 đọc `.pcap` thật + Sysmon dataset; đối đầu **Python vs Rust**. | `rusqlite`, `arrow`/`parquet`, `prometheus` crate, `cargo build --release` tối ưu tốc độ. | Xuất báo cáo `docs/python_vs_rust_benchmark.md` (EPS, Latency µs, RAM, Binary Size) & chốt Checkpoint tổng! |
