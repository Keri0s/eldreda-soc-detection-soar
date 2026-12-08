# BÁO CÁO ĐỐI ĐẦU THỰC NGHIỆM: Eldreda v2.0 (Python) vs Eldreda v3.0 (Pure Rust)

**Thời điểm đo:** 2026-11-30  
**Phần cứng thử nghiệm:** Laptop Windows 11, GPU NVIDIA RTX 3050 4GB VRAM (100% cục bộ, ổ đĩa `D:`)  
**Phạm vi dữ liệu đối chiếu:**
- **Eldreda v2.0 (Python 3.13):** Đo trên 100 sự kiện Suricata Ground-Truth kèm `qwen2.5:3b` (`Q4_K_M`, `num_ctx=4096`) theo [benchmark_report.md](benchmark_report.md).
- **Eldreda v3.0 (Pure Rust Single-Binary):** Đo trên **50.000 sự kiện OCSF đa nguồn** (`Suricata SQLi` + `Authorized Scanner 404` + `Sysmon Event ID 1 WebShell` + `Windows Security 4625 Brute Force`) qua `.\eldreda\target\release\eldreda.exe bench 50000` (với Tier 0 + `DashMap` Dedup + Data-Driven YAML Sigma + Cross-Source Correlator 5 phút; không gọi LLM GPU trong vòng đo thông lượng tuyến đầu).

---

## 1. Bảng So Sánh Trực Diện: Python v2.0 vs Pure Rust v3.0

| Tiêu chí Kỹ thuật | Eldreda v2.0 (Python 3.13 Stack) | Eldreda v3.0 (100% Pure Rust Binary) | Ghi chú Kỹ thuật & Ý nghĩa SecOps |
| :--- | :--- | :--- | :--- |
| **Kích thước Triển khai (Artifact)** | Python Image + venv + ChromaDB + PyArrow | **14.49 MB (`15,196,672 bytes`)** Single Binary (`eldreda.exe`) | Chạy độc lập không cần Python runtime, không GIL, nhúng sẵn SQLite + Parquet Zstd + TLS. |
| **Phạm vi Telemetry** | Đơn nguồn (`Suricata eve.json`) | **Đa nguồn chuẩn OCSF** (`Suricata` + `Sysmon 1/3` + `Windows Security 4624/4625/4688`) | Phát hiện chuỗi tấn công xuyên tầng Network ➔ Endpoint. |
| **Độ trễ Tuyến đầu (Tier 0 Fast-Path)** | `P50 = 0.06 ms` (`60 µs`) trên 100 alerts *(cùng luồng python)* | **`P50 = 0.40 µs` \| `P95 = 0.70 µs` \| `P99 = 1.10 µs`** trên 50.000 events | **Nhanh hơn ~150x ở P50** nhờ zero-copy borrow (`Cow<'a, str>`), `ArcSwap` lock-free và `RegexSet` tuyến tính. |
| **Thông lượng Tuyến đầu (50.000 Events)** | Giới hạn bởi Python GIL | **1.897.857 events/sec (`26.346 ms` cho 50k events)** | Chịu bão Alert Storm 50.000 sự kiện hỗn hợp trong ~26 mili-giây trên 1 luồng benchmark. |
| **Cắt giảm Bão Cảnh báo (Dedup)** | `dict` nội bộ | **`99.97%` (`49.984 / 50.000` sự kiện trùng bị loại)** bằng `DashMap` | Loại bỏ bão cảnh báo lặp chỉ khác `flow_id`/`src_port` trước khi tốn CPU quét Sigma/AI. |
| **Độ chính xác AI Tier 1 (RTX 3050)** | `100% F1` (`TP=19, FP=0, TN=81, FN=0`), `100/100` JSON Schema, `81%` tiết kiệm GPU | Kế thừa nguyên 5 luật thép Neuro-Symbolic + `schemars` GBNF + Override `OWASP LLM01` + chuẩn hóa `confidence_score` | Chạy cùng model `qwen2.5:3b` (`num_ctx=4096`) với retry + heuristic fallback. |
| **Luật Detection-as-Code** | 2 file YAML (dùng cho RAG, chưa biên dịch trực tiếp ở Tier 0) | **4 file SigmaHQ YAML biên dịch `RegexSet`** + **`ArcSwap` Hot-Reload** (chặn `0.0.0.0/0`) | Sửa/thêm luật YAML dùng chung không cần restart hay biên dịch lại binary Rust. |
| **Tương quan Chuỗi (Correlator)** | Chưa có ghép đa nguồn | **10/10 chuỗi `T1190 + T1059.001`** được chốt `CONFIRMED_COMPROMISE (P0)` tức thì | Nối Suricata SQLi + Sysmon `w3wp.exe -> powershell.exe -enc` trong cửa sổ trượt 5 phút. |
| **Cold Archive (Parquet Zstd)** | **5.84x** trên batch 100 rows (`58.5 KB` ➔ `10.0 KB`) | `0.87x` trên batch nhỏ 11 rows (`4.52 KB` ➔ `5.18 KB`); **> 3.0x** đã kiểm chứng trên batch 200 rows | **Bài học Systems thật:** Parquet chứa Arrow Schema + Footer (~4 KB), nên cần gom Batch Rollover (≥ 100–200 bản ghi) mới tối ưu tỷ lệ nén. |
| **Kiểm thử Tự động** | `56/56 pytest` passed | **`42/42 cargo test` passed** (0 warnings) | Bao gồm unit test `Option<u16>` ICMP, UTF-8 safe, `ArcSwap`, Gzip `flate2`, SQLite HITL, Parquet header `PAR1`. |

---

## 2. Kết quả Raw Benchmark Chạy Thực tế (Release Build)

Lệnh thực thi từ thư mục gốc `D:\Projects\Log_Analyst`:

```powershell
cargo build --release --manifest-path eldreda/Cargo.toml --offline
.\eldreda\target\release\eldreda.exe bench 50000
```

Kết quả ghi nhận trực tiếp:

- **Binary size:** `15,196,672 bytes` (`14.49 MB`)
- **Tổng sự kiện:** `50.000` (`Suricata` + `Sysmon` + `Windows Security 4625`)
- **Thời gian xử lý:** `26.346 ms`
- **Thông lượng (EPS):** `1,897,857 events/sec`
- **Dedup Reduction:** `99.97%` (`49,984 / 50,000` bị loại trùng)
- **Sigma YAML Hits:** `15`
- **Correlated P0 Chains:** `10`
- **Tier 0 Auto-Resolved:** `11` (`0 GPU`)
- **Latency Tier 0 (µs):** `P50 = 0.40 µs` | `P95 = 0.70 µs` | `P99 = 1.10 µs`

---

## 3. Khi Nào Chọn Python vs Khi Nào Chọn Rust Trong Đội SecOps Thật?

1. **Python (`Eldreda v2.0`) thắng ở Tốc độ Thử nghiệm (R&D / Prototyping):**
   - Dựng mô hình thử nghiệm Hybrid RAG (`ChromaDB`), tinh chỉnh prompt cho `qwen2.5:3b`, kiểm chứng giả thuyết **Primacy Label Bias** và sinh dữ liệu đánh giá chỉ trong vài ngày nhờ hệ sinh thái AI phong phú.
2. **Pure Rust (`Eldreda v3.0`) thắng ở Data Plane & Sản xuất (Production Systems Security):**
   - Nằm ngay tuyến đầu hứng bão log **hàng chục nghìn đến hàng triệu EPS** (`0.40 µs` P50, không dính Python GIL), an toàn bộ nhớ tuyệt đối (chống panic UTF-8/null port ICMP tại compile-time), hỗ trợ **Lock-Free Hot-Reload (`ArcSwap`)**, và đóng gói gọn thành **1 file binary `14.49 MB`** dễ dàng triển khai sang Edge Server hay Cloud ở Stage 3.
