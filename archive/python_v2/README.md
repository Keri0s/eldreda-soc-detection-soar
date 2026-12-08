# Lưu Trữ Lịch Sử: Eldreda v2.0 (Python 3.13 Prototype Baseline)

Thư mục này lưu giữ trọn vẹn phiên bản nền tảng **Eldreda v2.0 (Python 3.13)** đã hoàn thành ở Chặng 0 (`2026-11-27`) trước khi toàn bộ hệ thống chuyển sang kiến trúc **Wazuh SIEM/XDR + Eldreda Pure Rust v3.0 Sidecar (`eldreda/`)**.

## Giá trị bảo tồn của bản Python v2.0
- **Kiểm chứng khoa học SLM cục bộ trên RTX 3050 (4GB VRAM):** Qua 4 vòng tối ưu thực nghiệm (`v1 ➔ v4`) trên bộ 100 kịch bản Suricata Ground-Truth, nâng **F1 từ `83.72%` (`FNR 5.26%`) lên `100%` (`FNR 0%`)** trong ngân sách `2.90 GB VRAM` (`qwen2.5:3b` + CPU ONNX `ChromaDB` + BM25 RRF).
- **Đối chứng hiệu năng Python vs Pure Rust:** Là mốc tham chiếu trực tiếp cho báo cáo [python_vs_rust_benchmark.md](../../docs/reports/python_vs_rust_benchmark.md) (`56/56 pytest PASS`).

> **Lưu ý:** Mọi bài thực hành điều tra chuyên sâu (Wazuh SIEM, Threat Hunting) và phát triển tính năng mới từ nay chỉ thực hiện trên hệ thống chính ngoài thư mục gốc (`eldreda/`, `configs/`, `data/`, `docs/investigations/`), **không chỉnh sửa thêm trong `archive/python_v2/`**.
