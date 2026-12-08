# BÁO CÁO BENCHMARK THỰC NGHIỆM: Eldreda v2.0

**Thời điểm đo:** 2026-11-26 17:47 UTC  
**Phần cứng:** NVIDIA RTX 3050 Laptop GPU (4GB VRAM) + Local CPU ONNX Embedding  
**Mô hình:** `qwen2.5:3b` (`Q4_K_M`, `num_ctx=4096`, Structured Outputs GBNF)  
**Quy mô Dataset:** 100 sự kiện Suricata có gán nhãn Ground-Truth

---

## 1. Chất lượng Phân loại An ninh (Security Detection Quality)

| Chỉ số | Kết quả Thực nghiệm | Ý nghĩa trong SOC |
| :--- | :---: | :--- |
| **Confusion Matrix** | `TP=19`, `FP=0`, `TN=81`, `FN=0` | Đối chiếu phán quyết AI vs nhãn chuẩn |
| **Precision** | **100.0%** | Tỷ lệ cảnh báo AI báo nguy hiểm là tấn công thật |
| **Recall (Detection Rate)** | **100.0%** | Tỷ lệ tấn công thật được phát hiện thành công |
| **F1-Score** | **100.0%** | Độ cân bằng tổng thể giữa Precision & Recall |
| **False Negative Rate (FNR)** | **0.0%** | Tỷ lệ bỏ sót tấn công thật *(càng gần 0% càng tốt)* |
| **Schema JSON Compliance** | **100/100 (100%)** | Tỷ lệ đầu ra hợp lệ tuyệt đối theo Pydantic Schema |

---

## 2. Hiệu năng Hệ thống & Giảm tải Alert Fatigue (Two-Tier + Parquet)

| Chỉ số Hiệu năng | Giá trị Đo được |
| :--- | :---: |
| **Alert Fatigue Reduction (Tự động đóng Benign/FP)** | **81.0%** |
| **Tiết kiệm lượt gọi GPU nhờ Tier 0 Fast-Path** | **81.0%** (81/100 alerts) |
| **Overall Latency (P50 / P95 / P99)** | **0.06 ms / 5823.15 ms / 6432.39 ms** |
| **Tier 1 GPU Warm Latency (P50 / P95 / P99)** | **4847.78 ms / 7028.1 ms / 7028.1 ms** |
| **Cold Archive Parquet + Zstd Compression** | **5.84x** (58506B ➔ 10024B) |

---

## 3. Các ca Dự đoán lệch (Dành cho Analyst HITL & Prompt Tuning)
- Không có ca dự đoán lệch!
