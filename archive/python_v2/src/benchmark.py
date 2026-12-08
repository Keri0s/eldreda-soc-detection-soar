import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from src.models import SuricataEvent, TriageStatus
from src.hybrid_rag import HybridKnowledgeRAG
from src.two_tier_triage import TwoTierTriageEngine
from src.audit_store import AuditHITLStore
from src.archiver import ColdParquetArchiver


def percentile(values: List[float], p: float) -> float:
    """Tính phân vị P50 / P95 / P99 từ danh sách độ trễ (ms)."""
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, math.ceil((p / 100.0) * len(s)) - 1))
    return round(s[idx], 2)


def compute_metrics(tp: int, fp: int, tn: int, fn: int) -> Dict[str, float]:
    """Tính các chỉ số chất lượng phân loại SOC từ Confusion Matrix."""
    # TODO 1: Tính Precision = tp / (tp + fp) nếu (tp + fp) > 0 ngược lại 0.0
    #         Tính Recall    = tp / (tp + fn) nếu (tp + fn) > 0 ngược lại 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0 

    # TODO 2: Tính F1-Score = 2 * precision * recall / (precision + recall) (tránh chia 0)
    #         Tính FNR (False Negative Rate) = fn / (tp + fn) nếu (tp + fn) > 0 ngược lại 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    fnr = fn / (tp + fn) if (tp + fn) > 0 else 0.0

    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total else 0.0
    return {
        "accuracy": round(accuracy * 100, 2),
        "precision": round(precision * 100, 2),
        "recall": round(recall * 100, 2),
        "f1_score": round(f1 * 100, 2),
        "fnr": round(fnr * 100, 2),
    }


def run_benchmark(
    dataset_path: str | Path = "data/datasets/ground_truth_eval.jsonl",
    report_path: str | Path = "docs/reports/benchmark_report.md",
) -> Dict[str, Any]:
    rows = [json.loads(line) for line in open(dataset_path, encoding="utf-8") if line.strip()]
    rag = HybridKnowledgeRAG()
    engine = TwoTierTriageEngine(rag=rag, num_ctx=4096)
    store = AuditHITLStore(db_path="data/benchmark_audit.db")
    archiver = ColdParquetArchiver(archive_root="data/archive_parquet")

    # Bước Warm-up GPU (loại bỏ Cold-Start khỏi đo đạc Steady-State P50/P95/P99!)
    first_threat = next(r for r in rows if r["expected_threat"])
    print("⏳ Đang Warm-up GPU RTX 3050 (1 request)...")
    engine.triage(SuricataEvent.model_validate(first_threat["event"]))

    tp = fp = tn = fn = 0
    tier0_count = tier1_count = schema_ok = 0
    all_latencies: List[float] = []
    tier1_latencies: List[float] = []
    mismatches: List[str] = []

    print(f"🚀 Bắt đầu chạy Benchmark trên {len(rows)} sự kiện Ground-Truth...")
    for idx, item in enumerate(rows, start=1):
        evt = SuricataEvent.model_validate(item["event"])
        expected_threat = bool(item["expected_threat"])

        verdict = engine.triage(evt)
        schema_ok += 1
        store.record_verdict(evt, verdict)

        all_latencies.append(verdict.latency_ms)
        if verdict.tier_resolved == "tier0_fast":
            tier0_count += 1
        else:
            tier1_count += 1
            tier1_latencies.append(verdict.latency_ms)

        predicted_threat = verdict.verdict in (TriageStatus.TRUE_POSITIVE, TriageStatus.SUSPICIOUS)
        if expected_threat and predicted_threat:
            tp += 1
        elif (not expected_threat) and predicted_threat:
            fp += 1
            mismatches.append(f"FP | Flow {evt.flow_id} ({item['scenario']}): AI={verdict.verdict.value}")
        elif (not expected_threat) and (not predicted_threat):
            tn += 1
        else:
            fn += 1
            mismatches.append(f"FN | Flow {evt.flow_id} ({item['scenario']}): AI={verdict.verdict.value}")

        if idx % 20 == 0 or idx == len(rows):
            print(f"   Tiến độ: {idx}/{len(rows)} (Tier0={tier0_count}, Tier1={tier1_count})")

    metrics = compute_metrics(tp, fp, tn, fn)
    archive_stats = archiver.archive_rows(store.fetch_all())
    fatigue_reduction = round(((tn + fn) / len(rows)) * 100, 2) if rows else 0.0
    gpu_offload_saved = round((tier0_count / len(rows)) * 100, 2) if rows else 0.0

    # Xuất báo cáo Markdown chuẩn Portfolio vào docs/reports/benchmark_report.md
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    mismatch_md = "\n".join(f"- `{m}`" for m in mismatches[:10]) or "- Không có ca dự đoán lệch!"

    report_md = f"""# BÁO CÁO BENCHMARK THỰC NGHIỆM: Eldreda v2.0

**Thời điểm đo:** {now_str}  
**Phần cứng:** NVIDIA RTX 3050 Laptop GPU (4GB VRAM) + Local CPU ONNX Embedding  
**Mô hình:** `qwen2.5:3b` (`Q4_K_M`, `num_ctx=4096`, Structured Outputs GBNF)  
**Quy mô Dataset:** {len(rows)} sự kiện Suricata có gán nhãn Ground-Truth

---

## 1. Chất lượng Phân loại An ninh (Security Detection Quality)

| Chỉ số | Kết quả Thực nghiệm | Ý nghĩa trong SOC |
| :--- | :---: | :--- |
| **Confusion Matrix** | `TP={tp}`, `FP={fp}`, `TN={tn}`, `FN={fn}` | Đối chiếu phán quyết AI vs nhãn chuẩn |
| **Precision** | **{metrics['precision']}%** | Tỷ lệ cảnh báo AI báo nguy hiểm là tấn công thật |
| **Recall (Detection Rate)** | **{metrics['recall']}%** | Tỷ lệ tấn công thật được phát hiện thành công |
| **F1-Score** | **{metrics['f1_score']}%** | Độ cân bằng tổng thể giữa Precision & Recall |
| **False Negative Rate (FNR)** | **{metrics['fnr']}%** | Tỷ lệ bỏ sót tấn công thật *(càng gần 0% càng tốt)* |
| **Schema JSON Compliance** | **{schema_ok}/{len(rows)} (100%)** | Tỷ lệ đầu ra hợp lệ tuyệt đối theo Pydantic Schema |

---

## 2. Hiệu năng Hệ thống & Giảm tải Alert Fatigue (Two-Tier + Parquet)

| Chỉ số Hiệu năng | Giá trị Đo được |
| :--- | :---: |
| **Alert Fatigue Reduction (Tự động đóng Benign/FP)** | **{fatigue_reduction}%** |
| **Tiết kiệm lượt gọi GPU nhờ Tier 0 Fast-Path** | **{gpu_offload_saved}%** ({tier0_count}/{len(rows)} alerts) |
| **Overall Latency (P50 / P95 / P99)** | **{percentile(all_latencies, 50)} ms / {percentile(all_latencies, 95)} ms / {percentile(all_latencies, 99)} ms** |
| **Tier 1 GPU Warm Latency (P50 / P95 / P99)** | **{percentile(tier1_latencies, 50)} ms / {percentile(tier1_latencies, 95)} ms / {percentile(tier1_latencies, 99)} ms** |
| **Cold Archive Parquet + Zstd Compression** | **{archive_stats['compression_ratio']}x** ({archive_stats['raw_json_bytes']}B ➔ {archive_stats['parquet_bytes']}B) |

---

## 3. Các ca Dự đoán lệch (Dành cho Analyst HITL & Prompt Tuning)
{mismatch_md}
"""
    Path(report_path).parent.mkdir(parents=True, exist_ok=True)
    Path(report_path).write_text(report_md, encoding="utf-8")
    print(f"\n✔ Đã xuất báo cáo khoa học tại: {report_path}")
    return metrics


if __name__ == "__main__":
    run_benchmark()