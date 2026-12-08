import asyncio
import gzip
import json
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException, Response
from pydantic import BaseModel
from prometheus_client import Counter, Gauge, Histogram, generate_latest, CONTENT_TYPE_LATEST

from src.models import SuricataEvent
from src.parser import EveJsonParser
from src.deduplicator import SlidingWindowDeduplicator
from src.queue_worker import AlertPriorityQueue
from src.hybrid_rag import HybridKnowledgeRAG
from src.two_tier_triage import TwoTierTriageEngine
from src.audit_store import AuditHITLStore

# --- Prometheus Metrics cho Grafana ---
METRIC_INGESTED = Counter("eldreda_alerts_ingested_total", "Tổng số cảnh báo nhận vào")
METRIC_DEDUPED = Counter("eldreda_alerts_deduplicated_total", "Tổng số cảnh báo trùng lặp bị gộp")
METRIC_VERDICTS = Counter("eldreda_triage_verdicts_total", "Phán quyết theo Verdict và Tier", ["verdict", "tier"])
METRIC_LATENCY = Histogram("eldreda_triage_latency_ms", "Độ trễ xử lý Triage (ms)", buckets=[1, 10, 100, 1000, 3000, 6000, 10000])
METRIC_QUEUE_PENDING = Gauge("eldreda_queue_pending", "Số cảnh báo đang chờ trong PriorityQueue")

deduplicator = SlidingWindowDeduplicator(window_seconds=60)
alert_queue = AlertPriorityQueue(maxsize=2000)
audit_store = AuditHITLStore(db_path="data/audit_hitl.db")
rag_engine = HybridKnowledgeRAG()
triage_engine = TwoTierTriageEngine(rag=rag_engine, num_ctx=4096)


async def _triage_worker_loop():
    """Worker chạy ngầm: Rút cảnh báo theo thứ tự P0 > P1 > P2 -> Triage -> Lưu SQLite -> Đẩy Prometheus."""
    while True:
        prio, event = await alert_queue.dequeue()
        METRIC_QUEUE_PENDING.set(alert_queue.qsize())
        try:
            # Chạy GPU/SLM trên thread riêng để không khóa event loop của FastAPI
            verdict = await asyncio.to_thread(triage_engine.triage, event)
            audit_store.record_verdict(event, verdict)
            METRIC_VERDICTS.labels(verdict=verdict.verdict.value, tier=verdict.tier_resolved).inc()
            METRIC_LATENCY.observe(verdict.latency_ms)
            print(
                f"   [TRIAGED P{prio} | {verdict.tier_resolved}] Flow {event.flow_id} -> "
                f"{verdict.verdict.value}/{verdict.priority.value} ({verdict.latency_ms} ms)"
            )
        except Exception as e:
            print(f"   [WORKER ERROR] Flow {event.flow_id}: {e}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    worker_task = asyncio.create_task(_triage_worker_loop())
    yield
    worker_task.cancel()


app = FastAPI(title="Eldreda Enterprise SOC Engine", version="2.0", lifespan=lifespan)


class FeedbackRequest(BaseModel):
    flow_id: int
    new_verdict: str  # TRUE_POSITIVE | FALSE_POSITIVE | BENIGN_PROBE | SUSPICIOUS
    note: str = ""


@app.get("/health")
async def health():
    return {"status": "ok", "service": "eldreda-soc-v2"}


@app.get("/metrics")
async def metrics():
    """Endpoint chuẩn cho Prometheus scrape mỗi 5 giây."""
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/api/v1/ingest")
async def ingest_alerts(request: Request):
    raw_body = await request.body()
    compressed_size = len(raw_body)
    if request.headers.get("content-encoding", "").lower() == "gzip":
        raw_body = gzip.decompress(raw_body)

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid JSON: {e}")

    records = payload if isinstance(payload, list) else [payload]
    enqueued_count = 0
    for rec in records:
        try:
            event = SuricataEvent.model_validate(rec)
            METRIC_INGESTED.inc()
            is_dup, _ = deduplicator.check_and_record(event)
            if not is_dup:
                await alert_queue.enqueue(event)
                enqueued_count += 1
            else:
                METRIC_DEDUPED.inc()
        except Exception as e:
            print(f"[SKIP] Event lỗi: {e}")

    METRIC_QUEUE_PENDING.set(alert_queue.qsize())
    return {"received": len(records), "enqueued": enqueued_count, "compressed_bytes": compressed_size}


@app.post("/api/v1/feedback")
async def submit_hitl_feedback(fb: FeedbackRequest):
    """Human-in-the-Loop: SOC Analyst sửa nhãn của AI lưu vào SQLite."""
    updated = audit_store.apply_analyst_override(fb.flow_id, fb.new_verdict, fb.note)
    if updated == 0:
        raise HTTPException(status_code=404, detail=f"Không tìm thấy flow_id={fb.flow_id} trong Audit DB")
    return {"status": "overridden", "flow_id": fb.flow_id, "new_verdict": fb.new_verdict}


@app.post("/api/v1/simulate-storm")
async def simulate_alert_storm(total_events: int = 50):
    """Nút Demo Phỏng vấn: Bắn nhanh một đợt bão cảnh báo hỗn hợp vào Pipeline để xem Grafana nhảy số."""
    events = EveJsonParser.parse_file(Path("data/sample_eve.json"))
    enqueued = 0
    for i in range(total_events):
        # 80% là nhiễu lặp (Nessus 404 / LFI 403), 20% là tấn công phức tạp (SQLi 200 / SSH)
        tpl = events[3] if i % 5 != 0 else (events[0] if i % 10 == 0 else events[2])
        evt = tpl.model_copy(update={"flow_id": 70000 + i, "src_port": 40000 + i})
        METRIC_INGESTED.inc()
        is_dup, _ = deduplicator.check_and_record(evt)
        if not is_dup:
            await alert_queue.enqueue(evt)
            enqueued += 1
        else:
            METRIC_DEDUPED.inc()
    METRIC_QUEUE_PENDING.set(alert_queue.qsize())
    return {"simulated": total_events, "enqueued_unique": enqueued, "dedup_pct": round(deduplicator.reduction_rate, 2)}


@app.get("/api/v1/stats")
async def get_stats():
    return {
        "total_received": deduplicator.total_received,
        "total_deduplicated": deduplicator.total_deduplicated,
        "dedup_reduction_pct": round(deduplicator.reduction_rate, 2),
        "pending_in_queue": alert_queue.qsize(),
    }