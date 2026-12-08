from pathlib import Path
from src.parser import EveJsonParser
from src.models import TriageVerdict, TriageStatus, PriorityLevel
from src.audit_store import AuditHITLStore
from src.archiver import ColdParquetArchiver


def test_sqlite_audit_and_hitl_override(tmp_path):
    """Lưu Hot Audit vào SQLite -> Analyst Override Flow 1003 từ TRUE_POSITIVE về BENIGN_PROBE."""
    events = EveJsonParser.parse_file(Path("data/sample_eve.json"))
    lfi_evt = events[2]  # Flow 1003 (HTTP 403 WAF blocked)

    store = AuditHITLStore(db_path=tmp_path / "audit.db")
    ai_verdict = TriageVerdict(
        event_flow_id=lfi_evt.flow_id,
        signature_id=lfi_evt.alert.signature_id,
        signature_name=lfi_evt.alert.signature,
        verdict=TriageStatus.TRUE_POSITIVE,
        priority=PriorityLevel.HIGH,
        confidence_score=0.82,
        summary="AI chấm hơi nhạy ở ca 403.",
        recommended_action="Kiểm tra thêm.",
        tier_resolved="tier1_slm",
        latency_ms=5054.9,
    )
    store.record_verdict(lfi_evt, ai_verdict)

    updated = store.apply_analyst_override(1003, "BENIGN_PROBE", "Đã bị WAF chặn HTTP 403")
    assert updated == 1

    rows = store.fetch_all()
    assert len(rows) == 1
    assert rows[0]["ai_verdict"] == "TRUE_POSITIVE"
    assert rows[0]["analyst_override"] == "BENIGN_PROBE"


def test_parquet_zstd_compression_and_duckdb_query(tmp_path):
    """Nén 500 bản ghi sang Cold Parquet+Zstd (> 5x compression) & truy vấn SQL trực tiếp bằng DuckDB."""
    events = EveJsonParser.parse_file(Path("data/sample_eve.json"))
    store = AuditHITLStore(db_path=tmp_path / "audit.db")

    for i in range(500):
        evt = events[0 if i < 50 else 3].model_copy(update={"flow_id": 2000 + i})
        is_tp = i < 50
        v = TriageVerdict(
            event_flow_id=evt.flow_id,
            signature_id=evt.alert.signature_id,
            signature_name=evt.alert.signature,
            verdict=TriageStatus.TRUE_POSITIVE if is_tp else TriageStatus.FALSE_POSITIVE,
            priority=PriorityLevel.CRITICAL if is_tp else PriorityLevel.LOW,
            confidence_score=0.96,
            summary="SQLi lộ dữ liệu" if is_tp else "Nessus 404 nội bộ",
            recommended_action="Block IP" if is_tp else "Đóng cảnh báo",
            tier_resolved="tier1_slm" if is_tp else "tier0_fast",
            latency_ms=4800.0 if is_tp else 0.05,
        )
        store.record_verdict(evt, v)

    # Giả lập Analyst sửa 1 ca TP (flow 2000) thành BENIGN_PROBE
    store.apply_analyst_override(2000, "BENIGN_PROBE", "False alarm test")

    archiver = ColdParquetArchiver(archive_root=tmp_path / "parquet")
    stats = archiver.archive_rows(store.fetch_all(), partition_date="2026-11-26")

    assert stats["rows_archived"] == 500
    assert stats["compression_ratio"] >= 5.0  # Nén Zstd cực mạnh!

    summary = {r["final_verdict"]: r["total_alerts"] for r in archiver.query_verdict_summary()}
    assert summary["FALSE_POSITIVE"] == 450
    assert summary["TRUE_POSITIVE"] == 49
    assert summary["BENIGN_PROBE"] == 1