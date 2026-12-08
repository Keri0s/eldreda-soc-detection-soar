import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from src.models import SuricataEvent, TriageVerdict


class AuditHITLStore:
    """Hot Tier (SQLite): Lưu lịch sử Triage (Audit Trail) & Phản hồi sửa nhãn của Analyst (HITL)."""

    def __init__(self, db_path: str | Path = "data/audit_hitl.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS triage_audits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recorded_at TEXT NOT NULL,
                    flow_id INTEGER NOT NULL,
                    src_ip TEXT NOT NULL,
                    dest_ip TEXT NOT NULL,
                    signature_id INTEGER NOT NULL,
                    signature_name TEXT NOT NULL,
                    tier_resolved TEXT NOT NULL,
                    ai_verdict TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    confidence_score REAL NOT NULL,
                    latency_ms REAL NOT NULL,
                    pii_masked INTEGER NOT NULL,
                    summary TEXT NOT NULL,
                    analyst_override TEXT DEFAULT NULL,
                    override_note TEXT DEFAULT NULL
                )
            """)

    def record_verdict(self, event: SuricataEvent, verdict: TriageVerdict) -> int:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO triage_audits (
                    recorded_at, flow_id, src_ip, dest_ip, signature_id, signature_name,
                    tier_resolved, ai_verdict, priority, confidence_score, latency_ms,
                    pii_masked, summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_iso, event.flow_id, event.src_ip, event.dest_ip,
                    event.alert.signature_id, event.alert.signature,
                    verdict.tier_resolved, verdict.verdict.value, verdict.priority.value,
                    verdict.confidence_score, verdict.latency_ms,
                    1 if verdict.pii_masked else 0, verdict.summary,
                ),
            )
            return int(cur.lastrowid)

    def apply_analyst_override(self, flow_id: int, new_verdict: str, note: str = "") -> int:
        """Human-in-the-Loop: SOC Analyst ghi đè phán quyết AI khi phát hiện AI chấm lệch."""
        with self._connect() as conn:
            # TODO 1: Viết câu lệnh SQL UPDATE cập nhật cột analyst_override = ?, override_note = ?
            #         cho các dòng có WHERE flow_id = ?
            cur = conn.execute(
                "UPDATE triage_audits SET analyst_override = ?, override_note = ? WHERE flow_id = ?",
                (new_verdict, note, flow_id),
            )
            return cur.rowcount

    def fetch_all(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM triage_audits ORDER BY id ASC").fetchall()
            return [dict(r) for r in rows]