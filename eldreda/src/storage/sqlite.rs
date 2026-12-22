use crate::ai::ollama::{TriagePriority, TriageVerdict, TriageVerdictStatus};
use crate::domain::NormalizedSecurityEvent;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;

/// Nhãn SOC Analyst được phép ghi qua HITL override.
pub const OVERRIDE_LABELS: [&str; 4] = [
    "TRUE_POSITIVE",
    "FALSE_POSITIVE",
    "BENIGN_PROBE",
    "SUSPICIOUS",
];

pub fn is_valid_override_label(label: &str) -> bool {
    OVERRIDE_LABELS.contains(&label)
}

/// Bản ghi kiểm toán HITL (Human-in-the-Loop) lưu trong Hot SQLite để SOC Analyst tra cứu & sửa nhãn.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub event_id: String,
    pub timestamp: String,
    pub host: String,
    pub verdict: String,
    pub priority: String,
    pub confidence_score: f64,
    pub mitre_technique: String,
    pub summary: String,
    pub tier_resolved: String,
    pub pii_masked: bool,
    pub latency_ms: f64,
    pub analyst_override: Option<String>,
    pub analyst_note: Option<String>,
}

fn status_str(s: &TriageVerdictStatus) -> &'static str {
    match s {
        TriageVerdictStatus::TruePositive => "TRUE_POSITIVE",
        TriageVerdictStatus::FalsePositive => "FALSE_POSITIVE",
        TriageVerdictStatus::BenignProbe => "BENIGN_PROBE",
        TriageVerdictStatus::Suspicious => "SUSPICIOUS",
    }
}

fn priority_str(p: &TriagePriority) -> &'static str {
    match p {
        TriagePriority::Critical => "CRITICAL",
        TriagePriority::High => "HIGH",
        TriagePriority::Medium => "MEDIUM",
        TriagePriority::Low => "LOW",
    }
}

/// Kho lưu trữ nóng SQLite (bật chế độ WAL để đọc/ghi song song mượt mà).
pub struct SqliteAuditStore {
    conn: Mutex<Connection>,
}

impl SqliteAuditStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Không tạo được thư mục DB: {e}"))?;
            }
        }
        let conn = Connection::open(path_ref)
            .map_err(|e| format!("Không mở được SQLite '{}': {e}", path_ref.display()))?;
        // SQLite tự lùi về chế độ chỉ đọc khi không có quyền ghi file; khi đó mọi lệnh chặn và
        // rollback sẽ không ghi được audit. Dừng ngay thay vì chạy tiếp mà mất audit.
        if conn
            .is_readonly(rusqlite::DatabaseName::Main)
            .map_err(|e| format!("Không kiểm tra được quyền ghi SQLite: {e}"))?
        {
            return Err(format!(
                "SQLite '{}' chỉ đọc được với user hiện tại. Nếu file được tạo khi container còn chạy bằng root, \
                 đổi chủ sở hữu: docker run --rm -v ./data:/d alpine chown 10001:10001 /d/{}*",
                path_ref.display(),
                path_ref
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ));
        }
        Self::init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn open_in_memory() -> Result<Self, String> {
        let conn =
            Connection::open_in_memory().map_err(|e| format!("Lỗi SQLite in-memory: {e}"))?;
        Self::init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn init_schema(conn: &Connection) -> Result<(), String> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS audit_verdicts (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                host TEXT NOT NULL,
                verdict TEXT NOT NULL,
                priority TEXT NOT NULL,
                confidence_score REAL NOT NULL,
                mitre_technique TEXT NOT NULL,
                summary TEXT NOT NULL,
                tier_resolved TEXT NOT NULL,
                pii_masked INTEGER NOT NULL,
                latency_ms REAL NOT NULL,
                analyst_override TEXT,
                analyst_note TEXT
            );",
        )
        .map_err(|e| format!("Lỗi khởi tạo schema SQLite: {e}"))
    }

    /// Lưu hoặc cập nhật phán quyết AI vào bảng `audit_verdicts` bằng Parameterized SQL.
    pub fn record_verdict(
        &self,
        event: &NormalizedSecurityEvent,
        verdict: &TriageVerdict,
    ) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| format!("Lỗi khóa SQLite Mutex: {e}"))?;
        conn.execute(
            // Append-only: một event_id đã có trong audit không bao giờ bị ghi đè
            // (tránh xóa mất verdict cũ và analyst_override/analyst_note của HITL).
            "INSERT INTO audit_verdicts (
                event_id, timestamp, host, verdict, priority, confidence_score,
                mitre_technique, summary, tier_resolved, pii_masked, latency_ms,
                analyst_override, analyst_note
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, NULL)
            ON CONFLICT(event_id) DO NOTHING",
            params![
                event.event_id,
                event.timestamp.to_rfc3339(),
                event.host,
                status_str(&verdict.verdict),
                priority_str(&verdict.priority),
                verdict.confidence_score,
                verdict.mitre_technique,
                verdict.summary,
                verdict.tier_resolved,
                i32::from(verdict.pii_masked),
                verdict.latency_ms,
            ],
        )
        .map_err(|e| format!("Lỗi ghi audit_verdicts: {e}"))?;
        Ok(())
    }

    /// Đọc toàn bộ bản ghi kiểm toán hiện có trong SQLite để hiển thị hoặc kết xuất sang Cold Parquet.
    pub fn fetch_all(&self) -> Result<Vec<AuditRecord>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| format!("Lỗi khóa SQLite Mutex: {e}"))?;
        let mut stmt = conn
            .prepare(
                "SELECT event_id, timestamp, host, verdict, priority, confidence_score,
                        mitre_technique, summary, tier_resolved, pii_masked, latency_ms,
                        analyst_override, analyst_note
                 FROM audit_verdicts
                 ORDER BY timestamp ASC, event_id ASC",
            )
            .map_err(|e| format!("Lỗi chuẩn bị truy vấn SQLite: {e}"))?;

        let rows = stmt
            .query_map([], |row| {
                let pii_int: i32 = row.get(9)?;
                Ok(AuditRecord {
                    event_id: row.get(0)?,
                    timestamp: row.get(1)?,
                    host: row.get(2)?,
                    verdict: row.get(3)?,
                    priority: row.get(4)?,
                    confidence_score: row.get(5)?,
                    mitre_technique: row.get(6)?,
                    summary: row.get(7)?,
                    tier_resolved: row.get(8)?,
                    pii_masked: pii_int != 0,
                    latency_ms: row.get(10)?,
                    analyst_override: row.get(11)?,
                    analyst_note: row.get(12)?,
                })
            })
            .map_err(|e| format!("Lỗi đọc dòng SQLite: {e}"))?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("Lỗi giải mã row SQLite: {e}"))?);
        }
        Ok(out)
    }

    /// Ghi nhãn HITL của SOC Analyst bằng câu SQL có tham số (chống SQL injection).
    /// Nhãn phải thuộc `OVERRIDE_LABELS`; trả số dòng được cập nhật (0 nếu không có `event_id` này).
    pub fn apply_analyst_override(
        &self,
        event_id: &str,
        new_verdict: &str,
        note: &str,
    ) -> Result<usize, String> {
        if !is_valid_override_label(new_verdict) {
            return Err(format!("Nhãn override không hợp lệ: {new_verdict}"));
        }
        let conn = self
            .conn
            .lock()
            .map_err(|e| format!("Lỗi khóa SQLite Mutex: {e}"))?;
        let updated = conn.execute(
            "UPDATE audit_verdicts SET analyst_override = ?1, analyst_note = ?2 WHERE event_id = ?3",
            params![new_verdict, note, event_id],
        ).map_err(|e| format!("Lỗi cập nhật HITL override: {e}"))?;
        Ok(updated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Severity, WindowsSecurityEvent};
    use chrono::Utc;

    fn sample_event_and_verdict(event_id: &str) -> (NormalizedSecurityEvent, TriageVerdict) {
        let evt = NormalizedSecurityEvent {
            siem_mitre_ids: Vec::new(),
            event_id: event_id.to_string(),
            timestamp: Utc::now(),
            host: "WEB-PROD-01".to_string(),
            severity: Severity::Critical,
            payload: crate::domain::TelemetryPayload::WindowsSecurity(WindowsSecurityEvent {
                host: "WEB-PROD-01".to_string(),
                event_id: 4625,
                target_user: "Administrator".to_string(),
                src_ip: Some("185.220.101.5".to_string()),
                logon_type: Some(3),
            }),
        };
        let verdict = TriageVerdict {
            event_id: event_id.to_string(),
            verdict: TriageVerdictStatus::TruePositive,
            priority: TriagePriority::Critical,
            confidence_score: 0.98,
            mitre_technique: "T1110".to_string(),
            summary: "Brute-Force qua mạng nhắm vào Administrator".to_string(),
            key_evidence: vec!["EventID 4625".to_string(), "LogonType 3".to_string()],
            recommended_action: "Chặn IP nguồn ở Edge Firewall".to_string(),
            tier_resolved: "tier1_slm".to_string(),
            pii_masked: false,
            latency_ms: 42.5,
        };
        (evt, verdict)
    }

    #[test]
    fn test_sqlite_record_and_fetch_audit_verdict() {
        let store = SqliteAuditStore::open_in_memory().expect("Mở SQLite in-memory thất bại");
        let (evt, verdict) = sample_event_and_verdict("evt-sql-01");

        store.record_verdict(&evt, &verdict).expect("Lưu thất bại");
        let rows = store.fetch_all().expect("Đọc thất bại");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event_id, "evt-sql-01");
        assert_eq!(rows[0].verdict, "TRUE_POSITIVE");
        assert_eq!(rows[0].mitre_technique, "T1110");
        assert!(rows[0].analyst_override.is_none());
    }

    #[test]
    fn test_sqlite_hitl_analyst_override_valid_and_invalid() {
        let store = SqliteAuditStore::open_in_memory().expect("Mở SQLite in-memory thất bại");
        let (evt, verdict) = sample_event_and_verdict("evt-hitl-02");
        store.record_verdict(&evt, &verdict).unwrap();

        // Nhãn sai -> từ chối
        assert!(store
            .apply_analyst_override("evt-hitl-02", "HACKED_LABEL", "invalid")
            .is_err());

        // Nhãn đúng -> cập nhật 1 dòng
        let updated = store
            .apply_analyst_override("evt-hitl-02", "FALSE_POSITIVE", "Authorized Pentest Team")
            .expect("HITL override hợp lệ phải thành công");
        assert_eq!(updated, 1);

        let rows = store.fetch_all().unwrap();
        assert_eq!(rows[0].analyst_override.as_deref(), Some("FALSE_POSITIVE"));

        // Ghi lại cùng event_id (ví dụ sự kiện giả mạo trùng ID) không được xóa override của Analyst
        store.record_verdict(&evt, &verdict).unwrap();
        let rows = store.fetch_all().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].analyst_override.as_deref(), Some("FALSE_POSITIVE"));
        assert_eq!(
            rows[0].analyst_note.as_deref(),
            Some("Authorized Pentest Team")
        );
    }
}
