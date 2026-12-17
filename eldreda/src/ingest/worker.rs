//! Worker nền của `eldreda serve`:
//! 1. Xả `PriorityAlertQueue` theo thứ tự P0 > P1 > P2 và ghi alert có bằng chứng (Sigma / correlation)
//!    vào `audit_verdicts` (hot audit store), để queue không giữ sự kiện trong RAM mãi mãi.
//! 2. Định kỳ ghi lại `waf_blocklist.conf` để lệnh chặn hết TTL thật sự biến mất khỏi Nginx
//!    (và dọn các dòng `deny` cũ còn sót trong file từ lần chạy trước).

use crate::ai::ollama::{TriagePriority, TriageVerdict, TriageVerdictStatus};
use crate::ingest::api::AppState;
use crate::ingest::queue::{PrioritizedAlert, Priority};
use chrono::Utc;
use std::sync::Arc;
use std::time::Duration;

pub const DRAIN_INTERVAL: Duration = Duration::from_millis(500);
pub const BLOCKLIST_SYNC_INTERVAL: Duration = Duration::from_secs(30);
/// Số alert tối đa xử lý mỗi lượt (tránh giữ CPU quá lâu khi bị bão).
pub const MAX_DRAIN_PER_TICK: usize = 10_000;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DrainStats {
    pub processed: usize,
    pub recorded: usize,
}

/// Verdict tất định cho alert chưa qua triage LLM: correlation = TRUE_POSITIVE, Sigma = SUSPICIOUS.
fn queued_alert_verdict(alert: &PrioritizedAlert) -> Option<TriageVerdict> {
    let priority = match alert.priority {
        Priority::P0Critical => TriagePriority::Critical,
        Priority::P1High => TriagePriority::High,
        Priority::P2Normal => TriagePriority::Medium,
    };
    let titles: Vec<String> = alert
        .sigma_matches
        .iter()
        .map(|m| m.title.clone())
        .collect();
    let (verdict, confidence_score, mitre_technique, summary) =
        if let Some(inc) = &alert.correlated_incident {
            (
                TriageVerdictStatus::TruePositive,
                0.99,
                inc.attack_chain.join(" -> "),
                format!("{} trên {}", inc.verdict, inc.host),
            )
        } else if !alert.sigma_matches.is_empty() {
            (
                TriageVerdictStatus::Suspicious,
                0.7,
                alert
                    .sigma_matches
                    .iter()
                    .map(|m| m.mitre_technique.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
                format!("Sigma: {}", titles.join("; ")),
            )
        } else {
            // Không có bằng chứng: không ghi audit (tránh làm đầy SQLite bằng traffic bình thường).
            return None;
        };
    Some(TriageVerdict {
        event_id: alert.event.event_id.clone(),
        verdict,
        priority,
        confidence_score,
        mitre_technique,
        summary,
        key_evidence: titles,
        recommended_action: "SOC Analyst xem xét theo thứ tự ưu tiên".to_string(),
        tier_resolved: "sigma_pir_queue".to_string(),
        pii_masked: false,
        latency_ms: 0.0,
    })
}

/// Xả tối đa `max_items` alert khỏi queue. Đồng bộ (SQLite), nên gọi trong `spawn_blocking`.
pub fn drain_queue_once(state: &AppState, max_items: usize) -> DrainStats {
    let mut stats = DrainStats::default();
    while stats.processed < max_items {
        let Some(alert) = state.queue.pop() else {
            break;
        };
        stats.processed += 1;
        if let Some(verdict) = queued_alert_verdict(&alert) {
            // record_verdict là append-only: lệnh chặn TSRO đã ghi trước đó cho cùng event_id được giữ nguyên.
            match state.audit_store.record_verdict(&alert.event, &verdict) {
                Ok(()) => stats.recorded += 1,
                Err(err) => eprintln!(
                    "[WORKER] Không ghi được audit {}: {err}",
                    alert.event.event_id
                ),
            }
        }
    }
    stats
}

pub async fn run_background_worker(state: Arc<AppState>) {
    let mut drain_tick = tokio::time::interval(DRAIN_INTERVAL);
    // Tick đầu tiên chạy ngay: dọn các dòng deny cũ trong file khi server vừa khởi động.
    let mut sync_tick = tokio::time::interval(BLOCKLIST_SYNC_INTERVAL);
    loop {
        tokio::select! {
            _ = drain_tick.tick() => {
                let s = Arc::clone(&state);
                if let Err(err) = tokio::task::spawn_blocking(move || drain_queue_once(&s, MAX_DRAIN_PER_TICK)).await {
                    eprintln!("[WORKER] drain task lỗi: {err}");
                }
            }
            _ = sync_tick.tick() => {
                if let Err(err) = state.soar_blocklist.sync_nginx_file(Utc::now()) {
                    eprintln!("[WORKER] Không ghi được waf_blocklist.conf: {err}");
                }
            }
        }
    }
}
