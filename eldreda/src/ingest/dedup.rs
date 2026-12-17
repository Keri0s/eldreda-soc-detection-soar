use crate::domain::{NormalizedSecurityEvent, TelemetryPayload};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// Bộ lọc trùng lặp cửa sổ trượt (Sliding-Window Deduplicator) dùng `DashMap` lock-free theo shard.
/// Giúp giảm 80–98% bão cảnh báo lặp (Alert Storm) trước khi đẩy vào Sigma/SLM.
pub struct Deduplicator {
    window_secs: i64,
    seen: DashMap<String, DateTime<Utc>>,
    total_received: AtomicU64,
    total_deduplicated: AtomicU64,
}

impl Deduplicator {
    pub fn new(window_secs: i64) -> Self {
        Self {
            window_secs,
            seen: DashMap::new(),
            total_received: AtomicU64::new(0),
            total_deduplicated: AtomicU64::new(0),
        }
    }

    /// Sinh dấu vân tay (fingerprint) bất biến cho sự kiện — cố ý BỎ QUA `flow_id` và `src_port`
    /// vì cùng một kẻ tấn công bắn lặp 50 request sẽ đổi port nguồn và `flow_id` mỗi lần.
    pub fn fingerprint(event: &NormalizedSecurityEvent) -> String {
        match &event.payload {
            TelemetryPayload::SuricataNetwork(a) => {
                format!(
                    "suricata:{}:{}:{}:{:?}",
                    a.src_ip, a.dest_ip, a.signature_id, a.http_status
                )
            }
            TelemetryPayload::WindowsSysmonProcess(p) => {
                format!(
                    "sysmon_proc:{}:{}:{}:{}",
                    p.host.to_lowercase(),
                    p.parent_image.to_lowercase(),
                    p.image.to_lowercase(),
                    p.command_line
                )
            }
            TelemetryPayload::WindowsSysmonNetwork(n) => {
                format!(
                    "sysmon_net:{}:{}:{}:{}",
                    n.host.to_lowercase(),
                    n.image.to_lowercase(),
                    n.dest_ip,
                    n.dest_port
                )
            }
            TelemetryPayload::WindowsSecurity(w) => {
                format!(
                    "winsec:{}:{}:{}:{:?}",
                    w.host.to_lowercase(),
                    w.event_id,
                    w.target_user.to_lowercase(),
                    w.src_ip
                )
            }
            TelemetryPayload::CowrieHoneypot(c) => {
                format!("cowrie:{}:{}:{:?}", c.src_ip, c.eventid, c.input)
            }
            TelemetryPayload::WafNginxEvent(w) => {
                format!("waf:{}:{}:{}:{}", w.src_ip, w.method, w.uri, w.status)
            }
            TelemetryPayload::AwsCloudTrail(ct) => {
                format!(
                    "aws_ct:{}:{}:{}:{}",
                    ct.aws_region, ct.event_source, ct.event_name, ct.source_ip_address
                )
            }
        }
    }

    /// **TODO #1 của bạn:** Kiểm tra sự kiện đã xuất hiện trong `window_secs` chưa; nếu chưa thì ghi nhận mới.
    ///
    /// **Cảnh báo kỹ thuật cực quan trọng về `DashMap`:**
    /// KHÔNG BAO GIỜ gọi `self.seen.insert(...)` trong khi biến `Ref` từ `self.seen.get(&key)` còn đang sống!
    /// (Nếu cùng luồng vừa giữ khóa đọc `get`, vừa xin khóa ghi `insert` vào đúng shard đó -> **Self-Deadlock treo cứng**!)
    ///
    /// Gợi ý từng bước:
    /// 1. Tăng bộ đếm nhận: `self.total_received.fetch_add(1, Ordering::Relaxed);`
    /// 2. Lấy `let key = Self::fingerprint(event);` và `let now = event.timestamp;`
    /// 3. Bọc `self.seen.get(&key)` trong một cặp ngoặc `{ ... }` riêng để giải phóng khóa đọc ngay sau khi tính xong `is_dup`:
    ///    ```rust,ignore
    ///    let is_dup = {
    ///        if let Some(last_seen) = self.seen.get(&key) {
    ///            let elapsed = (now - *last_seen).num_seconds();
    ///            elapsed >= 0 && elapsed < self.window_secs
    ///        } else {
    ///            false
    ///        }
    ///    };
    ///    ```
    /// 4. Nếu `is_dup`: tăng `self.total_deduplicated.fetch_add(1, Ordering::Relaxed);` rồi `return true;`.
    ///    Ngược lại: `self.seen.insert(key, now);` rồi trả về `false`.
    pub fn check_and_record(&self, event: &NormalizedSecurityEvent) -> bool {
        self.total_received.fetch_add(1, Ordering::Relaxed);
        let key = Self::fingerprint(event);
        let now = event.timestamp;
        let is_dup = {
            if let Some(last_seen) = self.seen.get(&key) {
                let elapsed = (now - *last_seen).num_seconds();
                elapsed >= 0 && elapsed < self.window_secs
            } else {
                false
            }
        };
        if is_dup {
            self.total_deduplicated.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        self.seen.insert(key, now);
        false
    }
    pub fn total_received(&self) -> u64 {
        self.total_received.load(Ordering::Relaxed)
    }

    pub fn total_deduplicated(&self) -> u64 {
        self.total_deduplicated.load(Ordering::Relaxed)
    }

    /// Tỷ lệ phần trăm (%) số lượng cảnh báo đã được cắt giảm.
    pub fn reduction_rate(&self) -> f64 {
        let total = self.total_received();
        if total == 0 {
            return 0.0;
        }
        (self.total_deduplicated() as f64 / total as f64) * 100.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Severity, SuricataAlert};
    use chrono::Duration;

    fn make_sqli_event(flow_id: u64, src_port: u16, ts: DateTime<Utc>) -> NormalizedSecurityEvent {
        NormalizedSecurityEvent {
            siem_mitre_ids: Vec::new(),
            event_id: format!("evt-{flow_id}"),
            timestamp: ts,
            host: "WEB-PROD-01".to_string(),
            severity: Severity::Critical,
            payload: TelemetryPayload::SuricataNetwork(SuricataAlert {
                flow_id,
                src_ip: "198.51.100.45".to_string(),
                src_port: Some(src_port),
                dest_ip: "10.0.1.15".to_string(),
                dest_port: Some(80),
                proto: "TCP".to_string(),
                signature_id: 2100498,
                signature: "GPL SQL Injection Attempt".to_string(),
                http_status: Some(200),
                payload_printable: None,
                http_url: Some("/search?q=%27".to_string()),
                http_user_agent: Some("sqlmap/1.8".to_string()),
            }),
        }
    }

    #[test]
    fn test_dedup_drops_alert_storm_within_60s_window() {
        let dedup = Deduplicator::new(60);
        let base_ts = Utc::now();

        let mut passed = 0;
        for i in 0..50u64 {
            let evt = make_sqli_event(
                1000 + i,
                40000 + i as u16,
                base_ts + Duration::seconds((i % 10) as i64),
            );
            if !dedup.check_and_record(&evt) {
                passed += 1;
            }
        }

        assert_eq!(
            passed, 1,
            "50 gói lặp trong 10s chỉ được phép cho lọt 1 gói đại diện"
        );
        assert_eq!(dedup.total_received(), 50);
        assert_eq!(dedup.total_deduplicated(), 49);
        assert!((dedup.reduction_rate() - 98.0).abs() < 0.01);
    }

    #[test]
    fn test_dedup_allows_same_alert_after_window_expires() {
        let dedup = Deduplicator::new(60);
        let t0 = Utc::now();

        let first = make_sqli_event(1, 41001, t0);
        let second_within_window = make_sqli_event(2, 41002, t0 + Duration::seconds(30));
        let third_after_window = make_sqli_event(3, 41003, t0 + Duration::seconds(65));

        assert!(
            !dedup.check_and_record(&first),
            "Lần đầu tiên phải được ghi nhận"
        );
        assert!(
            dedup.check_and_record(&second_within_window),
            "Sau 30s vẫn trong cửa sổ 60s -> bị drop"
        );
        assert!(
            !dedup.check_and_record(&third_after_window),
            "Sau 65s đã hết cửa sổ -> phải cho đi tiếp"
        );
    }
}
