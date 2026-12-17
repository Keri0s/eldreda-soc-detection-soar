use crate::detection::sigma::SigmaMatch;
use crate::ingest::queue::Priority;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicI64, Ordering};

/// Số host tối đa theo dõi đồng thời; vượt ngưỡng thì dọn host không còn tín hiệu trong cửa sổ.
pub const DEFAULT_MAX_TRACKED_HOSTS: usize = 10_000;
/// Số tín hiệu tối đa mỗi host (giữ các tín hiệu mới nhất).
pub const MAX_SIGNALS_PER_HOST: usize = 256;

/// Tín hiệu cảnh báo đã khớp Sigma trên một Host cụ thể (lưu tạm trong cửa sổ trượt 5 phút).
#[derive(Debug, Clone)]
pub struct HostSignal {
    pub event_id: String,
    pub timestamp: DateTime<Utc>,
    pub matched_source: String,
    pub mitre_technique: String,
    pub rule_title: String,
}

/// Sự cố xâm nhập đã được xác nhận nhờ ghép chuỗi đa nguồn (Network + Endpoint) trên cùng 1 Host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelatedIncident {
    pub host: String,
    pub verdict: String,
    pub priority: Priority,
    pub network_event_id: String,
    pub endpoint_event_id: String,
    pub attack_chain: Vec<String>,
    pub detected_at: DateTime<Utc>,
}

/// Bộ tương quan chuỗi tấn công đa nguồn (Cross-Source Attack Chain Correlator) trong cửa sổ 5 phút (`300s`).
pub struct CrossSourceCorrelator {
    window_secs: i64,
    host_windows: DashMap<String, Vec<HostSignal>>,
    max_hosts: usize,
    /// Mốc thời gian sự kiện lớn nhất đã thấy (giây Unix), dùng để dọn host không còn hoạt động.
    watermark_secs: AtomicI64,
}

impl CrossSourceCorrelator {
    pub fn new(window_secs: i64) -> Self {
        Self::with_max_hosts(window_secs, DEFAULT_MAX_TRACKED_HOSTS)
    }

    pub fn with_max_hosts(window_secs: i64, max_hosts: usize) -> Self {
        Self {
            window_secs,
            host_windows: DashMap::new(),
            max_hosts,
            watermark_secs: AtomicI64::new(i64::MIN),
        }
    }

    pub fn tracked_hosts(&self) -> usize {
        self.host_windows.len()
    }

    fn evict_if_over_capacity(&self) {
        if self.host_windows.len() <= self.max_hosts {
            return;
        }
        let watermark = self.watermark_secs.load(Ordering::Relaxed);
        self.host_windows.retain(|_, signals| {
            signals
                .iter()
                .any(|s| watermark.saturating_sub(s.timestamp.timestamp()) <= self.window_secs)
        });
        if self.host_windows.len() > self.max_hosts {
            self.host_windows.clear();
        }
    }

    /// **TODO #2 của bạn:** Nạp tín hiệu Sigma vào cửa sổ Host hiện tại và ghép chuỗi Kill Chain (`T1190` + `T1059.001`).
    ///
    /// Gợi ý từng bước:
    /// 1. Nếu `sigma_matches.is_empty()` ➔ `return None;` (không có khớp luật Sigma nào thì không cần lưu).
    /// 2. Lấy danh sách tín hiệu của Host (chuẩn hóa chữ thường):
    ///    `let mut signals = self.host_windows.entry(host.to_lowercase()).or_default();`
    /// 3. Dọn dẹp tín hiệu cũ quá `self.window_secs` để tránh rò rỉ RAM và ghép nhầm sự cố cũ:
    ///    `signals.retain(|s| (timestamp - s.timestamp).num_seconds().abs() <= self.window_secs);`
    /// 4. Đẩy từng `m` trong `sigma_matches` thành `HostSignal` vào `signals`:
    ///    ```rust,ignore
    ///    for m in sigma_matches {
    ///        signals.push(HostSignal {
    ///            event_id: event_id.to_string(),
    ///            timestamp,
    ///            matched_source: m.matched_source.clone(),
    ///            mitre_technique: m.mitre_technique.clone(),
    ///            rule_title: m.title.clone(),
    ///        });
    ///    }
    ///    ```
    /// 5. Tìm xem trên Host này có ĐỒNG THỜI:
    ///    - `net_hit`: `signals.iter().find(|s| s.matched_source == "suricata" && s.mitre_technique == "T1190")`
    ///    - `endp_hit`: `signals.iter().find(|s| s.matched_source == "sysmon_process" && s.mitre_technique == "T1059.001")`
    /// 6. Nếu `let (Some(net), Some(endp)) = (net_hit, endp_hit)`:
    ///    Trả về `Some(CorrelatedIncident { host: host.to_string(), verdict: "CONFIRMED_COMPROMISE".to_string(), priority: Priority::P0Critical, network_event_id: net.event_id.clone(), endpoint_event_id: endp.event_id.clone(), attack_chain: vec![net.mitre_technique.clone(), endp.mitre_technique.clone()], detected_at: timestamp })`
    ///    Ngược lại trả về `None`.
    pub fn ingest_and_correlate(
        &self,
        host: &str,
        timestamp: DateTime<Utc>,
        event_id: &str,
        sigma_matches: &[SigmaMatch],
    ) -> Option<CorrelatedIncident> {
        if sigma_matches.is_empty() {
            return None;
        }
        self.watermark_secs
            .fetch_max(timestamp.timestamp(), Ordering::Relaxed);
        let incident = self.correlate_host(host, timestamp, event_id, sigma_matches);
        self.evict_if_over_capacity();
        incident
    }

    fn correlate_host(
        &self,
        host: &str,
        timestamp: DateTime<Utc>,
        event_id: &str,
        sigma_matches: &[SigmaMatch],
    ) -> Option<CorrelatedIncident> {
        let mut signals = self.host_windows.entry(host.to_lowercase()).or_default();
        signals.retain(|s| (timestamp - s.timestamp).num_seconds().abs() <= self.window_secs);
        for m in sigma_matches {
            signals.push(HostSignal {
                event_id: event_id.to_string(),
                timestamp,
                matched_source: m.matched_source.clone(),
                mitre_technique: m.mitre_technique.clone(),
                rule_title: m.title.clone(),
            });
        }
        if signals.len() > MAX_SIGNALS_PER_HOST {
            let excess = signals.len() - MAX_SIGNALS_PER_HOST;
            signals.drain(..excess);
        }
        let net_hit = signals
            .iter()
            .find(|s| s.matched_source == "suricata" && s.mitre_technique == "T1190");
        let endp_hit = signals
            .iter()
            .find(|s| s.matched_source == "sysmon_process" && s.mitre_technique == "T1059.001");
        if let (Some(net), Some(endp)) = (net_hit, endp_hit) {
            Some(CorrelatedIncident {
                host: host.to_string(),
                verdict: "CONFIRMED_COMPROMISE".to_string(),
                priority: Priority::P0Critical,
                network_event_id: net.event_id.clone(),
                endpoint_event_id: endp.event_id.clone(),
                attack_chain: vec![net.mitre_technique.clone(), endp.mitre_technique.clone()],
                detected_at: timestamp,
            })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Severity;
    use chrono::Duration;

    fn make_match(source: &str, mitre: &str, title: &str) -> SigmaMatch {
        SigmaMatch {
            rule_id: format!("rule-{mitre}"),
            title: title.to_string(),
            mitre_technique: mitre.to_string(),
            severity: Severity::Critical,
            matched_source: source.to_string(),
        }
    }

    #[test]
    fn test_correlator_links_suricata_t1190_and_sysmon_t1059_within_5_minutes() {
        let corr = CrossSourceCorrelator::new(300);
        let t0 = Utc::now();

        let net_match = make_match("suricata", "T1190", "SQL Injection");
        let endp_match = make_match("sysmon_process", "T1059.001", "WebShell Encoded PS");

        // T+0s: Mới chỉ thấy SQLi trên mạng -> chưa đủ 2 tầng để kết luận Confirmed Compromise
        let first = corr.ingest_and_correlate("WEB-PROD-01", t0, "evt-net-01", &[net_match]);
        assert!(first.is_none());

        // T+4s: Sysmon trên chính host web-prod-01 nổ w3wp.exe -> powershell.exe -enc -> BẮT DÍNH!
        let incident = corr
            .ingest_and_correlate(
                "web-prod-01",
                t0 + Duration::seconds(4),
                "evt-sysmon-01",
                &[endp_match],
            )
            .expect("Phải ghép được chuỗi T1190 + T1059.001 trên cùng host trong 4 giây");

        assert_eq!(incident.verdict, "CONFIRMED_COMPROMISE");
        assert_eq!(incident.priority, Priority::P0Critical);
        assert_eq!(incident.network_event_id, "evt-net-01");
        assert_eq!(incident.endpoint_event_id, "evt-sysmon-01");
        assert_eq!(incident.attack_chain, vec!["T1190", "T1059.001"]);
    }

    #[test]
    fn test_correlator_ignores_different_hosts() {
        let corr = CrossSourceCorrelator::new(300);
        let t0 = Utc::now();

        let net_match = make_match("suricata", "T1190", "SQL Injection");
        let endp_match = make_match("sysmon_process", "T1059.001", "WebShell Encoded PS");

        assert!(corr
            .ingest_and_correlate("WEB-PROD-01", t0, "evt-net-01", &[net_match])
            .is_none());
        assert!(corr
            .ingest_and_correlate(
                "WS-HR-05",
                t0 + Duration::seconds(4),
                "evt-sysmon-02",
                &[endp_match]
            )
            .is_none());
    }

    #[test]
    fn test_correlator_expires_old_signals_after_5_minutes() {
        let corr = CrossSourceCorrelator::new(300);
        let t0 = Utc::now();

        let net_match = make_match("suricata", "T1190", "SQL Injection");
        let endp_match = make_match("sysmon_process", "T1059.001", "WebShell Encoded PS");

        assert!(corr
            .ingest_and_correlate("WEB-PROD-01", t0, "evt-net-01", &[net_match])
            .is_none());
        // Quá cửa sổ 300s (360s sau) -> tín hiệu T1190 cũ đã hết hạn, không ghép bừa
        assert!(corr
            .ingest_and_correlate(
                "WEB-PROD-01",
                t0 + Duration::seconds(360),
                "evt-sysmon-03",
                &[endp_match]
            )
            .is_none());
    }

    #[test]
    fn test_correlator_memory_bounded_by_hosts_and_signals_per_host() {
        let corr = CrossSourceCorrelator::with_max_hosts(300, 50);
        let t0 = Utc::now();
        let waf = make_match("waf_nginx", "T1190", "WAF probe");
        // Kẻ tấn công đổi tên host liên tục để làm phình bộ nhớ
        for i in 0..500 {
            corr.ingest_and_correlate(
                &format!("fake-host-{i}"),
                t0,
                "evt",
                std::slice::from_ref(&waf),
            );
            assert!(corr.tracked_hosts() <= 50);
        }
        // Một host bị dội 1.000 tín hiệu vẫn chỉ giữ MAX_SIGNALS_PER_HOST tín hiệu mới nhất
        let corr = CrossSourceCorrelator::new(300);
        for _ in 0..1_000 {
            corr.ingest_and_correlate("WEB-PROD-01", t0, "evt", std::slice::from_ref(&waf));
        }
        assert_eq!(
            corr.host_windows.get("web-prod-01").unwrap().len(),
            MAX_SIGNALS_PER_HOST
        );
    }
}
