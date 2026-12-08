use std::sync::atomic::{AtomicU64, Ordering};

/// Bộ đếm Prometheus Lock-Free (`AtomicU64`) — tương thích trực tiếp với Grafana Dashboard hiện tại.
pub struct EldredaMetrics {
    pub sigma_matches_total: AtomicU64,
    pub correlated_incidents_total: AtomicU64,
    pub tier0_resolved_total: AtomicU64,
    pub tier1_resolved_total: AtomicU64,
}

impl EldredaMetrics {
    pub fn new() -> Self {
        Self {
            sigma_matches_total: AtomicU64::new(0),
            correlated_incidents_total: AtomicU64::new(0),
            tier0_resolved_total: AtomicU64::new(0),
            tier1_resolved_total: AtomicU64::new(0),
        }
    }

    pub fn inc_sigma(&self, n: u64) {
        self.sigma_matches_total.fetch_add(n, Ordering::Relaxed);
    }

    pub fn inc_correlated(&self, n: u64) {
        self.correlated_incidents_total
            .fetch_add(n, Ordering::Relaxed);
    }

    pub fn inc_tier0(&self) {
        self.tier0_resolved_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_tier1(&self) {
        self.tier1_resolved_total.fetch_add(1, Ordering::Relaxed);
    }

    /// **TODO #3 của bạn:** Kết xuất toàn bộ chỉ số theo định dạng chuẩn Prometheus Text Exposition (`0.0.4`).
    ///
    /// Gợi ý từng bước:
    /// 1. Đọc 4 bộ đếm từ `self` bằng `.load(Ordering::Relaxed)`:
    ///    `sigma`, `correlated`, `tier0`, `tier1`.
    /// 2. Dùng `format!(...)` tạo văn bản theo mẫu chuẩn Prometheus (mỗi metric có `# HELP`, `# TYPE`, và dòng giá trị):
    ///    ```rust,ignore
    ///    format!(
    ///        "# HELP eldreda_alerts_ingested_total Total security events ingested\n\
    ///         # TYPE eldreda_alerts_ingested_total counter\n\
    ///         eldreda_alerts_ingested_total {ingested}\n\
    ///         # HELP eldreda_alerts_deduplicated_total Duplicate events dropped by DashMap\n\
    ///         # TYPE eldreda_alerts_deduplicated_total counter\n\
    ///         eldreda_alerts_deduplicated_total {deduplicated}\n\
    ///         # HELP eldreda_sigma_matches_total Multi-source Sigma rule hits\n\
    ///         # TYPE eldreda_sigma_matches_total counter\n\
    ///         eldreda_sigma_matches_total {sigma}\n\
    ///         # HELP eldreda_correlated_incidents_total Cross-source P0 compromise incidents\n\
    ///         # TYPE eldreda_correlated_incidents_total counter\n\
    ///         eldreda_correlated_incidents_total {correlated}\n\
    ///         # HELP eldreda_tier0_resolved_total Alerts resolved deterministically at Tier 0\n\
    ///         # TYPE eldreda_tier0_resolved_total counter\n\
    ///         eldreda_tier0_resolved_total {tier0}\n\
    ///         # HELP eldreda_tier1_resolved_total Alerts analyzed by Tier 1 SLM\n\
    ///         # TYPE eldreda_tier1_resolved_total counter\n\
    ///         eldreda_tier1_resolved_total {tier1}\n\
    ///         # HELP eldreda_queue_pending Alerts currently waiting in PriorityAlertQueue\n\
    ///         # TYPE eldreda_queue_pending gauge\n\
    ///         eldreda_queue_pending {queue_pending}\n"
    ///    )
    ///    ```
    pub fn render_prometheus(
        &self,
        ingested: u64,
        deduplicated: u64,
        queue_pending: usize,
    ) -> String {
        let sigma = self.sigma_matches_total.load(Ordering::Relaxed);
        let correlated = self.correlated_incidents_total.load(Ordering::Relaxed);
        let tier0 = self.tier0_resolved_total.load(Ordering::Relaxed);
        let tier1 = self.tier1_resolved_total.load(Ordering::Relaxed);

        format!(
            "# HELP eldreda_alerts_ingested_total Total security events ingested\n\
             # TYPE eldreda_alerts_ingested_total counter\n\
             eldreda_alerts_ingested_total {ingested}\n\
             # HELP eldreda_alerts_deduplicated_total Duplicate events dropped by DashMap\n\
             # TYPE eldreda_alerts_deduplicated_total counter\n\
             eldreda_alerts_deduplicated_total {deduplicated}\n\
             # HELP eldreda_sigma_matches_total Multi-source Sigma rule hits\n\
             # TYPE eldreda_sigma_matches_total counter\n\
             eldreda_sigma_matches_total {sigma}\n\
             # HELP eldreda_correlated_incidents_total Cross-source P0 compromise incidents\n\
             # TYPE eldreda_correlated_incidents_total counter\n\
             eldreda_correlated_incidents_total {correlated}\n\
             # HELP eldreda_tier0_resolved_total Alerts resolved deterministically at Tier 0\n\
             # TYPE eldreda_tier0_resolved_total counter\n\
             eldreda_tier0_resolved_total {tier0}\n\
             # HELP eldreda_tier1_resolved_total Alerts analyzed by Tier 1 SLM\n\
             # TYPE eldreda_tier1_resolved_total counter\n\
             eldreda_tier1_resolved_total {tier1}\n\
             # HELP eldreda_queue_pending Alerts currently waiting in PriorityAlertQueue\n\
             # TYPE eldreda_queue_pending gauge\n\
             eldreda_queue_pending {queue_pending}\n"
        )
    }
}

impl Default for EldredaMetrics {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prometheus_metrics_renders_valid_exposition_format() {
        let metrics = EldredaMetrics::new();
        metrics.inc_sigma(5);
        metrics.inc_correlated(1);
        metrics.inc_tier0();
        metrics.inc_tier0();
        metrics.inc_tier1();

        let body = metrics.render_prometheus(100, 82, 4);
        assert!(body.contains("# TYPE eldreda_alerts_ingested_total counter"));
        assert!(body.contains("eldreda_alerts_ingested_total 100"));
        assert!(body.contains("eldreda_alerts_deduplicated_total 82"));
        assert!(body.contains("eldreda_sigma_matches_total 5"));
        assert!(body.contains("eldreda_correlated_incidents_total 1"));
        assert!(body.contains("eldreda_tier0_resolved_total 2"));
        assert!(body.contains("eldreda_tier1_resolved_total 1"));
        assert!(body.contains("# TYPE eldreda_queue_pending gauge"));
        assert!(body.contains("eldreda_queue_pending 4"));
    }
}
