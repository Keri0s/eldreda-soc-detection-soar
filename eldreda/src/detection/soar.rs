use crate::detection::policy::CompiledTier0Policy;
use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;

/// Một bản ghi chặn IP đang hiệu lực trong SOAR Active Containment (kèm TTL tự hết hạn).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockEntry {
    pub ip: String,
    pub reason: String,
    pub source_rule: String,
    /// `event_id` của sự kiện đã gây ra lệnh chặn (để HITL rollback phải khớp đúng sự kiện).
    #[serde(default)]
    pub source_event_id: String,
    pub blocked_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Kết quả kiểm chứng sau khi hoàn tác (Rollback) lệnh chặn trên SOAR / WAF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackVerification {
    pub ip: String,
    pub was_blocked: bool,
    pub still_blocked_after_rollback: bool,
    pub rollback_reason: String,
    pub verified_at: DateTime<Utc>,
}

/// Bộ máy SOAR Active Containment: sinh rule `deny <IP>;` cho Nginx Edge WAF và chống Self-DoS.
pub struct SoarBlocklist {
    entries: DashMap<String, BlockEntry>,
    waf_conf_path: Option<PathBuf>,
}

impl SoarBlocklist {
    pub fn new(waf_conf_path: Option<PathBuf>) -> Self {
        Self {
            entries: DashMap::new(),
            waf_conf_path,
        }
    }

    /// **TODO #1 của bạn:** Chặn IP kẻ tấn công kèm hàng rào chống Self-DoS và bắt buộc TTL.
    ///
    /// Gợi ý từng bước:
    /// 1. Parse địa chỉ IP để kiểm tra hợp lệ:
    ///    `let parsed_ip: IpAddr = ip.parse().map_err(|e| format!("IP không hợp lệ '{ip}': {e}"))?;`
    /// 2. Chống Self-DoS #1 — Không bao giờ chặn loopback (`127.0.0.1`, `::1`) hay unspecified (`0.0.0.0`):
    ///    `if parsed_ip.is_loopback() || parsed_ip.is_unspecified() { return Ok(false); }`
    /// 3. Chống Self-DoS #2 — Không bao giờ chặn dải máy quét nội bộ được cấp phép trong Policy:
    ///    `if policy.authorized_scanners.iter().any(|net| net.contains(&parsed_ip)) { return Ok(false); }`
    /// 4. Bắt buộc phải có thời hạn TTL dương (tránh khóa vĩnh viễn IP động/CGNAT):
    ///    `if ttl_secs <= 0 { return Err("TTL phải > 0 giây để tránh chặn vĩnh viễn IP động!".to_string()); }`
    /// 5. Tạo `BlockEntry` (với `expires_at: now + Duration::seconds(ttl_secs)`), lưu vào `self.entries.insert(ip.to_string(), entry);`,
    ///    gọi `self.sync_nginx_file(now)?;` rồi trả về `Ok(true)`.
    pub fn block_ip(
        &self,
        ip: &str,
        reason: &str,
        source_rule: &str,
        ttl_secs: i64,
        now: DateTime<Utc>,
        policy: &CompiledTier0Policy,
    ) -> Result<bool, String> {
        let blocked =
            self.block_ip_for_event(ip, reason, source_rule, "", ttl_secs, now, policy)?;
        if blocked {
            self.sync_nginx_file(now)?;
        }
        Ok(blocked)
    }

    /// Như `block_ip` nhưng ghi lại `source_event_id` và **không** ghi file ngay:
    /// ingest gọi `sync_nginx_file` đúng 1 lần sau mỗi batch (tránh ghi lại toàn bộ file cho từng sự kiện).
    #[allow(clippy::too_many_arguments)]
    pub fn block_ip_for_event(
        &self,
        ip: &str,
        reason: &str,
        source_rule: &str,
        source_event_id: &str,
        ttl_secs: i64,
        now: DateTime<Utc>,
        policy: &CompiledTier0Policy,
    ) -> Result<bool, String> {
        let parsed_ip: IpAddr = ip
            .parse()
            .map_err(|e| format!("IP không hợp lệ '{ip}': {e}"))?;
        if parsed_ip.is_loopback() || parsed_ip.is_unspecified() {
            return Ok(false);
        }
        if policy
            .authorized_scanners
            .iter()
            .any(|net| net.contains(&parsed_ip))
        {
            return Ok(false);
        }
        if ttl_secs <= 0 {
            return Err("TTL phải > 0 giây để tránh chặn vĩnh viễn IP động!".to_string());
        }
        let normalized_ip = parsed_ip.to_string();
        let entry = BlockEntry {
            ip: normalized_ip.clone(),
            reason: reason.to_string(),
            source_rule: source_rule.to_string(),
            source_event_id: source_event_id.to_string(),
            blocked_at: now,
            expires_at: now + Duration::seconds(ttl_secs),
        };
        self.entries.insert(normalized_ip, entry);
        Ok(true)
    }

    /// `event_id` đã gây ra lệnh chặn đang hiệu lực cho IP này (None nếu không bị chặn / đã hết hạn).
    pub fn source_event_of(&self, ip: &str, now: DateTime<Utc>) -> Option<String> {
        let normalized_ip = ip.parse::<IpAddr>().ok()?.to_string();
        self.entries
            .get(&normalized_ip)
            .filter(|entry| now < entry.expires_at)
            .map(|entry| entry.source_event_id.clone())
    }

    /// **TODO #2 của bạn:** Kiểm tra tại thời điểm `now` IP này có đang bị chặn (chưa hết hạn TTL) hay không.
    ///
    /// Gợi ý từng bước:
    /// ```rust,ignore
    /// if let Some(entry) = self.entries.get(ip) {
    ///     now < entry.expires_at
    /// } else {
    ///     false
    /// }
    /// ```
    pub fn is_blocked(&self, ip: &str, now: DateTime<Utc>) -> bool {
        if let Some(entry) = self.entries.get(ip) {
            now < entry.expires_at
        } else {
            false
        }
    }

    /// **TODO #2 (Lab C.2) của bạn:** Gỡ chặn IP khi SOC Analyst đánh dấu `FALSE_POSITIVE` / `BENIGN_PROBE` (HITL Rollback)
    /// và kiểm chứng lại ngay rằng file `waf_blocklist.conf` đã sạch IP đó (*TSRO Outcome Verification*).
    ///
    /// Gợi ý từng bước:
    /// 1. Parse & chuẩn hóa IP:
    ///    `let normalized_ip = ip.parse::<IpAddr>().map_err(|e| format!("IP không hợp lệ '{ip}': {e}"))?.to_string();`
    /// 2. Gỡ bản ghi khỏi `DashMap`:
    ///    `let was_blocked = self.entries.remove(&normalized_ip).is_some();`
    /// 3. Đồng bộ lại file `waf_blocklist.conf` để Nginx Edge WAF lập tức mở khóa:
    ///    `self.sync_nginx_file(now)?;`
    /// 4. Kiểm chứng lại trạng thái sau hoàn tác:
    ///    `let still_blocked_after_rollback = self.is_blocked(&normalized_ip, now);`
    /// 5. Trả về `Ok(RollbackVerification { ip: normalized_ip, was_blocked, still_blocked_after_rollback, rollback_reason: rollback_reason.to_string(), verified_at: now })`.
    pub fn unblock_ip(
        &self,
        ip: &str,
        rollback_reason: &str,
        now: DateTime<Utc>,
    ) -> Result<RollbackVerification, String> {
        let normalized_ip = ip
            .parse::<IpAddr>()
            .map_err(|e| format!("IP không hợp lệ '{ip}': {e}"))?
            .to_string();
        let was_blocked = self.entries.remove(&normalized_ip).is_some();
        self.sync_nginx_file(now)?;
        let still_blocked_after_rollback = self.is_blocked(&normalized_ip, now);
        Ok(RollbackVerification {
            ip: normalized_ip,
            was_blocked,
            still_blocked_after_rollback,
            rollback_reason: rollback_reason.to_string(),
            verified_at: now,
        })
    }

    /// Trả về danh sách các IP đang bị chặn còn hiệu lực (tự loại bỏ bản ghi đã hết TTL).
    pub fn active_blocks(&self, now: DateTime<Utc>) -> Vec<BlockEntry> {
        self.entries.retain(|_, entry| now < entry.expires_at);
        let mut active: Vec<BlockEntry> = self.entries.iter().map(|r| r.value().clone()).collect();
        active.sort_by(|a, b| a.ip.cmp(&b.ip));
        active
    }

    /// Kết xuất nội dung file cấu hình `deny <IP>;` chuẩn cho Nginx Edge WAF.
    pub fn render_nginx_deny_conf(&self, now: DateTime<Utc>) -> String {
        let active = self.active_blocks(now);
        if active.is_empty() {
            return "# Eldreda SOAR Active Blocklist — 0 active blocks\n".to_string();
        }
        let mut out = String::from("# Eldreda SOAR Active Blocklist (Auto-generated)\n");
        for entry in active {
            out.push_str(&format!(
                "deny {}; # {} | rule={} | expires={}\n",
                entry.ip,
                entry.reason,
                entry.source_rule,
                entry.expires_at.to_rfc3339()
            ));
        }
        out
    }

    /// Ghi nguyên tử file `waf_blocklist.conf` nếu đã cấu hình đường dẫn đĩa.
    pub fn sync_nginx_file(&self, now: DateTime<Utc>) -> Result<(), String> {
        let Some(ref path) = self.waf_conf_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Không tạo được thư mục WAF conf: {e}"))?;
            }
        }
        let content = self.render_nginx_deny_conf(now);
        std::fs::write(path, content).map_err(|e| {
            format!(
                "Không ghi được file WAF blocklist '{}': {e}",
                path.display()
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::policy::PolicyStore;

    fn test_policy() -> std::sync::Arc<CompiledTier0Policy> {
        let yaml = r#"
version: "1.0"
policy_name: "soar-test"
authorized_scanner_cidrs:
  - "192.168.1.50/32"
  - "10.200.0.0/24"
authorized_scanner_user_agents:
  - "Nessus"
crown_jewel_hosts:
  - "WEB-PROD-01"
max_failed_logons_threshold: 10
"#;
        PolicyStore::from_yaml(yaml).unwrap().current()
    }

    #[test]
    fn test_soar_blocks_attacker_ip_and_generates_nginx_deny_file() {
        let policy = test_policy();
        let conf_path = std::env::temp_dir().join("eldreda_soar_test_blocklist.conf");
        let soar = SoarBlocklist::new(Some(conf_path.clone()));
        let t0 = Utc::now();

        let blocked = soar
            .block_ip(
                "172.28.0.99",
                "Cowrie Intrusion",
                "rule-cowrie-01",
                900,
                t0,
                &policy,
            )
            .expect("Chặn IP kẻ tấn công phải thành công");
        assert!(blocked);
        assert!(soar.is_blocked("172.28.0.99", t0 + Duration::seconds(10)));

        let conf_text = std::fs::read_to_string(&conf_path).unwrap();
        assert!(conf_text.contains("deny 172.28.0.99;"));
        let _ = std::fs::remove_file(&conf_path);
    }

    #[test]
    fn test_soar_never_blocks_localhost_or_authorized_scanner() {
        let policy = test_policy();
        let soar = SoarBlocklist::new(None);
        let t0 = Utc::now();

        // Loopback 127.0.0.1 và Unspecified 0.0.0.0 -> tuyệt đối không tự chặn (chống Self-DoS)
        assert!(!soar
            .block_ip("127.0.0.1", "Loopback", "r1", 900, t0, &policy)
            .unwrap());
        assert!(!soar
            .block_ip("0.0.0.0", "Any", "r1", 900, t0, &policy)
            .unwrap());

        // Authorized scanner trong Policy -> tuyệt đối không chặn
        assert!(!soar
            .block_ip("192.168.1.50", "Scanner", "r1", 900, t0, &policy)
            .unwrap());
        assert!(!soar
            .block_ip("10.200.0.42", "Scanner CIDR", "r1", 900, t0, &policy)
            .unwrap());

        // TTL <= 0 -> từ chối
        assert!(soar
            .block_ip("198.51.100.55", "No TTL", "r1", 0, t0, &policy)
            .is_err());
    }

    #[test]
    fn test_soar_block_expires_after_ttl() {
        let policy = test_policy();
        let soar = SoarBlocklist::new(None);
        let t0 = Utc::now();

        soar.block_ip("198.51.100.88", "WAF SQLi", "r2", 300, t0, &policy)
            .unwrap();
        assert!(soar.is_blocked("198.51.100.88", t0 + Duration::seconds(299)));
        assert!(!soar.is_blocked("198.51.100.88", t0 + Duration::seconds(301)));
        assert!(soar.active_blocks(t0 + Duration::seconds(301)).is_empty());
    }

    #[test]
    fn test_soar_unblock_ip_rolls_back_and_verifies_nginx_file() {
        let policy = test_policy();
        let conf_path = std::env::temp_dir().join("eldreda_soar_rollback_test.conf");
        let soar = SoarBlocklist::new(Some(conf_path.clone()));
        let t0 = Utc::now();

        soar.block_ip("203.0.113.45", "WAF SQLi", "r-waf", 900, t0, &policy)
            .unwrap();
        assert!(std::fs::read_to_string(&conf_path)
            .unwrap()
            .contains("deny 203.0.113.45;"));

        let verification = soar
            .unblock_ip(
                "203.0.113.45",
                "HITL Override FALSE_POSITIVE",
                t0 + Duration::seconds(5),
            )
            .expect("Rollback IP phải thành công");
        assert!(verification.was_blocked);
        assert!(!verification.still_blocked_after_rollback);
        assert!(!std::fs::read_to_string(&conf_path)
            .unwrap()
            .contains("deny 203.0.113.45;"));

        let _ = std::fs::remove_file(&conf_path);
    }
}
