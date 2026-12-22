use crate::detection::policy::CompiledTier0Policy;
use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Đổi địa chỉ IPv4-mapped IPv6 (`::ffff:10.0.1.55`) về IPv4 (`10.0.1.55`), để các bước so loopback,
/// `protected_cidrs` và máy quét được cấp phép (đều khai báo theo IPv4) không bị lách bằng dạng IPv6.
pub fn canonical_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(addr),
        v4 => v4,
    }
}

/// Parse và chuẩn hóa IP (xem `canonical_ip`).
pub fn parse_canonical_ip(ip: &str) -> Result<IpAddr, std::net::AddrParseError> {
    ip.trim().parse::<IpAddr>().map(canonical_ip)
}
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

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

/// Lỗi khi HITL rollback một lệnh chặn. `E` là lỗi của bước ghi audit (`commit`).
#[derive(Debug, PartialEq, Eq)]
pub enum RollbackError<E> {
    InvalidIp(String),
    /// IP không có lệnh chặn nào đang hiệu lực.
    NotBlocked,
    /// IP đang bị chặn bởi một sự kiện khác (`event_id` của lệnh chặn hiện tại).
    BlockedByOtherEvent(String),
    /// Không ghi được `waf_blocklist.conf`: lệnh chặn và audit đều giữ nguyên.
    WafWrite(String),
    /// Bước ghi audit thất bại: file WAF đã được khôi phục, lệnh chặn vẫn hiệu lực.
    Commit(E),
}

/// Bộ máy SOAR Active Containment: sinh rule `deny <IP>;` cho Nginx Edge WAF và chống Self-DoS.
///
/// Mọi thao tác ghi (chặn, gỡ chặn, đồng bộ file) đi qua `write_lock`, nên bước kiểm tra
/// "lệnh chặn này thuộc sự kiện nào" và bước gỡ chặn không thể bị một lệnh chặn mới chen vào giữa.
pub struct SoarBlocklist {
    entries: DashMap<String, BlockEntry>,
    waf_conf_path: Option<PathBuf>,
    write_lock: Mutex<()>,
}

impl SoarBlocklist {
    pub fn new(waf_conf_path: Option<PathBuf>) -> Self {
        Self {
            entries: DashMap::new(),
            waf_conf_path,
            write_lock: Mutex::new(()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, ()> {
        // Mutex chỉ bảo vệ thứ tự ghi, không giữ dữ liệu: dùng tiếp được dù bị poisoned.
        self.write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Chặn IP kèm TTL và ghi ngay `waf_blocklist.conf`.
    ///
    /// Trả `Ok(false)` (không chặn) với loopback, unspecified và máy quét được cấp phép trong policy;
    /// trả lỗi khi IP không hợp lệ hoặc `ttl_secs <= 0`.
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
        let parsed_ip =
            parse_canonical_ip(ip).map_err(|e| format!("IP không hợp lệ '{ip}': {e}"))?;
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
        let _guard = self.lock();
        self.entries.insert(normalized_ip, entry);
        Ok(true)
    }

    /// `event_id` đã gây ra lệnh chặn đang hiệu lực cho IP này (None nếu không bị chặn / đã hết hạn).
    pub fn source_event_of(&self, ip: &str, now: DateTime<Utc>) -> Option<String> {
        let normalized_ip = parse_canonical_ip(ip).ok()?.to_string();
        self.entries
            .get(&normalized_ip)
            .filter(|entry| now < entry.expires_at)
            .map(|entry| entry.source_event_id.clone())
    }

    /// IP có đang bị chặn (chưa hết TTL) tại thời điểm `now` hay không.
    pub fn is_blocked(&self, ip: &str, now: DateTime<Utc>) -> bool {
        let key = parse_canonical_ip(ip)
            .map(|a| a.to_string())
            .unwrap_or_else(|_| ip.to_string());
        self.entries
            .get(&key)
            .is_some_and(|entry| now < entry.expires_at)
    }

    /// HITL rollback có điều kiện, chạy trọn trong `write_lock`:
    /// 1. IP phải đang bị chặn bởi đúng `expected_event_id`;
    /// 2. ghi `waf_blocklist.conf` không còn IP đó (lỗi thì không đổi gì);
    /// 3. gọi `commit` (ghi audit); lỗi thì ghi lại file cũ và giữ nguyên lệnh chặn;
    /// 4. chỉ khi cả hai thành công mới xóa lệnh chặn khỏi bộ nhớ.
    pub fn rollback_block<E>(
        &self,
        ip: &str,
        expected_event_id: &str,
        rollback_reason: &str,
        now: DateTime<Utc>,
        commit: impl FnOnce() -> Result<(), E>,
    ) -> Result<RollbackVerification, RollbackError<E>> {
        let normalized_ip = parse_canonical_ip(ip)
            .map_err(|e| RollbackError::InvalidIp(format!("IP không hợp lệ '{ip}': {e}")))?
            .to_string();
        let _guard = self.lock();
        let source = self
            .entries
            .get(&normalized_ip)
            .filter(|entry| now < entry.expires_at)
            .map(|entry| entry.source_event_id.clone())
            .ok_or(RollbackError::NotBlocked)?;
        if source != expected_event_id {
            return Err(RollbackError::BlockedByOtherEvent(source));
        }
        let previous = self.render_conf(now, None);
        let without_ip = self.render_conf(now, Some(&normalized_ip));
        self.write_conf(&without_ip)
            .map_err(RollbackError::WafWrite)?;
        if let Err(err) = commit() {
            if let Err(restore_err) = self.write_conf(&previous) {
                eprintln!("[SOAR] Không khôi phục được waf_blocklist.conf: {restore_err}");
            }
            return Err(RollbackError::Commit(err));
        }
        self.entries.remove(&normalized_ip);
        Ok(RollbackVerification {
            still_blocked_after_rollback: self.is_blocked(&normalized_ip, now),
            ip: normalized_ip,
            was_blocked: true,
            rollback_reason: rollback_reason.to_string(),
            verified_at: now,
        })
    }

    /// Gỡ chặn IP vô điều kiện (dùng cho công cụ vận hành và test). Ghi file trước, rồi mới xóa khỏi bộ nhớ.
    pub fn unblock_ip(
        &self,
        ip: &str,
        rollback_reason: &str,
        now: DateTime<Utc>,
    ) -> Result<RollbackVerification, String> {
        let normalized_ip = parse_canonical_ip(ip)
            .map_err(|e| format!("IP không hợp lệ '{ip}': {e}"))?
            .to_string();
        let _guard = self.lock();
        let was_blocked = self.is_blocked(&normalized_ip, now);
        self.write_conf(&self.render_conf(now, Some(&normalized_ip)))?;
        self.entries.remove(&normalized_ip);
        Ok(RollbackVerification {
            still_blocked_after_rollback: self.is_blocked(&normalized_ip, now),
            ip: normalized_ip,
            was_blocked,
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
        self.render_conf(now, None)
    }

    fn render_conf(&self, now: DateTime<Utc>, exclude_ip: Option<&str>) -> String {
        let active: Vec<BlockEntry> = self
            .active_blocks(now)
            .into_iter()
            .filter(|entry| Some(entry.ip.as_str()) != exclude_ip)
            .collect();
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

    /// Ghi lại `waf_blocklist.conf` theo trạng thái hiện tại (bỏ các lệnh chặn đã hết TTL).
    pub fn sync_nginx_file(&self, now: DateTime<Utc>) -> Result<(), String> {
        let _guard = self.lock();
        self.write_conf(&self.render_conf(now, None))
    }

    /// Ghi nguyên tử: ghi file tạm cùng thư mục rồi rename đè lên file thật, để Nginx không bao giờ
    /// đọc phải file rỗng hoặc ghi dở. Phải gọi khi đang giữ `write_lock`.
    fn write_conf(&self, content: &str) -> Result<(), String> {
        let Some(ref path) = self.waf_conf_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Không tạo được thư mục WAF conf: {e}"))?;
            }
        }
        let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
        tmp_name.push(".tmp");
        let tmp_path = path.with_file_name(tmp_name);
        std::fs::write(&tmp_path, content)
            .and_then(|_| std::fs::rename(&tmp_path, path))
            .map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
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

    fn temp_conf(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("eldreda_{name}_{}.conf", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn test_rollback_refuses_a_newer_block_for_the_same_ip() {
        let policy = test_policy();
        let soar = SoarBlocklist::new(None);
        let t0 = Utc::now();
        soar.block_ip_for_event("198.51.100.5", "r", "rule", "evt-a", 900, t0, &policy)
            .unwrap();
        // Sự kiện mới chặn lại cùng IP: lệnh chặn giờ thuộc evt-b
        soar.block_ip_for_event("198.51.100.5", "r", "rule", "evt-b", 900, t0, &policy)
            .unwrap();
        let mut committed = false;
        let result = soar.rollback_block("198.51.100.5", "evt-a", "FP", t0, || {
            committed = true;
            Ok::<(), String>(())
        });
        assert_eq!(
            result,
            Err(RollbackError::BlockedByOtherEvent("evt-b".to_string()))
        );
        assert!(!committed, "Không được ghi audit khi rollback bị từ chối");
        assert!(soar.is_blocked("198.51.100.5", t0));
        assert_eq!(
            soar.rollback_block("198.51.100.9", "evt-a", "FP", t0, || Ok::<(), String>(())),
            Err(RollbackError::NotBlocked)
        );
    }

    #[test]
    fn test_rollback_keeps_block_and_skips_audit_when_waf_write_fails() {
        let policy = test_policy();
        // Thư mục cha là một file -> không tạo được thư mục, ghi WAF chắc chắn lỗi
        let blocker = temp_conf("blocker");
        std::fs::write(&blocker, "x").unwrap();
        let soar = SoarBlocklist::new(Some(blocker.join("waf_blocklist.conf")));
        let t0 = Utc::now();
        soar.block_ip_for_event("198.51.100.6", "r", "rule", "evt-a", 900, t0, &policy)
            .unwrap();
        let mut committed = false;
        let result = soar.rollback_block("198.51.100.6", "evt-a", "FP", t0, || {
            committed = true;
            Ok::<(), String>(())
        });
        assert!(matches!(result, Err(RollbackError::WafWrite(_))));
        assert!(
            !committed,
            "Audit không được ghi FALSE_POSITIVE khi WAF chưa gỡ chặn"
        );
        assert!(soar.is_blocked("198.51.100.6", t0));
        let _ = std::fs::remove_file(&blocker);
    }

    #[test]
    fn test_rollback_restores_waf_file_when_audit_commit_fails() {
        let policy = test_policy();
        let conf = temp_conf("restore");
        let soar = SoarBlocklist::new(Some(conf.clone()));
        let t0 = Utc::now();
        soar.block_ip_for_event("198.51.100.7", "r", "rule", "evt-a", 900, t0, &policy)
            .unwrap();
        soar.sync_nginx_file(t0).unwrap();

        let result = soar.rollback_block("198.51.100.7", "evt-a", "FP", t0, || {
            Err::<(), String>("sqlite busy".to_string())
        });
        assert_eq!(
            result,
            Err(RollbackError::Commit("sqlite busy".to_string()))
        );
        assert!(soar.is_blocked("198.51.100.7", t0));
        assert!(std::fs::read_to_string(&conf)
            .unwrap()
            .contains("deny 198.51.100.7;"));

        let ok = soar
            .rollback_block("198.51.100.7", "evt-a", "FP", t0, || Ok::<(), String>(()))
            .unwrap();
        assert!(ok.was_blocked && !ok.still_blocked_after_rollback);
        assert!(!std::fs::read_to_string(&conf)
            .unwrap()
            .contains("deny 198.51.100.7;"));
        assert!(!conf
            .with_file_name(format!(
                "{}.tmp",
                conf.file_name().unwrap().to_string_lossy()
            ))
            .exists());
        let _ = std::fs::remove_file(&conf);
    }

    #[test]
    fn test_ipv4_mapped_ipv6_cannot_bypass_self_dos_guards() {
        let policy = test_policy();
        let soar = SoarBlocklist::new(None);
        let t0 = Utc::now();
        // Loopback, unspecified và máy quét được cấp phép viết dưới dạng IPv6 vẫn không bị chặn
        for ip in [
            "::ffff:127.0.0.1",
            "::ffff:0.0.0.0",
            "::ffff:192.168.1.50",
            "::FFFF:10.200.0.42",
        ] {
            assert!(
                !soar.block_ip(ip, "r", "rule", 900, t0, &policy).unwrap(),
                "{ip}"
            );
        }
        // IP thường được lưu và ghi ra Nginx ở dạng IPv4, tra được bằng cả hai dạng
        assert!(soar
            .block_ip("::ffff:198.51.100.8", "r", "rule", 900, t0, &policy)
            .unwrap());
        assert!(soar.is_blocked("198.51.100.8", t0));
        assert!(soar.is_blocked("::ffff:198.51.100.8", t0));
        assert!(soar
            .render_nginx_deny_conf(t0)
            .contains("deny 198.51.100.8;"));
        assert_eq!(
            canonical_ip("2001:db8::1".parse().unwrap()).to_string(),
            "2001:db8::1"
        );
    }
}
