use arc_swap::ArcSwap;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

/// Cấu trúc thô đọc trực tiếp từ `configs/tier0_policies.yml`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawTier0Policy {
    pub version: String,
    pub policy_name: String,
    pub authorized_scanner_cidrs: Vec<String>,
    pub authorized_scanner_user_agents: Vec<String>,
    pub crown_jewel_hosts: Vec<String>,
    pub max_failed_logons_threshold: u32,
}

/// Chính sách Tier 0 đã được kiểm tra an toàn và biên dịch sẵn (IPNet, chữ thường).
#[derive(Debug, Clone)]
pub struct CompiledTier0Policy {
    pub version: String,
    pub policy_name: String,
    pub authorized_scanners: Vec<IpNet>,
    pub scanner_user_agents_lower: Vec<String>,
    pub crown_jewel_hosts_lower: Vec<String>,
    pub max_failed_logons_threshold: u32,
}

impl CompiledTier0Policy {
    /// **TODO #1 của bạn:** Biên dịch & kiểm định an toàn chính sách YAML (Detection-as-Code Guardrail).
    ///
    /// Gợi ý từng bước:
    /// 1. Tạo `let mut authorized_scanners = Vec::new();`
    /// 2. Lặp `for cidr_str in &raw.authorized_scanner_cidrs`:
    ///    - Parse CIDR: `let net: IpNet = cidr_str.parse().map_err(|e| format!("CIDR không hợp lệ '{cidr_str}': {e}"))?;`
    ///    - Chặn wildcard nguy hiểm (`0.0.0.0/0` hoặc `::/0`):
    ///      `if net.prefix_len() == 0 { return Err(format!("TỪ CHỐI CIDR wildcard quá rộng: '{cidr_str}'")); }`
    ///    - Đẩy vào danh sách: `authorized_scanners.push(net);`
    /// 3. Kiểm tra `if raw.max_failed_logons_threshold == 0 { return Err("max_failed_logons_threshold phải > 0".to_string()); }`
    /// 4. Chuẩn hóa chữ thường 2 danh sách:
    ///    `let scanner_user_agents_lower = raw.authorized_scanner_user_agents.into_iter().map(|s| s.to_lowercase()).collect();`
    ///    `let crown_jewel_hosts_lower = raw.crown_jewel_hosts.into_iter().map(|s| s.to_lowercase()).collect();`
    /// 5. Trả về `Ok(Self { version: raw.version, policy_name: raw.policy_name, authorized_scanners, scanner_user_agents_lower, crown_jewel_hosts_lower, max_failed_logons_threshold: raw.max_failed_logons_threshold })`
    pub fn compile_and_validate(raw: RawTier0Policy) -> Result<Self, String> {
        let mut authorized_scanners = Vec::new();
        for cidr_str in &raw.authorized_scanner_cidrs {
            let net: IpNet = cidr_str
                .parse()
                .map_err(|e| format!("CIDR khong hop le '{cidr_str}': {e}"))?;
            if net.prefix_len() == 0 {
                return Err(format!("Tu choi CIDR wildcard qua rong: '{cidr_str}'"));
            }
            authorized_scanners.push(net);
        }
        if raw.max_failed_logons_threshold == 0 {
            return Err("max_failed_logons_threshold phải > 0".to_string());
        }
        let scanner_user_agents_lower = raw
            .authorized_scanner_user_agents
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();
        let crown_jewel_hosts_lower = raw
            .crown_jewel_hosts
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();
        Ok(Self {
            version: raw.version,
            policy_name: raw.policy_name,
            authorized_scanners,
            scanner_user_agents_lower,
            crown_jewel_hosts_lower,
            max_failed_logons_threshold: raw.max_failed_logons_threshold,
        })
    }

    /// **TODO #2 của bạn:** Xác thực máy quét nội bộ hợp lệ (chống giả mạo User-Agent từ bên ngoài).
    ///
    /// Gợi ý từng bước:
    /// 1. Parse IP nguồn: `let Ok(ip) = src_ip.parse::<IpAddr>() else { return false; };`
    /// 2. Kiểm tra IP có nằm trong bất kỳ dải CIDR nào không:
    ///    `let ip_allowed = self.authorized_scanners.iter().any(|net| net.contains(&ip));`
    /// 3. Kiểm tra User-Agent (nếu `None` trả `false`, nếu `Some(ua)` thì chuyển `.to_lowercase()` rồi check `.contains(allowed)`).
    /// 4. Trả về `ip_allowed && ua_allowed` (bắt buộc khớp ĐỒNG THỜI cả hai!)
    pub fn is_authorized_scanner(&self, src_ip: &str, user_agent: Option<&str>) -> bool {
        let Ok(ip) = src_ip.parse::<IpAddr>() else {
            return false;
        };
        let ip_allowed = self.authorized_scanners.iter().any(|net| net.contains(&ip));
        let ua_allowed = match user_agent {
            Some(ua) => {
                let ua_lower = ua.to_lowercase();
                self.scanner_user_agents_lower
                    .iter()
                    .any(|allowed| ua_lower.contains(allowed))
            }
            None => false,
        };
        ip_allowed && ua_allowed
    }

    /// Kiểm tra host có nằm trong danh sách máy chủ trọng yếu (Crown Jewels) hay không.
    pub fn is_crown_jewel(&self, host: &str) -> bool {
        let host_lower = host.to_lowercase();
        self.crown_jewel_hosts_lower
            .iter()
            .any(|h| h == &host_lower)
    }
}

/// Kho lưu trữ Policy dùng `ArcSwap` cho phép hoán đổi cấu hình nguyên tử không khóa (Lock-Free Atomic Hot-Reload).
/// Các luồng đọc log (`current()`) không bao giờ bị nghẽn bởi `Mutex` khi Admin reload YAML.
pub struct PolicyStore {
    inner: ArcSwap<CompiledTier0Policy>,
}

impl PolicyStore {
    /// Khởi tạo `PolicyStore` từ chuỗi YAML ban đầu.
    pub fn from_yaml(yaml_content: &str) -> Result<Self, String> {
        let raw: RawTier0Policy = serde_yaml::from_str(yaml_content)
            .map_err(|e| format!("Lỗi cú pháp YAML policy: {e}"))?;
        let compiled = CompiledTier0Policy::compile_and_validate(raw)?;
        Ok(Self {
            inner: ArcSwap::from_pointee(compiled),
        })
    }

    /// Đọc trực tiếp từ file YAML trên đĩa.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let content = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            format!(
                "Không đọc được file policy '{}': {e}",
                path.as_ref().display()
            )
        })?;
        Self::from_yaml(&content)
    }

    /// Lấy bản chụp `Arc<CompiledTier0Policy>` hiện hành với chi phí gần như 0 (Lock-Free).
    pub fn current(&self) -> Arc<CompiledTier0Policy> {
        self.inner.load_full()
    }

    /// Hot-Reload từ YAML mới: CHỈ hoán đổi con trỏ `ArcSwap` khi parse & validate thành công 100%.
    /// Nếu YAML lỗi hoặc chứa wildcard `0.0.0.0/0`, trả về `Err` và giữ nguyên **Last Known Good**.
    pub fn reload_from_yaml(&self, yaml_content: &str) -> Result<(), String> {
        let raw: RawTier0Policy = serde_yaml::from_str(yaml_content)
            .map_err(|e| format!("Lỗi cú pháp YAML khi hot-reload: {e}"))?;
        let compiled = CompiledTier0Policy::compile_and_validate(raw)?;
        self.inner.store(Arc::new(compiled));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_VALID_YAML: &str = r#"
version: "1.0"
policy_name: "test-tier0"
authorized_scanner_cidrs:
  - "192.168.1.50/32"
  - "10.200.0.0/24"
authorized_scanner_user_agents:
  - "Nessus"
  - "Acunetix"
crown_jewel_hosts:
  - "DC-CORP-01"
  - "WEB-PROD-01"
max_failed_logons_threshold: 10
"#;

    #[test]
    fn test_load_real_repo_tier0_policies_yaml() {
        let policy_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../configs/tier0_policies.yml");
        let store = PolicyStore::from_file(&policy_path)
            .expect("Phải nạp được configs/tier0_policies.yml thật của dự án");
        let current = store.current();
        assert_eq!(current.version, "1.0");
        assert!(current.is_crown_jewel("dc-corp-01"));
        assert!(current.is_authorized_scanner("192.168.1.50", Some("Nessus/10.6")));
    }

    #[test]
    fn test_reject_dangerous_wildcard_and_keep_last_known_good() {
        let store = PolicyStore::from_yaml(BASE_VALID_YAML).expect("Base YAML phải hợp lệ");

        // Thử reload với IPv4 wildcard 0.0.0.0/0 -> bắt buộc bị từ chối
        let evil_v4 = BASE_VALID_YAML
            .replace("1.0", "9.9")
            .replace("192.168.1.50/32", "0.0.0.0/0");
        assert!(store.reload_from_yaml(&evil_v4).is_err());

        // Thử reload với IPv6 wildcard ::/0 -> bắt buộc bị từ chối
        let evil_v6 = BASE_VALID_YAML
            .replace("1.0", "9.9")
            .replace("10.200.0.0/24", "::/0");
        assert!(store.reload_from_yaml(&evil_v6).is_err());

        // Thử reload YAML hỏng cú pháp -> bắt buộc bị từ chối
        assert!(store.reload_from_yaml("version: [broken_yaml").is_err());

        // Kiểm tra Last Known Good: phiên bản vẫn là 1.0 và dải cũ vẫn hoạt động
        let current = store.current();
        assert_eq!(current.version, "1.0");
        assert!(current.is_authorized_scanner("192.168.1.50", Some("Nessus")));
    }

    #[test]
    fn test_authorized_scanner_blocks_ua_spoofing_from_external_ip() {
        let store = PolicyStore::from_yaml(BASE_VALID_YAML).expect("Base YAML phải hợp lệ");
        let policy = store.current();

        // Đúng IP nội bộ + đúng User-Agent -> cho phép
        assert!(policy.is_authorized_scanner("192.168.1.50", Some("Nessus Scanner 10.6")));
        assert!(policy.is_authorized_scanner("10.200.0.42", Some("acunetix-web-scan")));

        // Kẻ tấn công từ Internet giả mạo User-Agent Nessus -> CHẶN!
        assert!(!policy.is_authorized_scanner("198.51.100.45", Some("Nessus Scanner 10.6")));

        // Đúng IP nội bộ nhưng thiếu User-Agent hoặc dùng curl -> CHẶN!
        assert!(!policy.is_authorized_scanner("192.168.1.50", None));
        assert!(!policy.is_authorized_scanner("192.168.1.50", Some("curl/8.0")));

        // Chuỗi IP không hợp lệ -> CHẶN an toàn, không panic
        assert!(!policy.is_authorized_scanner("invalid-ip", Some("Nessus")));
    }

    #[test]
    fn test_hot_reload_valid_yaml_swaps_atomically() {
        let store = PolicyStore::from_yaml(BASE_VALID_YAML).expect("Base YAML phải hợp lệ");
        assert!(!store
            .current()
            .is_authorized_scanner("10.99.0.10", Some("QualysGuard")));

        let updated_yaml = r#"
version: "2.0"
policy_name: "test-tier0-updated"
authorized_scanner_cidrs:
  - "192.168.1.50/32"
  - "10.99.0.10/32"
authorized_scanner_user_agents:
  - "Nessus"
  - "QualysGuard"
crown_jewel_hosts:
  - "DC-CORP-01"
max_failed_logons_threshold: 5
"#;
        store
            .reload_from_yaml(updated_yaml)
            .expect("YAML v2.0 hợp lệ phải hot-reload thành công");

        let reloaded = store.current();
        assert_eq!(reloaded.version, "2.0");
        assert_eq!(reloaded.max_failed_logons_threshold, 5);
        assert!(reloaded.is_authorized_scanner("10.99.0.10", Some("QualysGuard Agent")));
    }
}
