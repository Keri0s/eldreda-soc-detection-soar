use arc_swap::ArcSwap;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

/// Ba tầng thẩm quyền có giới hạn theo mô hình TSRO (SACR 2026 & OWASP LLM08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthorityTier {
    Recommend,
    PrepareHitl,
    AutoExecute,
}

/// Bối cảnh bằng chứng đầu vào cho Evidence Gate của Policy Engine.
#[derive(Debug, Clone)]
pub struct EvidenceContext<'a> {
    pub target_ip: &'a str,
    pub source_tag: &'a str,
    pub sigma_hit_count: usize,
    pub has_correlated_incident: bool,
    pub pir_risk_score: u32,
}

/// Quyết định phân quyền phản ứng kèm dấu vết `policy_id` phục vụ kiểm toán VN-Digital-Trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityDecision {
    pub policy_id: String,
    pub authority_tier: AuthorityTier,
    pub allowed_ttl_secs: Option<i64>,
    pub reason: String,
    pub target_ip: String,
}

/// Cấu trúc thô đọc trực tiếp từ `configs/response_authority.yml`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawResponseAuthorityPolicy {
    pub version: String,
    pub policy_id: String,
    pub protected_cidrs: Vec<String>,
    pub min_sigma_hits_for_auto: usize,
    pub default_auto_ttl_secs: i64,
    pub max_auto_ttl_secs: i64,
    pub zero_fp_auto_sources: Vec<String>,
}

/// Chính sách Bounded Authority đã kiểm định an toàn và biên dịch sẵn.
#[derive(Debug, Clone)]
pub struct CompiledResponseAuthorityPolicy {
    pub version: String,
    pub policy_id: String,
    pub protected_cidrs: Vec<IpNet>,
    pub min_sigma_hits_for_auto: usize,
    pub default_auto_ttl_secs: i64,
    pub max_auto_ttl_secs: i64,
    pub zero_fp_auto_sources_lower: Vec<String>,
}

impl CompiledResponseAuthorityPolicy {
    /// Biên dịch & kiểm định guardrail TTL + CIDR trước khi hoán đổi chính sách.
    pub fn compile_and_validate(raw: RawResponseAuthorityPolicy) -> Result<Self, String> {
        if raw.policy_id.trim().is_empty() {
            return Err("policy_id không được phép rỗng".to_string());
        }
        if raw.default_auto_ttl_secs <= 0 || raw.max_auto_ttl_secs <= 0 {
            return Err("default_auto_ttl_secs và max_auto_ttl_secs phải > 0".to_string());
        }
        if raw.default_auto_ttl_secs > raw.max_auto_ttl_secs {
            return Err("default_auto_ttl_secs không được vượt quá max_auto_ttl_secs".to_string());
        }
        if raw.max_auto_ttl_secs > 86_400 {
            return Err(
                "TỪ CHỐI max_auto_ttl_secs > 86400s (24h) để tránh khóa IP vĩnh viễn".to_string(),
            );
        }

        let mut protected_cidrs = Vec::with_capacity(raw.protected_cidrs.len());
        for cidr_str in &raw.protected_cidrs {
            let net: IpNet = cidr_str
                .parse()
                .map_err(|e| format!("protected_cidr không hợp lệ '{cidr_str}': {e}"))?;
            protected_cidrs.push(net);
        }

        let zero_fp_auto_sources_lower = raw
            .zero_fp_auto_sources
            .into_iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        Ok(Self {
            version: raw.version,
            policy_id: raw.policy_id,
            protected_cidrs,
            min_sigma_hits_for_auto: raw.min_sigma_hits_for_auto,
            default_auto_ttl_secs: raw.default_auto_ttl_secs,
            max_auto_ttl_secs: raw.max_auto_ttl_secs,
            zero_fp_auto_sources_lower,
        })
    }

    /// Kiểm tra nguồn telemetry có nằm trong danh sách Zero-FP cho phép tự động thực thi hay không.
    pub fn is_zero_fp_source(&self, source_tag: &str) -> bool {
        let tag_lower = source_tag.trim().to_lowercase();
        self.zero_fp_auto_sources_lower
            .iter()
            .any(|s| s == &tag_lower)
    }

    /// **TODO #1 của bạn:** Thực thi Evidence Gate để quyết định tầng thẩm quyền phản ứng
    /// (`Recommend` ➔ `PrepareHitl` ➔ `AutoExecute` kèm TTL).
    ///
    /// Gợi ý từng bước:
    /// 1. Parse `ctx.target_ip` thành `IpAddr`:
    ///    ```rust,ignore
    ///    let Ok(ip) = ctx.target_ip.parse::<IpAddr>() else {
    ///        return AuthorityDecision {
    ///            policy_id: self.policy_id.clone(),
    ///            authority_tier: AuthorityTier::Recommend,
    ///            allowed_ttl_secs: None,
    ///            reason: format!("IP mục tiêu '{}' không hợp lệ -> chỉ đề xuất", ctx.target_ip),
    ///            target_ip: ctx.target_ip.to_string(),
    ///        };
    ///    };
    ///    ```
    /// 2. Kiểm tra thiếu bằng chứng (`ctx.sigma_hit_count == 0 && !ctx.has_correlated_incident`):
    ///    ➔ Trả `AuthorityDecision` với `authority_tier: AuthorityTier::Recommend`, `allowed_ttl_secs: None`,
    ///    `reason: "Chưa đủ bằng chứng Sigma/Correlation -> chỉ đề xuất (RECOMMEND)".to_string()`.
    /// 3. Guardrail Protected Asset / CIDR:
    ///    `let is_protected = ip.is_loopback() || ip.is_unspecified() || self.protected_cidrs.iter().any(|net| net.contains(&ip));`
    ///    Nếu `is_protected` ➔ BẮT BUỘC hạ về `AuthorityTier::PrepareHitl`, `allowed_ttl_secs: Some(self.default_auto_ttl_secs)`,
    ///    `reason: "Protected Asset / CIDR — yêu cầu SOC Analyst duyệt (HITL)".to_string()`.
    /// 4. Evidence Gate cho `AutoExecute`:
    ///    Nếu `ctx.has_correlated_incident || self.is_zero_fp_source(ctx.source_tag) || ctx.sigma_hit_count >= self.min_sigma_hits_for_auto || ctx.pir_risk_score >= 40`:
    ///    ➔ Trả `AuthorityTier::AutoExecute`, `allowed_ttl_secs: Some(self.default_auto_ttl_secs)`,
    ///    `reason: "Đủ bằng chứng đa tầng ngoài Protected CIDR -> AUTO_EXECUTE kèm TTL".to_string()`.
    ///    Ngược lại:
    ///    ➔ Trả `AuthorityTier::PrepareHitl`, `allowed_ttl_secs: Some(self.default_auto_ttl_secs)`,
    ///    `reason: "Mới có tín hiệu đơn lẻ -> PREPARE_HITL chờ SOC Analyst xác nhận".to_string()`.
    pub fn decide(&self, ctx: &EvidenceContext<'_>) -> AuthorityDecision {
        let Ok(ip) = ctx.target_ip.parse::<IpAddr>() else {
            return AuthorityDecision {
                policy_id: self.policy_id.clone(),
                authority_tier: AuthorityTier::Recommend,
                allowed_ttl_secs: None,
                reason: format!(
                    "IP mục tiêu '{}' không hợp lệ -> chỉ đề xuất",
                    ctx.target_ip
                ),
                target_ip: ctx.target_ip.to_string(),
            };
        };
        if ctx.sigma_hit_count == 0 && !ctx.has_correlated_incident {
            return AuthorityDecision {
                policy_id: self.policy_id.clone(),
                authority_tier: AuthorityTier::Recommend,
                allowed_ttl_secs: None,
                reason: "Chưa đủ bằng chứng Sigma/Correlation -> chỉ đề xuất (RECOMMEND)"
                    .to_string(),
                target_ip: ctx.target_ip.to_string(),
            };
        }
        let is_protected = ip.is_loopback()
            || ip.is_unspecified()
            || self.protected_cidrs.iter().any(|net| net.contains(&ip));
        if is_protected {
            return AuthorityDecision {
                policy_id: self.policy_id.clone(),
                authority_tier: AuthorityTier::PrepareHitl,
                allowed_ttl_secs: Some(self.default_auto_ttl_secs),
                reason: "Protected Asset / CIDR — yêu cầu SOC Analyst duyệt (HITL)".to_string(),
                target_ip: ctx.target_ip.to_string(),
            };
        }
        if ctx.has_correlated_incident
            || self.is_zero_fp_source(ctx.source_tag)
            || ctx.sigma_hit_count >= self.min_sigma_hits_for_auto
            || ctx.pir_risk_score >= 40
        {
            return AuthorityDecision {
                policy_id: self.policy_id.clone(),
                authority_tier: AuthorityTier::AutoExecute,
                allowed_ttl_secs: Some(self.default_auto_ttl_secs),
                reason: "Đủ bằng chứng đa tầng ngoài Protected CIDR -> AUTO_EXECUTE kèm TTL"
                    .to_string(),
                target_ip: ctx.target_ip.to_string(),
            };
        }
        AuthorityDecision {
            policy_id: self.policy_id.clone(),
            authority_tier: AuthorityTier::PrepareHitl,
            allowed_ttl_secs: Some(self.default_auto_ttl_secs),
            reason: "Mới có tín hiệu đơn lẻ -> PREPARE_HITL chờ SOC Analyst xác nhận".to_string(),
            target_ip: ctx.target_ip.to_string(),
        }
    }
}

/// Kho lưu trữ chính sách Bounded Authority hỗ trợ Lock-Free Atomic Hot-Reload qua `ArcSwap`.
pub struct ResponseAuthorityStore {
    inner: ArcSwap<CompiledResponseAuthorityPolicy>,
}

impl ResponseAuthorityStore {
    pub fn from_yaml(yaml_content: &str) -> Result<Self, String> {
        let raw: RawResponseAuthorityPolicy = serde_yaml::from_str(yaml_content)
            .map_err(|e| format!("Lỗi cú pháp YAML response_authority: {e}"))?;
        let compiled = CompiledResponseAuthorityPolicy::compile_and_validate(raw)?;
        Ok(Self {
            inner: ArcSwap::from_pointee(compiled),
        })
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let content = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            format!(
                "Không đọc được file response_authority '{}': {e}",
                path.as_ref().display()
            )
        })?;
        Self::from_yaml(&content)
    }

    pub fn current(&self) -> Arc<CompiledResponseAuthorityPolicy> {
        self.inner.load_full()
    }

    pub fn reload_from_yaml(&self, yaml_content: &str) -> Result<(), String> {
        let raw: RawResponseAuthorityPolicy = serde_yaml::from_str(yaml_content)
            .map_err(|e| format!("Lỗi cú pháp YAML khi hot-reload response_authority: {e}"))?;
        let compiled = CompiledResponseAuthorityPolicy::compile_and_validate(raw)?;
        self.inner.store(Arc::new(compiled));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_real_repo_response_authority_yaml() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../configs/response_authority.yml");
        let store = ResponseAuthorityStore::from_file(&path)
            .expect("Phải nạp được configs/response_authority.yml thật của dự án");
        let current = store.current();
        assert_eq!(current.policy_id, "tsro-bounded-authority-v1");
        assert_eq!(current.default_auto_ttl_secs, 900);
        assert!(current.is_zero_fp_source("Cowrie_Honeypot"));
    }

    #[test]
    fn test_authority_rejects_invalid_ttl_and_keeps_last_known_good() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../configs/response_authority.yml");
        let store = ResponseAuthorityStore::from_file(&path).unwrap();

        let bad_ttl_yaml = r#"
version: "2.0"
policy_id: "bad-ttl"
protected_cidrs:
  - "10.0.0.0/8"
min_sigma_hits_for_auto: 2
default_auto_ttl_secs: 0
max_auto_ttl_secs: 999999
zero_fp_auto_sources:
  - "cowrie_honeypot"
"#;
        let err = store
            .reload_from_yaml(bad_ttl_yaml)
            .expect_err("Phải từ chối TTL <= 0 hoặc > 24h");
        assert!(err.contains("TTL") || err.contains("ttl") || err.contains("> 0"));
        assert_eq!(store.current().version, "1.0");
    }

    #[test]
    fn test_authority_bounded_tiers_recommend_hitl_and_auto_execute() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../configs/response_authority.yml");
        let store = ResponseAuthorityStore::from_file(&path).unwrap();
        let policy = store.current();

        // 1. Không có Sigma hit và không có correlation -> chỉ RECOMMEND (không có TTL)
        let d_rec = policy.decide(&EvidenceContext {
            target_ip: "198.51.100.77",
            source_tag: "waf_nginx",
            sigma_hit_count: 0,
            has_correlated_incident: false,
            pir_risk_score: 0,
        });
        assert_eq!(d_rec.authority_tier, AuthorityTier::Recommend);
        assert_eq!(d_rec.allowed_ttl_secs, None);

        // 2. Chỉ 1 Sigma hit từ WAF (chưa đủ min_sigma_hits_for_auto=2, score < 40) -> PREPARE_HITL
        let d_hitl = policy.decide(&EvidenceContext {
            target_ip: "198.51.100.77",
            source_tag: "waf_nginx",
            sigma_hit_count: 1,
            has_correlated_incident: false,
            pir_risk_score: 30,
        });
        assert_eq!(d_hitl.authority_tier, AuthorityTier::PrepareHitl);
        assert_eq!(d_hitl.allowed_ttl_secs, Some(900));

        // 3. Nguồn Zero-FP Cowrie Honeypot ở IP ngoài -> AUTO_EXECUTE kèm TTL 900s
        let d_auto = policy.decide(&EvidenceContext {
            target_ip: "198.51.100.99",
            source_tag: "cowrie_honeypot",
            sigma_hit_count: 1,
            has_correlated_incident: false,
            pir_risk_score: 30,
        });
        assert_eq!(d_auto.authority_tier, AuthorityTier::AutoExecute);
        assert_eq!(d_auto.allowed_ttl_secs, Some(900));
    }

    #[test]
    fn test_authority_forces_prepare_hitl_for_protected_cidr_even_on_honeypot() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../configs/response_authority.yml");
        let store = ResponseAuthorityStore::from_file(&path).unwrap();
        let policy = store.current();

        // IP 10.0.1.55 thuộc protected_cidrs (10.0.0.0/8) -> dù Cowrie + Correlated + PIR=90 vẫn hạ về PREPARE_HITL!
        let decision = policy.decide(&EvidenceContext {
            target_ip: "10.0.1.55",
            source_tag: "cowrie_honeypot",
            sigma_hit_count: 3,
            has_correlated_incident: true,
            pir_risk_score: 90,
        });
        assert_eq!(decision.authority_tier, AuthorityTier::PrepareHitl);
        assert!(decision.reason.contains("Protected Asset"));
    }

    #[test]
    fn test_authority_never_auto_blocks_docker_gateways_nat_or_internal_ipv6() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../configs/response_authority.yml");
        let policy = ResponseAuthorityStore::from_file(&path).unwrap().current();
        // Gateway mạng Docker cũ/mới, CGNAT, IPv6 ULA/link-local: kết nối của nhiều người dùng đi qua các IP này
        for ip in [
            "172.28.0.1",
            "172.29.0.1",
            "198.51.100.1",
            "192.168.2.10",
            "100.64.1.1",
            "fd00::1",
            "fe80::1",
        ] {
            let decision = policy.decide(&EvidenceContext {
                target_ip: ip,
                source_tag: "cowrie_honeypot",
                sigma_hit_count: 1,
                has_correlated_incident: false,
                pir_risk_score: 0,
            });
            assert_eq!(decision.authority_tier, AuthorityTier::PrepareHitl, "{ip}");
        }
        // Kẻ tấn công trong dmz_net (198.51.100.99) vẫn bị chặn tự động như trước
        let attacker = policy.decide(&EvidenceContext {
            target_ip: "198.51.100.99",
            source_tag: "cowrie_honeypot",
            sigma_hit_count: 1,
            has_correlated_incident: false,
            pir_risk_score: 0,
        });
        assert_eq!(attacker.authority_tier, AuthorityTier::AutoExecute);
    }
}
