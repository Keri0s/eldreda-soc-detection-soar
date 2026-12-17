use crate::ingest::queue::Priority;
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;

/// Cấu trúc thô đọc trực tiếp từ `configs/pirs.yml`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawPirConfig {
    pub version: String,
    pub organization: String,
    pub rules: Vec<RawPirRule>,
}

/// Một yêu cầu Tình báo Ưu tiên (Priority Intelligence Requirement) thô từ YAML.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawPirRule {
    pub pir_id: String,
    pub name: String,
    pub description: String,
    pub target_hosts: Vec<String>,
    pub target_ttps: Vec<String>,
    pub floor_priority: Priority,
    pub risk_weight: u32,
    pub enabled: bool,
}

/// Luật PIR đã được kiểm định và chuẩn hóa chữ hoa/thường để khớp nhanh.
#[derive(Debug, Clone)]
pub struct CompiledPirRule {
    pub pir_id: String,
    pub name: String,
    pub description: String,
    pub target_hosts_lower: Vec<String>,
    pub target_ttps_upper: Vec<String>,
    pub floor_priority: Priority,
    pub risk_weight: u32,
    pub enabled: bool,
}

/// Kết quả khớp một luật PIR đơn lẻ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PirMatch {
    pub pir_id: String,
    pub name: String,
    pub floor_priority: Priority,
    pub risk_weight: u32,
}

/// Tổng hợp kết quả đánh giá PIRs trên một sự kiện SOC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PirEvaluation {
    pub base_priority: Priority,
    pub effective_priority: Priority,
    pub total_risk_score: u32,
    pub matched_pirs: Vec<PirMatch>,
}

impl CompiledPirRule {
    /// **TODO #1 của bạn:** Kiểm tra sự kiện tại `host` cùng danh sách `mitre_techniques`
    /// có khớp với luật PIR này hay không.
    ///
    /// Gợi ý từng bước:
    /// 1. Nếu `!self.enabled` ➔ trả về `false`.
    /// 2. Kiểm tra điều kiện Host (`host_ok`):
    ///    - Nếu `self.target_hosts_lower.is_empty()` thì `true` (áp dụng mọi host).
    ///    - Ngược lại: chuyển `let host_lower = host.to_lowercase();` và kiểm tra
    ///      `self.target_hosts_lower.iter().any(|h| h == &host_lower)`.
    /// 3. Kiểm tra điều kiện TTP (`ttp_ok`):
    ///    - Nếu `self.target_ttps_upper.is_empty()` thì `true` (áp dụng mọi TTP).
    ///    - Ngược lại: kiểm tra xem có kỹ thuật nào trong `mitre_techniques` (chuyển `.to_uppercase()`)
    ///      chứa hoặc khớp bằng 1 phần tử trong `self.target_ttps_upper`:
    ///      ```rust,ignore
    ///      mitre_techniques.iter().any(|t| {
    ///          let t_up = t.to_uppercase();
    ///          self.target_ttps_upper.iter().any(|target| t_up.contains(target))
    ///      })
    ///      ```
    /// 4. Trả về `host_ok && ttp_ok`.
    pub fn matches(&self, host: &str, mitre_techniques: &[&str]) -> bool {
        if !self.enabled {
            return false;
        }
        let host_ok = if self.target_hosts_lower.is_empty() {
            true
        } else {
            let host_lower = host.to_lowercase();
            self.target_hosts_lower.iter().any(|h| h == &host_lower)
        };
        let ttp_ok = if self.target_ttps_upper.is_empty() {
            true
        } else {
            mitre_techniques.iter().any(|t| {
                let t_up = t.to_uppercase();
                self.target_ttps_upper
                    .iter()
                    .any(|target| t_up.contains(target))
            })
        };
        host_ok && ttp_ok
    }
}
/// Bộ cấu hình PIRs đã được kiểm định & biên dịch sẵn.
#[derive(Debug, Clone)]
pub struct CompiledPirConfig {
    pub version: String,
    pub organization: String,
    pub rules: Vec<CompiledPirRule>,
}

impl CompiledPirConfig {
    /// Kiểm định an toàn cấu hình PIRs:
    /// - Từ chối `pir_id` rỗng.
    /// - Từ chối luật catch-all (cả `target_hosts` và `target_ttps` đều rỗng) để chống bão P0 giả.
    pub fn compile_and_validate(raw: RawPirConfig) -> Result<Self, String> {
        let mut compiled_rules = Vec::with_capacity(raw.rules.len());
        for rule in raw.rules {
            if rule.pir_id.trim().is_empty() {
                return Err("pir_id không được phép rỗng".to_string());
            }
            if rule.target_hosts.is_empty() && rule.target_ttps.is_empty() {
                return Err(format!(
                    "TỪ CHỐI luật PIR catch-all '{}' (target_hosts và target_ttps đều rỗng)",
                    rule.pir_id
                ));
            }
            let target_hosts_lower = rule
                .target_hosts
                .into_iter()
                .map(|h| h.trim().to_lowercase())
                .filter(|h| !h.is_empty())
                .collect::<Vec<_>>();
            let target_ttps_upper = rule
                .target_ttps
                .into_iter()
                .map(|t| t.trim().to_uppercase())
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>();

            if target_hosts_lower.is_empty() && target_ttps_upper.is_empty() {
                return Err(format!(
                    "TỪ CHỐI luật PIR catch-all '{}' sau khi chuẩn hóa rỗng",
                    rule.pir_id
                ));
            }

            compiled_rules.push(CompiledPirRule {
                pir_id: rule.pir_id,
                name: rule.name,
                description: rule.description,
                target_hosts_lower,
                target_ttps_upper,
                floor_priority: rule.floor_priority,
                risk_weight: rule.risk_weight,
                enabled: rule.enabled,
            });
        }

        Ok(Self {
            version: raw.version,
            organization: raw.organization,
            rules: compiled_rules,
        })
    }

    /// **TODO #2 của bạn:** Đánh giá toàn bộ luật PIRs lên một sự kiện để tính mức ưu tiên hiệu lực
    /// (`effective_priority`) và tổng điểm rủi ro (`total_risk_score`).
    ///
    /// Nguyên tắc bất biến: PIRs chỉ được **NÂNG** ưu tiên (ví dụ `P2Normal` -> `P0Critical`),
    /// tuyệt đối **KHÔNG BAO GIỜ HẠ CẤP** một cảnh báo vốn đã là `P0Critical` xuống `P1High`/`P2Normal`!
    /// *(Nhớ rằng `Priority::P0Critical as u8 == 0`, `P1High == 1`, `P2Normal == 2`)*
    ///
    /// Gợi ý từng bước:
    /// 1. Khởi tạo:
    ///    - `let mut effective_priority = base_priority;`
    ///    - `let mut matched_pirs = Vec::new();`
    ///    - `let mut total_risk_score: u32 = 0;`
    /// 2. Lặp `for rule in &self.rules`:
    ///    - Nếu `rule.matches(host, mitre_techniques)`:
    ///      - Nếu `(rule.floor_priority as u8) < (effective_priority as u8)` thì `effective_priority = rule.floor_priority;`
    ///      - `total_risk_score += rule.risk_weight;`
    ///      - Đẩy `PirMatch { pir_id: rule.pir_id.clone(), name: rule.name.clone(), floor_priority: rule.floor_priority, risk_weight: rule.risk_weight }` vào `matched_pirs`.
    /// 3. Trả về `PirEvaluation { base_priority, effective_priority, total_risk_score, matched_pirs }`.
    pub fn evaluate(
        &self,
        base_priority: Priority,
        host: &str,
        mitre_techniques: &[&str],
    ) -> PirEvaluation {
        let mut effective_priority = base_priority;
        let mut matched_pirs = Vec::new();
        let mut total_risk_score: u32 = 0;
        for rule in &self.rules {
            if rule.matches(host, mitre_techniques) {
                if (rule.floor_priority as u8) < (effective_priority as u8) {
                    effective_priority = rule.floor_priority;
                }
                total_risk_score += rule.risk_weight;
                matched_pirs.push(PirMatch {
                    pir_id: rule.pir_id.clone(),
                    name: rule.name.clone(),
                    floor_priority: rule.floor_priority,
                    risk_weight: rule.risk_weight,
                });
            }
        }
        PirEvaluation {
            base_priority,
            effective_priority,
            total_risk_score,
            matched_pirs,
        }
    }
}

/// Kho lưu trữ PIRs hỗ trợ Lock-Free Atomic Hot-Reload qua `ArcSwap`.
pub struct PirStore {
    inner: ArcSwap<CompiledPirConfig>,
}

impl PirStore {
    pub fn from_yaml(yaml_content: &str) -> Result<Self, String> {
        let raw: RawPirConfig = serde_yaml::from_str(yaml_content)
            .map_err(|e| format!("Lỗi cú pháp YAML PIRs: {e}"))?;
        let compiled = CompiledPirConfig::compile_and_validate(raw)?;
        Ok(Self {
            inner: ArcSwap::from_pointee(compiled),
        })
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let content = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            format!(
                "Không đọc được file PIRs '{}': {e}",
                path.as_ref().display()
            )
        })?;
        Self::from_yaml(&content)
    }

    pub fn current(&self) -> Arc<CompiledPirConfig> {
        self.inner.load_full()
    }

    pub fn reload_from_yaml(&self, yaml_content: &str) -> Result<(), String> {
        let raw: RawPirConfig = serde_yaml::from_str(yaml_content)
            .map_err(|e| format!("Lỗi cú pháp YAML khi hot-reload PIRs: {e}"))?;
        let compiled = CompiledPirConfig::compile_and_validate(raw)?;
        self.inner.store(Arc::new(compiled));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_real_repo_pirs_yaml() {
        let pir_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../configs/pirs.yml");
        let store =
            PirStore::from_file(&pir_path).expect("Phải nạp được configs/pirs.yml thật của dự án");
        let current = store.current();
        assert_eq!(current.version, "1.0");
        assert_eq!(current.organization, "Eldreda-Enterprise-SOC");
        assert!(current.rules.len() >= 4);
    }

    #[test]
    fn test_pir_rejects_catch_all_rule_and_keeps_last_known_good() {
        let pir_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../configs/pirs.yml");
        let store = PirStore::from_file(&pir_path).unwrap();

        let bad_catch_all = r#"
version: "2.0"
organization: "Bad-Org"
rules:
  - pir_id: "PIR-BAD"
    name: "Catch all storm"
    description: "Should be rejected"
    target_hosts: []
    target_ttps: []
    floor_priority: "P0Critical"
    risk_weight: 99
    enabled: true
"#;
        let err = store
            .reload_from_yaml(bad_catch_all)
            .expect_err("Phải từ chối luật PIR catch-all để chống bão P0");
        assert!(err.contains("catch-all"));
        assert_eq!(store.current().version, "1.0");
    }

    #[test]
    fn test_pir_elevates_priority_for_crown_jewel_and_aws_cloud_ttp() {
        let pir_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../configs/pirs.yml");
        let store = PirStore::from_file(&pir_path).unwrap();
        let pirs = store.current();

        let eval_db = pirs.evaluate(Priority::P1High, "db-payment-01", &["T1190"]);
        assert_eq!(eval_db.effective_priority, Priority::P0Critical);
        assert_eq!(eval_db.total_risk_score, 40);
        assert_eq!(eval_db.matched_pirs.len(), 1);
        assert_eq!(eval_db.matched_pirs[0].pir_id, "PIR-001");

        let eval_aws = pirs.evaluate(Priority::P2Normal, "aws-account-prod", &["T1098"]);
        assert_eq!(eval_aws.effective_priority, Priority::P0Critical);
        assert_eq!(eval_aws.total_risk_score, 50);
        assert_eq!(eval_aws.matched_pirs[0].pir_id, "PIR-002");
    }

    #[test]
    fn test_pir_never_downgrades_existing_p0_and_skips_unmatched_dev_host() {
        let pir_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../configs/pirs.yml");
        let store = PirStore::from_file(&pir_path).unwrap();
        let pirs = store.current();

        // Sự kiện đã là P0Critical trên honeypot (PIR-003 floor P1High) -> KHÔNG được hạ cấp xuống P1High!
        // Dùng đúng tên host mà scripts/purple_shipper.py gửi lên.
        let eval_honeypot = pirs.evaluate(Priority::P0Critical, "COWRIE-HONEYPOT-01", &["T1110"]);
        assert_eq!(eval_honeypot.effective_priority, Priority::P0Critical);
        assert_eq!(eval_honeypot.matched_pirs[0].pir_id, "PIR-003");

        // Sự kiện WAF P2Normal trên Edge WAF thật -> PIR-003 nâng lên P1High
        let eval_waf = pirs.evaluate(Priority::P2Normal, "EDGE-WAF-01", &["T1190"]);
        assert_eq!(eval_waf.effective_priority, Priority::P1High);
        assert_eq!(eval_waf.matched_pirs[0].pir_id, "PIR-003");

        // Máy dev không nằm trong danh sách Crown Jewels -> giữ nguyên base_priority, score = 0
        let eval_dev = pirs.evaluate(Priority::P2Normal, "DEV-SANDBOX-09", &["T1190"]);
        assert_eq!(eval_dev.effective_priority, Priority::P2Normal);
        assert_eq!(eval_dev.total_risk_score, 0);
        assert!(eval_dev.matched_pirs.is_empty());
    }

    #[test]
    fn test_pir_006_elevates_defense_impairment_on_dc_and_erp_only() {
        let pir_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../configs/pirs.yml");
        let store = PirStore::from_file(&pir_path).unwrap();
        let pirs = store.current();

        // Case 02: Sigma rule Defender/NTDS/LogClear gắn nhãn T1685.005 trên DC -> PIR-006 nâng P0
        let eval_dc = pirs.evaluate(Priority::P1High, "DC-CORP-01", &["T1685.005"]);
        assert_eq!(eval_dc.effective_priority, Priority::P0Critical);
        assert_eq!(eval_dc.total_risk_score, 45);
        assert_eq!(eval_dc.matched_pirs.len(), 1);
        assert_eq!(eval_dc.matched_pirs[0].pir_id, "PIR-006");

        let eval_erp = pirs.evaluate(Priority::P1High, "app-erp-01", &["T1003.003"]);
        assert_eq!(eval_erp.matched_pirs[0].pir_id, "PIR-006");

        // Cùng kỹ thuật nhưng trên máy không trọng yếu -> không khớp PIR-006
        let eval_ws = pirs.evaluate(Priority::P1High, "WS-HR-07", &["T1685.005"]);
        assert_eq!(eval_ws.effective_priority, Priority::P1High);
        assert!(eval_ws.matched_pirs.is_empty());
    }
}
