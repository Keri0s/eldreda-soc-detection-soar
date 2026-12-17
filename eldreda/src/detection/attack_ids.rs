//! Chuẩn hóa MITRE ATT&CK technique ID về phiên bản hiện hành trước khi đưa vào PIR-as-Code.
//!
//! Wazuh 4.9.2 gắn `rule.mitre.id` theo cơ sở dữ liệu ATT&CK cũ đóng gói sẵn (ví dụ `T1562.001`),
//! trong khi Sigma rules của dự án dùng ID ATT&CK v20 (ví dụ `T1685`). Mọi ID đi vào PIR đều
//! được chuẩn hóa ở đây để một PIR chỉ cần khai báo ID mới.

use super::attack_revocations::{ATTACK_VERSION, REVOKED_TECHNIQUES};

/// Phiên bản ATT&CK dùng để sinh bảng ánh xạ (`scripts/gen_attack_revocations.py`).
pub fn attack_version() -> &'static str {
    ATTACK_VERSION
}

/// Đổi ID đã bị MITRE revoke sang ID hiện hành; ID khác (kể cả `OWASP-LLM01`) chỉ được trim + viết hoa.
pub fn normalize_technique_id(id: &str) -> String {
    let upper = id.trim().to_uppercase();
    match REVOKED_TECHNIQUES.binary_search_by(|(old, _)| (*old).cmp(upper.as_str())) {
        Ok(idx) => REVOKED_TECHNIQUES[idx].1.to_string(),
        Err(_) => upper,
    }
}

/// Gộp kỹ thuật từ Sigma matches và từ SIEM (Wazuh), chuẩn hóa và bỏ trùng, giữ thứ tự xuất hiện.
pub fn merge_techniques<'a>(
    sigma_techniques: impl IntoIterator<Item = &'a str>,
    siem_mitre_ids: &'a [String],
) -> Vec<String> {
    let mut merged: Vec<String> = Vec::new();
    let all = sigma_techniques
        .into_iter()
        .chain(siem_mitre_ids.iter().map(String::as_str));
    for raw in all {
        if raw.trim().is_empty() {
            continue;
        }
        let id = normalize_technique_id(raw);
        if !merged.contains(&id) {
            merged.push(id);
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_revocation_table_sorted_unique_and_resolved() {
        for pair in REVOKED_TECHNIQUES.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "Bảng phải sắp xếp tăng dần, không trùng: {pair:?}"
            );
        }
        // Đích ánh xạ không được là một ID cũng đã bị revoke (chuỗi revoke phải đi tới cuối)
        for (old, new) in REVOKED_TECHNIQUES {
            assert!(
                REVOKED_TECHNIQUES
                    .binary_search_by(|(o, _)| o.cmp(new))
                    .is_err(),
                "{old} -> {new} trỏ tới ID đã bị revoke"
            );
        }
    }

    #[test]
    fn test_normalize_legacy_wazuh_ids_to_attack_v20() {
        assert_eq!(normalize_technique_id("T1562.001"), "T1685");
        assert_eq!(normalize_technique_id("t1070.001"), "T1685.005");
        assert_eq!(normalize_technique_id(" T1562.008 "), "T1685.002");
        assert_eq!(normalize_technique_id("T1562.007"), "T1686.001");
    }

    #[test]
    fn test_normalize_keeps_current_and_non_attack_ids() {
        assert_eq!(normalize_technique_id("T1003.003"), "T1003.003");
        assert_eq!(normalize_technique_id("T1218.010"), "T1218.010");
        assert_eq!(normalize_technique_id("OWASP-LLM01"), "OWASP-LLM01");
    }

    #[test]
    fn test_merge_dedups_sigma_and_siem_after_normalization() {
        let siem = vec![
            "T1562.001".to_string(),
            "T1003.003".to_string(),
            " ".to_string(),
        ];
        let merged = merge_techniques(["T1685", "T1685.005"], &siem);
        assert_eq!(merged, vec!["T1685", "T1685.005", "T1003.003"]);
    }
}
