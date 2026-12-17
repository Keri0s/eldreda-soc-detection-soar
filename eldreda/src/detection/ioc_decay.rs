use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocStatus {
    Fresh,
    HistoricalExpired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocDecayResult {
    pub base_score: f64,
    pub age_days: f64,
    pub effective_score: f64,
    pub ioc_status: IocStatus,
    pub allow_tier0_autoblock: bool,
    pub needs_fresh_reevaluation: bool,
}

/// **TODO #3 của bạn:** Tính điểm suy giảm rủi ro IOC theo công thức $S(t) = S_0 \cdot e^{-\lambda t}$.
///
/// Gợi ý từng bước:
/// 1. `let age = age_days.max(0.0);`
/// 2. `let lam = 2.0_f64.ln() / half_life_days;`
/// 3. `let decayed = base_score * (-lam * age).exp();`
/// 4. Làm tròn 2 chữ số thập phân: `let effective_score = (decayed * 100.0).round() / 100.0;`
/// 5. `let is_expired = age > ttl_days;`
/// 6. Trả về `IocDecayResult`:
///    - `base_score`, `age_days: age`, `effective_score`
///    - `ioc_status: if is_expired { IocStatus::HistoricalExpired } else { IocStatus::Fresh }`
///    - `allow_tier0_autoblock: !is_expired && effective_score >= 80.0`
///    - `needs_fresh_reevaluation: is_expired`
pub fn apply_ioc_ttl_decay(
    base_score: f64,
    age_days: f64,
    ttl_days: f64,
    half_life_days: f64,
) -> IocDecayResult {
    let age = age_days.max(0.0);
    let lam = 2.0_f64.ln() / half_life_days;
    let decayed = base_score * (-lam * age).exp();
    let effective_score = (decayed * 100.0).round() / 100.0;
    let is_expired = age > ttl_days;
    IocDecayResult {
        base_score,
        age_days: age,
        effective_score,
        ioc_status: if is_expired {
            IocStatus::HistoricalExpired
        } else {
            IocStatus::Fresh
        },
        allow_tier0_autoblock: !is_expired && effective_score >= 80.0,
        needs_fresh_reevaluation: is_expired,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ioc_decay_fresh_ip_1_day() {
        let res = apply_ioc_ttl_decay(95.0, 1.0, 30.0, 15.0);
        assert_eq!(res.ioc_status, IocStatus::Fresh);
        assert!(res.effective_score > 90.0);
        assert!(res.allow_tier0_autoblock);
        assert!(!res.needs_fresh_reevaluation);
    }

    #[test]
    fn test_ioc_decay_10_year_old_ip_expired() {
        // IP từng độc hại cách đây 10 năm (3650 ngày) -> hết TTL, cấm auto-block mù quáng!
        let res = apply_ioc_ttl_decay(95.0, 3650.0, 30.0, 15.0);
        assert_eq!(res.ioc_status, IocStatus::HistoricalExpired);
        assert_eq!(res.effective_score, 0.0);
        assert!(!res.allow_tier0_autoblock);
        assert!(res.needs_fresh_reevaluation);
    }
}
