//! Xác thực HTTP API bằng bearer token (docs/security/threat-model.md).
//!
//! - **Admin token** (P4 SOC Analyst / P5 Admin): đọc stats & blocklist, HITL override, policy reload.
//!   Admin **không** gửi telemetry.
//! - **Token riêng cho từng sensor** (P3): chỉ được `POST /api/v1/ingest`, và mỗi sensor chỉ được gửi
//!   các loại payload của chính nó. Mức tin cậy của sự kiện (nguồn zero-FP, quyền kích hoạt
//!   AUTO_EXECUTE) lấy theo **danh tính token**, không theo loại payload do client tự khai báo.
//!
//! `/health` và `/metrics` (Prometheus scrape) không cần token.

use crate::domain::TelemetryPayload;
use crate::ingest::api::AppState;
use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use std::sync::Arc;

/// Độ dài tối thiểu của mỗi token (ví dụ 64 ký tự hex = 256 bit).
pub const MIN_TOKEN_LEN: usize = 32;
pub const ADMIN_TOKEN_ENV: &str = "ELDREDA_ADMIN_TOKEN";
/// Tên biến cũ (một token dùng chung cho mọi sensor), không còn được chấp nhận.
pub const LEGACY_INGEST_TOKEN_ENV: &str = "ELDREDA_INGEST_TOKEN";

/// Danh tính của một sensor được phép gửi telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensorRole {
    /// `scripts/purple_shipper.py --source nginx`: log truy cập của Edge WAF.
    WafShipper,
    /// `scripts/purple_shipper.py --source cowrie`: log của chính honeypot.
    CowrieShipper,
    /// `configs/wazuh/custom-eldreda.py`: Wazuh chuyển tiếp alert từ nhiều nguồn.
    WazuhBridge,
}

impl SensorRole {
    pub const ALL: [SensorRole; 3] = [
        SensorRole::WafShipper,
        SensorRole::CowrieShipper,
        SensorRole::WazuhBridge,
    ];

    pub fn env_var(self) -> &'static str {
        match self {
            SensorRole::WafShipper => "ELDREDA_TOKEN_WAF_SHIPPER",
            SensorRole::CowrieShipper => "ELDREDA_TOKEN_COWRIE_SHIPPER",
            SensorRole::WazuhBridge => "ELDREDA_TOKEN_WAZUH",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            SensorRole::WafShipper => "waf_shipper",
            SensorRole::CowrieShipper => "cowrie_shipper",
            SensorRole::WazuhBridge => "wazuh_bridge",
        }
    }

    /// Loại payload sensor này được phép gửi.
    pub fn allows(self, payload: &TelemetryPayload) -> bool {
        match self {
            SensorRole::WafShipper => matches!(payload, TelemetryPayload::WafNginxEvent(_)),
            SensorRole::CowrieShipper => matches!(payload, TelemetryPayload::CowrieHoneypot(_)),
            // Wazuh là SIEM chuyển tiếp nhiều nguồn; CloudTrail chỉ đi qua CLI offline.
            SensorRole::WazuhBridge => !matches!(payload, TelemetryPayload::AwsCloudTrail(_)),
        }
    }

    /// Chỉ log do chính honeypot gửi lên mới là nguồn zero-FP. Cùng loại payload nhưng do Wazuh
    /// chuyển tiếp thì không: token Wazuh bị lộ không được biến thành quyền chặn IP tùy ý.
    pub fn is_zero_fp_honeypot(self) -> bool {
        matches!(self, SensorRole::CowrieShipper)
    }

    /// Chỉ sensor gắn trực tiếp với điểm thực thi (WAF, honeypot) mới được kích hoạt AUTO_EXECUTE.
    /// Sự kiện chuyển tiếp qua SIEM tối đa ở mức PREPARE_HITL.
    pub fn may_auto_execute(self) -> bool {
        matches!(self, SensorRole::WafShipper | SensorRole::CowrieShipper)
    }
}

#[derive(Clone)]
pub struct ApiAuth {
    admin_token: String,
    sensors: Vec<(SensorRole, String)>,
}

impl std::fmt::Debug for ApiAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiAuth")
            .field("admin_token", &"<redacted>")
            .field("sensors", &self.enabled_sensors())
            .finish()
    }
}

impl ApiAuth {
    /// `sensors`: các sensor được bật kèm token. Cần ít nhất 1 sensor; mọi token phải khác nhau.
    pub fn new(admin_token: &str, sensors: &[(SensorRole, &str)]) -> Result<Self, String> {
        let admin = admin_token.trim();
        check_len(ADMIN_TOKEN_ENV, admin)?;
        if sensors.is_empty() {
            return Err(format!(
                "Cần ít nhất 1 token sensor: {}",
                SensorRole::ALL.map(SensorRole::env_var).join(", ")
            ));
        }
        let mut seen: Vec<(&str, &str)> = vec![(ADMIN_TOKEN_ENV, admin)];
        let mut out = Vec::with_capacity(sensors.len());
        for (role, token) in sensors {
            let token = token.trim();
            check_len(role.env_var(), token)?;
            if out.iter().any(|(r, _)| r == role) {
                return Err(format!("Sensor {} bị khai báo 2 lần", role.name()));
            }
            if let Some((other, _)) = seen
                .iter()
                .find(|(_, t)| constant_time_eq(t.as_bytes(), token.as_bytes()))
            {
                return Err(format!(
                    "{} trùng với {other}: mỗi sensor và admin phải có token riêng",
                    role.env_var()
                ));
            }
            seen.push((role.env_var(), token));
            out.push((*role, token.to_string()));
        }
        Ok(Self {
            admin_token: admin.to_string(),
            sensors: out,
        })
    }

    /// Đọc token từ biến môi trường. Admin bắt buộc; mỗi sensor bật khi biến của nó có giá trị.
    pub fn from_env() -> Result<Self, String> {
        let read = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let admin = read(ADMIN_TOKEN_ENV).ok_or_else(|| {
            format!("Thiếu biến môi trường {ADMIN_TOKEN_ENV}. Xem .env.example để tạo token.")
        })?;
        let sensor_tokens: Vec<(SensorRole, String)> = SensorRole::ALL
            .iter()
            .filter_map(|role| read(role.env_var()).map(|t| (*role, t)))
            .collect();
        if sensor_tokens.is_empty() && read(LEGACY_INGEST_TOKEN_ENV).is_some() {
            return Err(format!(
                "{LEGACY_INGEST_TOKEN_ENV} không còn được dùng: mỗi sensor cần token riêng ({}). Xem .env.example.",
                SensorRole::ALL.map(SensorRole::env_var).join(", ")
            ));
        }
        let refs: Vec<(SensorRole, &str)> = sensor_tokens
            .iter()
            .map(|(r, t)| (*r, t.as_str()))
            .collect();
        Self::new(&admin, &refs)
    }

    pub fn enabled_sensors(&self) -> Vec<&'static str> {
        self.sensors.iter().map(|(r, _)| r.name()).collect()
    }

    fn presented_token(headers: &HeaderMap) -> Option<&str> {
        let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
        let (scheme, token) = value.split_once(' ')?;
        scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
    }

    /// Sensor tương ứng với token được gửi lên (None nếu không phải token sensor nào).
    pub fn sensor_for(&self, headers: &HeaderMap) -> Option<SensorRole> {
        let presented = Self::presented_token(headers)?;
        let mut found = None;
        // So hết mọi token (không dừng sớm) để thời gian phản hồi không lộ token nào khớp.
        for (role, token) in &self.sensors {
            if constant_time_eq(presented.as_bytes(), token.as_bytes()) {
                found = Some(*role);
            }
        }
        found
    }

    pub fn is_admin_authorized(&self, headers: &HeaderMap) -> bool {
        Self::presented_token(headers)
            .is_some_and(|t| constant_time_eq(t.as_bytes(), self.admin_token.as_bytes()))
    }
}

fn check_len(name: &str, token: &str) -> Result<(), String> {
    if token.len() < MIN_TOKEN_LEN {
        return Err(format!(
            "{name} phải dài tối thiểu {MIN_TOKEN_LEN} ký tự (gợi ý: openssl rand -hex 32)"
        ));
    }
    Ok(())
}

/// So sánh không rò rỉ vị trí byte sai đầu tiên qua thời gian phản hồi.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(WWW_AUTHENTICATE, "Bearer")],
        Json(serde_json::json!({ "error": "missing or invalid bearer token" })),
    )
        .into_response()
}

/// Chỉ token sensor; gắn `SensorRole` vào request để handler kiểm tra payload và mức tin cậy.
pub async fn require_sensor_token(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    match state.api_auth.sensor_for(req.headers()) {
        Some(role) => {
            req.extensions_mut().insert(role);
            next.run(req).await
        }
        None => unauthorized(),
    }
}

pub async fn require_admin_token(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    if state.api_auth.is_admin_authorized(req.headers()) {
        next.run(req).await
    } else {
        unauthorized()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    const WAF: &str = "waf-token-0123456789abcdef0123456789abcd";
    const COWRIE: &str = "cowrie-token-0123456789abcdef0123456789";
    const ADMIN: &str = "admin-token-0123456789abcdef0123456789ab";

    fn headers_with(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        h
    }

    fn auth() -> ApiAuth {
        ApiAuth::new(
            ADMIN,
            &[
                (SensorRole::WafShipper, WAF),
                (SensorRole::CowrieShipper, COWRIE),
            ],
        )
        .unwrap()
    }

    #[test]
    fn test_auth_rejects_short_shared_or_missing_tokens() {
        assert!(ApiAuth::new("short", &[(SensorRole::WafShipper, WAF)]).is_err());
        assert!(ApiAuth::new(ADMIN, &[(SensorRole::WafShipper, "short")]).is_err());
        assert!(ApiAuth::new(ADMIN, &[]).is_err(), "Cần ít nhất 1 sensor");
        assert!(
            ApiAuth::new(ADMIN, &[(SensorRole::WafShipper, ADMIN)]).is_err(),
            "Sensor không được dùng token admin"
        );
        assert!(
            ApiAuth::new(
                ADMIN,
                &[
                    (SensorRole::WafShipper, WAF),
                    (SensorRole::CowrieShipper, WAF)
                ]
            )
            .is_err(),
            "Hai sensor không được dùng chung token"
        );
        assert!(ApiAuth::new(
            ADMIN,
            &[
                (SensorRole::WafShipper, WAF),
                (SensorRole::WafShipper, COWRIE)
            ]
        )
        .is_err());
    }

    #[test]
    fn test_auth_identifies_each_sensor_and_keeps_admin_separate() {
        let auth = auth();
        let waf = headers_with(&format!("Bearer {WAF}"));
        let cowrie = headers_with(&format!("bearer {COWRIE}"));
        let admin = headers_with(&format!("Bearer {ADMIN}"));
        assert_eq!(auth.sensor_for(&waf), Some(SensorRole::WafShipper));
        assert_eq!(auth.sensor_for(&cowrie), Some(SensorRole::CowrieShipper));
        assert_eq!(auth.sensor_for(&admin), None, "Admin không gửi telemetry");
        assert!(
            !auth.is_admin_authorized(&waf),
            "Sensor không được làm admin"
        );
        assert!(auth.is_admin_authorized(&admin));
    }

    #[test]
    fn test_auth_rejects_missing_wrong_or_non_bearer_credentials() {
        let auth = auth();
        assert_eq!(auth.sensor_for(&HeaderMap::new()), None);
        assert_eq!(auth.sensor_for(&headers_with("Bearer wrong-token")), None);
        assert_eq!(
            auth.sensor_for(&headers_with(&format!("Basic {WAF}"))),
            None
        );
        assert!(!auth.is_admin_authorized(&headers_with(&format!("Bearer {ADMIN}x"))));
    }

    #[test]
    fn test_sensor_trust_comes_from_identity_not_payload() {
        assert!(SensorRole::CowrieShipper.is_zero_fp_honeypot());
        assert!(!SensorRole::WazuhBridge.is_zero_fp_honeypot());
        assert!(SensorRole::WafShipper.may_auto_execute());
        assert!(!SensorRole::WazuhBridge.may_auto_execute());
    }
}
