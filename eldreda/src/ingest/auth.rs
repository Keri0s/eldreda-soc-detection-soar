//! Xác thực HTTP API bằng bearer token theo vai trò (docs/security/threat-model.md):
//! - **Ingest token** (P3 sensor / log shipper / Wazuh bridge): chỉ được `POST /api/v1/ingest`.
//! - **Admin token** (P4 SOC Analyst / P5 Admin): đọc stats & blocklist, HITL override, policy reload.
//!
//! `/health` và `/metrics` (Prometheus scrape) không cần token.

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
pub const INGEST_TOKEN_ENV: &str = "ELDREDA_INGEST_TOKEN";
pub const ADMIN_TOKEN_ENV: &str = "ELDREDA_ADMIN_TOKEN";

#[derive(Clone)]
pub struct ApiAuth {
    ingest_token: String,
    admin_token: String,
}

impl std::fmt::Debug for ApiAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApiAuth { ingest_token: <redacted>, admin_token: <redacted> }")
    }
}

impl ApiAuth {
    pub fn new(ingest_token: &str, admin_token: &str) -> Result<Self, String> {
        let ingest = ingest_token.trim();
        let admin = admin_token.trim();
        for (name, token) in [(INGEST_TOKEN_ENV, ingest), (ADMIN_TOKEN_ENV, admin)] {
            if token.len() < MIN_TOKEN_LEN {
                return Err(format!(
                    "{name} phải dài tối thiểu {MIN_TOKEN_LEN} ký tự (gợi ý: openssl rand -hex 32)"
                ));
            }
        }
        if constant_time_eq(ingest.as_bytes(), admin.as_bytes()) {
            return Err(format!(
                "{INGEST_TOKEN_ENV} và {ADMIN_TOKEN_ENV} phải khác nhau (tách quyền sensor và analyst)"
            ));
        }
        Ok(Self {
            ingest_token: ingest.to_string(),
            admin_token: admin.to_string(),
        })
    }

    /// Đọc 2 token từ biến môi trường; `eldreda serve` từ chối khởi động nếu thiếu.
    pub fn from_env() -> Result<Self, String> {
        let read = |name: &str| {
            std::env::var(name).map_err(|_| {
                format!("Thiếu biến môi trường {name}. Xem .env.example để tạo token.")
            })
        };
        Self::new(&read(INGEST_TOKEN_ENV)?, &read(ADMIN_TOKEN_ENV)?)
    }

    fn presented_token(headers: &HeaderMap) -> Option<&str> {
        let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
        let (scheme, token) = value.split_once(' ')?;
        scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
    }

    /// Sensor hoặc admin đều được gửi telemetry.
    pub fn is_ingest_authorized(&self, headers: &HeaderMap) -> bool {
        Self::presented_token(headers).is_some_and(|t| {
            constant_time_eq(t.as_bytes(), self.ingest_token.as_bytes())
                | constant_time_eq(t.as_bytes(), self.admin_token.as_bytes())
        })
    }

    pub fn is_admin_authorized(&self, headers: &HeaderMap) -> bool {
        Self::presented_token(headers)
            .is_some_and(|t| constant_time_eq(t.as_bytes(), self.admin_token.as_bytes()))
    }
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

pub async fn require_ingest_token(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    if state.api_auth.is_ingest_authorized(req.headers()) {
        next.run(req).await
    } else {
        unauthorized()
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

    const INGEST: &str = "ingest-token-0123456789abcdef0123456789";
    const ADMIN: &str = "admin-token-0123456789abcdef0123456789ab";

    fn headers_with(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        h
    }

    #[test]
    fn test_auth_rejects_short_or_identical_tokens() {
        assert!(ApiAuth::new("short", ADMIN).is_err());
        assert!(ApiAuth::new(INGEST, "short").is_err());
        assert!(ApiAuth::new(INGEST, INGEST).is_err());
        assert!(ApiAuth::new(INGEST, ADMIN).is_ok());
    }

    #[test]
    fn test_auth_separates_sensor_and_admin_roles() {
        let auth = ApiAuth::new(INGEST, ADMIN).unwrap();
        let sensor = headers_with(&format!("Bearer {INGEST}"));
        let admin = headers_with(&format!("bearer {ADMIN}"));
        assert!(auth.is_ingest_authorized(&sensor));
        assert!(
            !auth.is_admin_authorized(&sensor),
            "Sensor không được làm admin"
        );
        assert!(auth.is_ingest_authorized(&admin));
        assert!(auth.is_admin_authorized(&admin));
    }

    #[test]
    fn test_auth_rejects_missing_wrong_or_non_bearer_credentials() {
        let auth = ApiAuth::new(INGEST, ADMIN).unwrap();
        assert!(!auth.is_ingest_authorized(&HeaderMap::new()));
        assert!(!auth.is_ingest_authorized(&headers_with("Bearer wrong-token")));
        assert!(!auth.is_ingest_authorized(&headers_with(&format!("Basic {INGEST}"))));
        assert!(!auth.is_admin_authorized(&headers_with(&format!("Bearer {ADMIN}x"))));
    }
}
