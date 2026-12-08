use reqwest::Client;
use schemars::{schema_for, JsonSchema};
use serde::{Deserialize, Deserializer, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TriageVerdictStatus {
    TruePositive,
    FalsePositive,
    BenignProbe,
    Suspicious,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum TriagePriority {
    Critical,
    High,
    Medium,
    Low,
}

/// Chuẩn hóa điểm tin cậy về khoảng `[0.0, 1.0]`:
/// Ngữ pháp GBNF của Ollama ép đúng kiểu số, nhưng SLM 3B đôi khi trả thang phần trăm (vd: `95` thay vì `0.95`).
fn deserialize_confidence_score<'de, D>(deserializer: D) -> Result<f64, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = f64::deserialize(deserializer)?;
    let normalized = if raw > 1.0 { raw / 100.0 } else { raw };
    Ok(normalized.clamp(0.0, 1.0))
}

fn default_tier_resolved() -> String {
    "tier1_slm".to_string()
}

/// Phán quyết SOC có cấu trúc (Structured Output) dùng cho cả Tier 0 tất định lẫn Tier 1 Ollama GBNF.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TriageVerdict {
    pub event_id: String,
    pub verdict: TriageVerdictStatus,
    pub priority: TriagePriority,
    #[serde(deserialize_with = "deserialize_confidence_score")]
    pub confidence_score: f64,
    pub mitre_technique: String,
    pub summary: String,
    pub key_evidence: Vec<String>,
    pub recommended_action: String,
    #[serde(default = "default_tier_resolved")]
    pub tier_resolved: String,
    #[serde(default)]
    pub pii_masked: bool,
    #[serde(default)]
    pub latency_ms: f64,
}

#[derive(Debug, Deserialize)]
struct OllamaChatMessage {
    content: String,
}

#[derive(Debug, Deserialize)]
struct OllamaChatResponse {
    message: OllamaChatMessage,
}

/// Client thuần Rust giao tiếp với Ollama local trên RTX 3050 (khóa `num_ctx=4096` giữ VRAM ~2.9 GB / 4 GB).
pub struct OllamaClient {
    pub base_url: String,
    pub model_name: String,
    pub num_ctx: u32,
    http: Client,
}

impl OllamaClient {
    pub fn new(base_url: impl Into<String>, model_name: impl Into<String>, num_ctx: u32) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(90))
            .build()
            .expect("Không khởi tạo được reqwest Client");
        Self {
            base_url: base_url.into(),
            model_name: model_name.into(),
            num_ctx,
            http,
        }
    }

    /// Đóng gói request gửi Ollama kèm JSON Schema (`schemars`) để ép khuôn GBNF 100% đúng chuẩn.
    pub fn build_chat_payload(&self, prompt: &str) -> serde_json::Value {
        let schema = serde_json::to_value(schema_for!(TriageVerdict))
            .expect("Không serialize được JSON Schema của TriageVerdict");
        serde_json::json!({
            "model": self.model_name,
            "messages": [{"role": "user", "content": prompt}],
            "stream": false,
            "format": schema,
            "options": {
                "temperature": 0.0,
                "num_ctx": self.num_ctx
            }
        })
    }

    /// Gửi prompt tới `/api/chat` kèm cơ chế thử lại 2 lần (cách 1.5s) khi dính lỗi HTTP 500 thoáng qua.
    pub async fn chat_structured(&self, prompt: &str) -> Result<TriageVerdict, String> {
        let payload = self.build_chat_payload(prompt);
        let url = format!("{}/api/chat", self.base_url.trim_end_matches('/'));
        let mut last_err = String::new();

        for attempt in 0..2 {
            match self.http.post(&url).json(&payload).send().await {
                Ok(resp) => {
                    if !resp.status().is_success() {
                        last_err = format!("Ollama trả về HTTP {}", resp.status());
                    } else {
                        let parsed: OllamaChatResponse = resp
                            .json()
                            .await
                            .map_err(|e| format!("Lỗi đọc JSON phản hồi Ollama: {e}"))?;
                        return serde_json::from_str::<TriageVerdict>(&parsed.message.content)
                            .map_err(|e| format!("Lỗi parse TriageVerdict từ SLM: {e}"));
                    }
                }
                Err(e) => {
                    last_err = format!("Lỗi kết nối Ollama: {e}");
                }
            }

            if attempt == 0 {
                tokio::time::sleep(Duration::from_millis(1500)).await;
            }
        }

        Err(last_err)
    }
}

impl Default for OllamaClient {
    fn default() -> Self {
        Self::new("http://127.0.0.1:11434", "qwen2.5:3b", 4096)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_schemars_payload_enforces_gbnf_format_and_4gb_vram_num_ctx() {
        let client = OllamaClient::default();
        let payload = client.build_chat_payload("Analyze SQLi event");

        assert_eq!(payload["model"], "qwen2.5:3b");
        assert_eq!(payload["stream"], false);
        assert_eq!(payload["options"]["num_ctx"], 4096);
        assert_eq!(payload["options"]["temperature"], 0.0);

        let schema_props = &payload["format"]["properties"];
        assert!(schema_props["verdict"].is_object());
        assert!(schema_props["confidence_score"].is_object());
        assert!(schema_props["mitre_technique"].is_object());
    }

    #[test]
    fn test_confidence_score_deserializer_normalizes_percentage_from_slm() {
        let slm_raw = r#"{
            "event_id": "evt-99",
            "verdict": "TRUE_POSITIVE",
            "priority": "CRITICAL",
            "confidence_score": 95,
            "mitre_technique": "T1190",
            "summary": "SQL Injection thành công HTTP 200",
            "key_evidence": ["UNION SELECT", "HTTP 200"],
            "recommended_action": "Chặn IP nguồn và vá truy vấn tham số hóa"
        }"#;

        let verdict: TriageVerdict =
            serde_json::from_str(slm_raw).expect("Phải tự chuẩn hóa confidence_score 95 -> 0.95");
        assert!((verdict.confidence_score - 0.95).abs() < 1e-6);
        assert_eq!(verdict.verdict, TriageVerdictStatus::TruePositive);
        assert_eq!(verdict.priority, TriagePriority::Critical);
    }
}
