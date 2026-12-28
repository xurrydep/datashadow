use crate::error::AppError;
use crate::models::file_info::AnalysisResult;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AiConfig {
    pub enabled: bool,
    pub endpoint: Option<String>, // e.g. https://api.openai.com/v1/chat/completions
    pub model: Option<String>,    // user-provided
    pub api_key: Option<String>,  // user-provided, stored locally
}

pub fn load_config() -> AiConfig {
    let path = match config_path() { Ok(p) => p, Err(_) => return AiConfig::default() };
    let Ok(data) = fs::read_to_string(path) else { return AiConfig::default(); };
    serde_json::from_str(&data).unwrap_or_default()
}

pub fn config_path() -> Result<PathBuf, AppError> {
    if let Ok(appdata) = std::env::var("APPDATA") {
        return Ok(PathBuf::from(appdata).join("DataShadow").join("config.json"));
    }
    if let Ok(home) = std::env::var("HOME") {
        return Ok(PathBuf::from(home).join(".datashadow").join("config.json"));
    }
    Err(AppError::internal("Could not resolve config directory."))
}

pub fn build_prompt(result: &AnalysisResult) -> String {
    // Only metadata summary is included. No file bytes/content.
    let mut lines = Vec::new();
    lines.push("Explain these file privacy findings for a non-technical user. Be factual. Do not invent findings.".to_string());
    lines.push(format!("File: {} ({}, {} bytes)", result.file.name, result.file.extension, result.file.size_bytes));
    lines.push(format!("Summary: total={}, critical={}, high={}, medium={}, low={}, info={}", result.summary.total, result.summary.critical, result.summary.high, result.summary.medium, result.summary.low, result.summary.info));
    for f in result.findings.iter().take(40) {
        lines.push(format!("- [{:?}] {}: {} (reason: {})", f.risk, f.label, f.value, f.reason));
    }
    if result.findings.len() > 40 { lines.push(format!("... and {} more findings", result.findings.len() - 40)); }
    lines.join("\n")
}

pub fn explain_result(result: &AnalysisResult) -> Result<String, AppError> {
    let cfg = load_config();
    if !cfg.enabled {
        let p = config_path().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| "(unknown)".to_string());
        return Err(AppError::unsupported(format!("AI explainer is disabled. Enable it in local config ({}) and provide your own API key.", p)));
    }
    let endpoint = cfg.endpoint.ok_or_else(|| AppError::invalid_path("AI endpoint is not configured."))?;
    let model = cfg.model.ok_or_else(|| AppError::invalid_path("AI model is not configured."))?;
    let api_key = cfg.api_key.ok_or_else(|| AppError::invalid_path("AI API key is not configured."))?;

    let prompt = build_prompt(result);
    let body = serde_json::json!({
        "model": model,
        "messages": [
            {"role":"system","content":"You are a privacy analyst. Explain findings clearly and factually."},
            {"role":"user","content": prompt}
        ],
        "temperature": 0.2
    });

    let resp = ureq::post(&endpoint)
        .set("Authorization", &format!("Bearer {}", api_key))
        .set("Content-Type", "application/json")
        .send_json(body)
        .map_err(|e| AppError::internal(format!("AI request failed: {}", e)))?;

    let json: serde_json::Value = resp.into_json().map_err(|e| AppError::internal(format!("AI response parse failed: {}", e)))?;
    let text = json["choices"][0]["message"]["content"].as_str().unwrap_or("").trim().to_string();
    if text.is_empty() {
        return Err(AppError::internal("AI response did not contain explanation text."));
    }
    Ok(text)
}
