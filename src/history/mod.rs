use crate::error::AppError;
use crate::models::file_info::AnalysisResult;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub analyzed_at: String,
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub status: String,
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub source_sha256: Option<String>,
}

pub fn save_analysis(result: &AnalysisResult) -> Result<(), AppError> {
    let dir = history_dir()?;
    fs::create_dir_all(&dir).map_err(|e| AppError::internal(format!("Failed to create history dir: {}", e)))?;
    let file = dir.join("history.json");
    let mut entries = load_entries(&file);
    entries.insert(0, HistoryEntry {
        analyzed_at: Utc::now().to_rfc3339(),
        path: result.file.path.clone(),
        name: result.file.name.clone(),
        size_bytes: result.file.size_bytes,
        status: format!("{:?}", result.status).to_uppercase(),
        total_findings: result.summary.total,
        critical: result.summary.critical,
        high: result.summary.high,
        medium: result.summary.medium,
        low: result.summary.low,
        info: result.summary.info,
        source_sha256: result.source_sha256.clone(),
    });
    if entries.len() > 200 { entries.truncate(200); }
    let json = serde_json::to_string_pretty(&entries).map_err(|e| AppError::internal(format!("Failed to serialize history: {}", e)))?;
    fs::write(&file, json).map_err(|e| AppError::internal(format!("Failed to write history: {}", e)))?;
    Ok(())
}

pub fn load_recent(limit: usize) -> Vec<HistoryEntry> {
    let file = match history_dir() { Ok(d) => d.join("history.json"), Err(_) => return vec![] };
    let mut entries = load_entries(&file);
    if entries.len() > limit { entries.truncate(limit); }
    entries
}

fn load_entries(file: &PathBuf) -> Vec<HistoryEntry> {
    let Ok(data) = fs::read_to_string(file) else { return vec![]; };
    serde_json::from_str(&data).unwrap_or_default()
}

fn history_dir() -> Result<PathBuf, AppError> {
    if let Ok(appdata) = std::env::var("APPDATA") {
        return Ok(PathBuf::from(appdata).join("DataShadow"));
    }
    if let Ok(home) = std::env::var("HOME") {
        return Ok(PathBuf::from(home).join(".datashadow"));
    }
    Err(AppError::internal("Could not resolve app data directory."))
}
