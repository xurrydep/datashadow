use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnalysisStatus {
    Ok,
    Partial,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileInfo {
    pub path: String,
    pub name: String,
    pub extension: String,
    pub size_bytes: u64,
    pub mime_hint: Option<String>,
    pub modified_at: Option<String>,
    pub created_at: Option<String>,
    pub readonly: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub category: String,
    pub key: String,
    pub label: String,
    pub value: String,
    pub location: String,
    pub risk: RiskLevel,
    pub reason: String,
    pub impact: String,
    pub recommendation: String,
    pub cleanable: bool,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisSummary {
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl AnalysisSummary {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut summary = Self {
            total: findings.len(),
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
        };
        for finding in findings {
            match finding.risk {
                RiskLevel::Critical => summary.critical += 1,
                RiskLevel::High => summary.high += 1,
                RiskLevel::Medium => summary.medium += 1,
                RiskLevel::Low => summary.low += 1,
                RiskLevel::Info => summary.info += 1,
            }
        }
        summary
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub schema_version: String,
    pub file: FileInfo,
    pub source_sha256: Option<String>,
    pub status: AnalysisStatus,
    pub findings: Vec<Finding>,
    pub errors: Vec<String>,
    pub summary: AnalysisSummary,
}

impl AnalysisResult {
    #[allow(dead_code)]
    pub fn skeleton(file: FileInfo, errors: Vec<String>) -> Self {
        let findings: Vec<Finding> = Vec::new();
        let summary = AnalysisSummary::from_findings(&findings);
        let status = if errors.is_empty() {
            AnalysisStatus::Ok
        } else {
            AnalysisStatus::Partial
        };
        Self {
            schema_version: "1.0".to_string(),
            file,
            source_sha256: None,
            status,
            findings,
            errors,
            summary,
        }
    }
}
