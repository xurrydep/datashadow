pub mod archive;
pub mod file_type;
pub mod image;
pub mod metadata;
pub mod office;
pub mod pdf;
pub mod text_content;

use crate::error::AppError;
use crate::models::file_info::{AnalysisResult, AnalysisStatus, FileInfo, Finding};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;

pub struct ScanReport {
    pub findings: Vec<Finding>,
    pub errors: Vec<String>,
}

/// Phase 2 entry point. Runs available scanners and returns normalized findings.
/// Scanners are best-effort: one scanner failing does not abort the whole analysis.
pub fn scan_file(info: &FileInfo) -> ScanReport {
    let mut findings: Vec<Finding> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    let kind = file_type::detect_file_type(&info.path, &info.extension);
    findings.push(file_type::file_type_finding(&kind, &info.name));

    match metadata::scan_metadata(&info.path) {
        Ok(mut report) => {
            findings.append(&mut report.findings);
            errors.append(&mut report.errors);
        }
        Err(err) => {
            errors.push(format!("Metadata scanner could not run: {}", err.message));
        }
    }

    if let Some(report) = pdf::scan_pdf(&info.path, &kind.detected_kind) {
        let mut report = report;
        findings.append(&mut report.findings);
        errors.append(&mut report.errors);
    }

    if let Some(report) = office::scan_office(&info.path, &kind.detected_kind, &info.extension) {
        let mut report = report;
        findings.append(&mut report.findings);
        errors.append(&mut report.errors);
    }

    if let Some(report) = archive::scan_archive(&info.path, &kind.detected_kind, &info.extension) {
        let mut report = report;
        findings.append(&mut report.findings);
        errors.append(&mut report.errors);
    }

    if let Some(report) = image::scan_image(&info.path, &kind.detected_kind, &info.extension) {
        let mut report = report;
        findings.append(&mut report.findings);
        errors.append(&mut report.errors);
    }

    if let Some(report) = text_content::scan_text_content(&info.path, &kind.detected_kind, &info.extension) {
        let mut report = report;
        findings.append(&mut report.findings);
        errors.append(&mut report.errors);
    }

    // Central risk normalization (Phase 4).
    findings = findings.into_iter().map(crate::risk::normalize_finding).collect();

    dedupe_findings(&mut findings);

    // Stable ordering: highest risk first, then label.
    findings.sort_by(|a, b| {
        risk_rank(&a.risk).cmp(&risk_rank(&b.risk)).then_with(|| a.label.cmp(&b.label))
    });

    ScanReport { findings, errors }
}

pub fn build_analysis_result(info: FileInfo) -> Result<AnalysisResult, AppError> {
    let source_sha256 = sha256_file(&info.path).ok();
    let report = scan_file(&info);
    let summary = crate::models::file_info::AnalysisSummary::from_findings(&report.findings);
    let status = if report.errors.is_empty() {
        AnalysisStatus::Ok
    } else {
        AnalysisStatus::Partial
    };

    Ok(AnalysisResult {
        schema_version: "1.0".to_string(),
        file: info,
        source_sha256,
        status,
        findings: report.findings,
        errors: report.errors,
        summary,
    })
}

fn dedupe_findings(findings: &mut Vec<Finding>) {
    let mut seen = std::collections::HashSet::new();
    findings.retain(|f| {
        // Dedupe by semantic identity to avoid repeating the same fact from multiple scanners.
        let key = format!(
            "{}|{}|{}",
            f.category.to_ascii_lowercase(),
            f.label.to_ascii_lowercase(),
            f.value.trim().to_ascii_lowercase()
        );
        seen.insert(key)
    });
}

fn risk_rank(risk: &crate::models::file_info::RiskLevel) -> u8 {
    match risk {
        crate::models::file_info::RiskLevel::Critical => 0,
        crate::models::file_info::RiskLevel::High => 1,
        crate::models::file_info::RiskLevel::Medium => 2,
        crate::models::file_info::RiskLevel::Low => 3,
        crate::models::file_info::RiskLevel::Info => 4,
    }
}

fn sha256_file(path: &str) -> Result<String, std::io::Error> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}
