use crate::commands::file_info;
use crate::error::AppError;
use crate::models::file_info::AnalysisResult;
use std::fs;
use std::path::{Path, PathBuf};

pub fn export_json_report(path: &str) -> Result<String, AppError> {
    let result = file_info::analyze_file(path)?;
    let out_path = default_report_path(path, "json");
    let json = serde_json::to_string_pretty(&result)
        .map_err(|e| AppError::internal(format!("Failed to serialize report: {}", e)))?;
    fs::write(&out_path, json).map_err(|e| map_io(e, &out_path))?;
    Ok(out_path.to_string_lossy().to_string())
}

pub fn export_html_report(path: &str) -> Result<String, AppError> {
    let result = file_info::analyze_file(path)?;
    let out_path = default_report_path(path, "html");
    let html = render_html(&result);
    fs::write(&out_path, html).map_err(|e| map_io(e, &out_path))?;
    Ok(out_path.to_string_lossy().to_string())
}

pub fn export_pdf_report(path: &str) -> Result<String, AppError> {
    let result = file_info::analyze_file(path)?;
    let out_path = default_report_path(path, "pdf");
    let pdf = render_simple_pdf(&result);
    fs::write(&out_path, pdf).map_err(|e| map_io(e, &out_path))?;
    Ok(out_path.to_string_lossy().to_string())
}

pub fn export_csv_report(path: &str) -> Result<String, AppError> {
    let result = file_info::analyze_file(path)?;
    let out_path = default_report_path(path, "csv");
    let mut csv = String::from("risk,category,label,value,key,location,source,cleanable,reason,recommendation\n");
    for f in &result.findings {
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{}\n",
            csv_escape(&format!("{:?}", f.risk).to_uppercase()),
            csv_escape(&f.category),
            csv_escape(&f.label),
            csv_escape(&f.value),
            csv_escape(&f.key),
            csv_escape(&f.location),
            csv_escape(&f.source),
            csv_escape(if f.cleanable { "yes" } else { "no" }),
            csv_escape(&f.reason),
            csv_escape(&f.recommendation),
        ));
    }
    fs::write(&out_path, csv).map_err(|e| map_io(e, &out_path))?;
    Ok(out_path.to_string_lossy().to_string())
}

fn render_html(r: &AnalysisResult) -> String {
    let mut rows = String::new();
    for f in &r.findings {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
            esc(&format!("{:?}", f.risk).to_uppercase()),
            esc(&f.category),
            esc(&f.label),
            esc(&f.value),
            esc(&f.source),
            esc(&f.recommendation),
        ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan=\"6\">No findings produced by enabled scanners.</td></tr>");
    }
    let errors = if r.errors.is_empty() { "<li>None</li>".to_string() } else { r.errors.iter().map(|e| format!("<li>{}</li>", esc(e))).collect::<Vec<_>>().join("") };

    format!("<!doctype html><html><head><meta charset=\"utf-8\"><title>DataShadow Report</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;background:#0b0f14;color:#e5edf5;padding:24px}} .card{{background:#111821;border:1px solid #223041;border-radius:10px;padding:16px;margin-bottom:16px}} table{{width:100%;border-collapse:collapse}} th,td{{border-bottom:1px solid #223041;padding:8px;text-align:left;vertical-align:top;font-size:13px}} th{{color:#93a4b8}} code{{color:#93c5fd}}</style></head>
<body><h1>DataShadow Analysis Report</h1>
<div class=\"card\"><h2>File</h2><p><b>Name:</b> {name}</p><p><b>Path:</b> {path}</p><p><b>Size:</b> {size} bytes</p><p><b>SHA-256:</b> {hash}</p><p><b>Status:</b> {status}</p></div>
<div class=\"card\"><h2>Summary</h2><p>Total: {total} | Critical: {critical} | High: {high} | Medium: {medium} | Low: {low} | Info: {info}</p></div>
<div class=\"card\"><h2>Findings</h2><table><thead><tr><th>Risk</th><th>Category</th><th>Finding</th><th>Value</th><th>Source</th><th>Recommendation</th></tr></thead><tbody>{rows}</tbody></table></div>
<div class=\"card\"><h2>Errors / Warnings</h2><ul>{errors}</ul></div>
</body></html>",
        name = esc(&r.file.name),
        path = esc(&r.file.path),
        size = r.file.size_bytes,
        hash = esc(r.source_sha256.as_deref().unwrap_or("n/a")),
        status = esc(&format!("{:?}", r.status).to_uppercase()),
        total = r.summary.total, critical = r.summary.critical, high = r.summary.high, medium = r.summary.medium, low = r.summary.low, info = r.summary.info,
        rows = rows,
        errors = errors,
    )
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn render_simple_pdf(r: &AnalysisResult) -> Vec<u8> {
    // Minimal single-page text PDF (best-effort, no external deps).
    let mut lines: Vec<String> = Vec::new();
    lines.push("DataShadow Analysis Report".to_string());
    lines.push(format!("File: {}", r.file.name));
    lines.push(format!("Path: {}", r.file.path));
    lines.push(format!("SHA-256: {}", r.source_sha256.clone().unwrap_or_else(|| "n/a".to_string())));
    lines.push(format!("Status: {:?}  Total: {}  C:{} H:{} M:{} L:{} I:{}", r.status, r.summary.total, r.summary.critical, r.summary.high, r.summary.medium, r.summary.low, r.summary.info));
    lines.push("Findings:".to_string());
    for f in r.findings.iter().take(40) {
        lines.push(format!("- [{:?}] {}: {}", f.risk, f.label, f.value.replace('\n', " ")));
    }
    if r.findings.is_empty() { lines.push("- No findings produced by enabled scanners.".to_string()); }

    let mut content = String::from("BT\n/F1 10 Tf\n50 800 Td\n");
    for (i, line) in lines.iter().enumerate() {
        let safe = pdf_escape(line);
        if i == 0 {
            content.push_str(&format!("({}) Tj\n", safe));
        } else {
            content.push_str(&format!("0 -14 Td\n({}) Tj\n", safe));
        }
    }
    content.push_str("ET\n");

    let objects = vec![
        "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n".to_string(),
        "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n".to_string(),
        "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n".to_string(),
        "4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n".to_string(),
        format!("5 0 obj << /Length {} >> stream\n{}endstream\nendobj\n", content.len(), content),
    ];

    let mut out = String::from("%PDF-1.4\n");
    let mut offsets: Vec<usize> = vec![0];
    for obj in &objects {
        offsets.push(out.len());
        out.push_str(obj);
    }
    let xref_pos = out.len();
    out.push_str(&format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1));
    for off in offsets.iter().skip(1) {
        out.push_str(&format!("{:010} 00000 n \n", off));
    }
    out.push_str(&format!("trailer << /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n", objects.len() + 1, xref_pos));
    out.into_bytes()
}

fn pdf_escape(s: &str) -> String {
    s.chars().map(|c| match c {
        '\\' => "\\\\".to_string(),
        '(' => "\\(".to_string(),
        ')' => "\\)".to_string(),
        c if c.is_ascii() && !c.is_ascii_control() => c.to_string(),
        _ => "?".to_string(),
    }).collect::<String>()
}

fn csv_escape(s: &str) -> String {
    let needs = s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r');
    let v = s.replace('"', "\"\"");
    if needs { format!("\"{}\"", v) } else { v }
}

fn default_report_path(input: &str, ext: &str) -> PathBuf {
    let src = Path::new(input);
    let parent = src.parent().unwrap_or_else(|| Path::new("."));
    let stem = src.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let mut candidate = parent.join(format!("{}_datashadow_report.{}", stem, ext));
    let mut i = 1;
    while candidate.exists() {
        candidate = parent.join(format!("{}_datashadow_report_{}.{}", stem, i, ext));
        i += 1;
    }
    candidate
}

fn map_io(err: std::io::Error, path: &Path) -> AppError {
    match err.kind() {
        std::io::ErrorKind::NotFound => AppError::file_not_found(format!("File not found: {}", path.display())),
        std::io::ErrorKind::PermissionDenied => AppError::permission_denied(format!("Permission denied: {}", path.display())),
        _ => AppError::internal(format!("File operation failed ({}): {}", path.display(), err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::file_info::{AnalysisResult, AnalysisStatus, AnalysisSummary, FileInfo};

    fn sample() -> AnalysisResult {
        AnalysisResult {
            schema_version: "1.0".into(),
            file: FileInfo {
                path: "C:/tmp/photo.jpg".into(), name: "photo.jpg".into(), extension: "jpg".into(),
                size_bytes: 10, mime_hint: Some("image/jpeg".into()), modified_at: None, created_at: None, readonly: false,
            },
            source_sha256: Some("abc".into()),
            status: AnalysisStatus::Ok,
            findings: vec![],
            errors: vec![],
            summary: AnalysisSummary { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        }
    }

    #[test]
    fn report_path_has_name() {
        let p = default_report_path("C:/tmp/photo.jpg", "json");
        assert!(p.to_string_lossy().contains("photo_datashadow_report.json"));
    }

    #[test]
    fn renders_html_and_pdf() {
        let html = render_html(&sample());
        assert!(html.contains("DataShadow Analysis Report"));
        let pdf = render_simple_pdf(&sample());
        assert!(pdf.starts_with(b"%PDF-1.4"));
    }

    #[test]
    fn csv_escapes() {
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
    }
}
