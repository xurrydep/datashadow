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
    #[test]
    fn report_path_has_name() {
        let p = default_report_path("C:/tmp/photo.jpg", "json");
        assert!(p.to_string_lossy().contains("photo_datashadow_report.json"));
    }
}
