use crate::commands::file_info;
use crate::error::AppError;
use std::fs;
use std::path::{Path, PathBuf};

pub fn export_json_report(path: &str) -> Result<String, AppError> {
    let result = file_info::analyze_file(path)?;
    let out_path = default_report_path(path);
    let json = serde_json::to_string_pretty(&result)
        .map_err(|e| AppError::internal(format!("Failed to serialize report: {}", e)))?;
    fs::write(&out_path, json).map_err(|e| map_io(e, &out_path))?;
    Ok(out_path.to_string_lossy().to_string())
}

fn default_report_path(input: &str) -> PathBuf {
    let src = Path::new(input);
    let parent = src.parent().unwrap_or_else(|| Path::new("."));
    let stem = src.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let mut candidate = parent.join(format!("{}_datashadow_report.json", stem));
    let mut i = 1;
    while candidate.exists() {
        candidate = parent.join(format!("{}_datashadow_report_{}.json", stem, i));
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
        let p = default_report_path("C:/tmp/photo.jpg");
        assert!(p.to_string_lossy().contains("photo_datashadow_report.json"));
    }
}
