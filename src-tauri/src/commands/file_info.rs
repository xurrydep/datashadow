use crate::error::AppError;
use crate::models::file_info::{AnalysisResult, FileInfo};
use chrono::{DateTime, Utc};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const MAX_ANALYSIS_SIZE_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GB (Phase 1 safeguard)

#[tauri::command]
pub fn get_file_info(path: String) -> Result<FileInfo, AppError> {
    let path = normalize_input_path(&path)?;
    read_file_info(&path)
}

#[tauri::command]
pub fn analyze_file(path: String) -> Result<AnalysisResult, AppError> {
    let path = normalize_input_path(&path)?;
    let info = read_file_info(&path)?;

    if info.size_bytes > MAX_ANALYSIS_SIZE_BYTES {
        return Err(AppError::unsupported(format!(
            "Dosya çok büyük ({} bayt). Phase 1 güvenlik sınırı: {} bayt.",
            info.size_bytes, MAX_ANALYSIS_SIZE_BYTES
        )));
    }

    // Phase 1: gerçek tarayıcılar henüz bağlı değil.
    // Şema ve komut akışı doğrulanır; sahte bulgu üretilmez.
    let mut errors = Vec::new();
    errors.push(
        "Analiz motoru Phase 1 iskelet modundadır. Metadata/forensic tarayıcıları Phase 2-3'te eklenecektir.".to_string(),
    );

    Ok(AnalysisResult::skeleton(info, errors))
}

fn normalize_input_path(raw: &str) -> Result<PathBuf, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::invalid_path("Dosya yolu boş olamaz."));
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err(AppError::invalid_path(
            "Dosya yolu mutlak bir yol olmalıdır.",
        ));
    }
    Ok(path)
}

fn read_file_info(path: &Path) -> Result<FileInfo, AppError> {
    let symlink_meta = fs::symlink_metadata(path).map_err(|e| map_io_error(e, path))?;
    if symlink_meta.file_type().is_symlink() {
        return Err(AppError::unsupported(
            "Sembolik bağlantılar güvenlik nedeniyle analiz edilmiyor.",
        ));
    }
    if symlink_meta.is_dir() {
        return Err(AppError::unsupported(
            "Klasör seçildi. Lütfen bir dosya seçin.",
        ));
    }
    if !symlink_meta.is_file() {
        return Err(AppError::unsupported(
            "Seçilen yol normal bir dosya değil.",
        ));
    }

    let metadata = fs::metadata(path).map_err(|e| map_io_error(e, path))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("(bilinmeyen)")
        .to_string();
    let extension = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();

    let modified_at = metadata.modified().ok().and_then(system_time_to_rfc3339);
    let created_at = metadata.created().ok().and_then(system_time_to_rfc3339);

    Ok(FileInfo {
        path: path.to_string_lossy().to_string(),
        name,
        mime_hint: mime_hint_from_extension(&extension),
        extension,
        size_bytes: metadata.len(),
        modified_at,
        created_at,
        readonly: metadata.permissions().readonly(),
    })
}

fn map_io_error(err: std::io::Error, path: &Path) -> AppError {
    match err.kind() {
        std::io::ErrorKind::NotFound => {
            AppError::file_not_found(format!("Dosya bulunamadı: {}", path.display()))
        }
        std::io::ErrorKind::PermissionDenied => {
            AppError::permission_denied(format!("Erişim izni reddedildi: {}", path.display()))
        }
        _ => AppError::internal(format!(
            "Dosya bilgisi okunamadı ({}): {}",
            path.display(),
            err
        )),
    }
}

fn system_time_to_rfc3339(time: SystemTime) -> Option<String> {
    let dt: DateTime<Utc> = DateTime::<Utc>::from(time);
    Some(dt.to_rfc3339())
}

fn mime_hint_from_extension(ext: &str) -> Option<String> {
    let mime = match ext {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "tif" | "tiff" => "image/tiff",
        "heic" => "image/heic",
        "bmp" => "image/bmp",
        "pdf" => "application/pdf",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "odp" => "application/vnd.oasis.opendocument.presentation",
        "txt" => "text/plain",
        "rtf" => "application/rtf",
        "zip" => "application/zip",
        "7z" => "application/x-7z-compressed",
        "tar" => "application/x-tar",
        "gz" => "application/gzip",
        _ => return None,
    };
    Some(mime.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_file(name: &str, contents: &[u8]) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("datashadow_test_{}_{}", std::process::id(), name));
        let mut f = fs::File::create(&path).expect("create temp file");
        f.write_all(contents).expect("write temp file");
        path
    }

    #[test]
    fn reads_basic_file_info() {
        let path = temp_file("info.txt", b"hello");
        let info = read_file_info(&path).expect("should read info");
        assert_eq!(info.name, path.file_name().unwrap().to_str().unwrap());
        assert_eq!(info.extension, "txt");
        assert_eq!(info.size_bytes, 5);
        assert_eq!(info.mime_hint.as_deref(), Some("text/plain"));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn rejects_empty_path() {
        let err = normalize_input_path("   ").unwrap_err();
        assert!(err.message.contains("boş"));
    }

    #[test]
    fn rejects_missing_file() {
        let path = PathBuf::from("C:/definitely-not-existing-datashadow-file.bin");
        let err = read_file_info(&path).unwrap_err();
        assert!(matches!(err.code, crate::error::ErrorCode::FileNotFound));
    }

    #[test]
    fn analyze_returns_skeleton() {
        let path = temp_file("analyze.pdf", b"%PDF-1.4 test");
        let result = analyze_file(path.to_string_lossy().to_string()).expect("should analyze");
        assert_eq!(result.schema_version, "1.0");
        assert_eq!(result.findings.len(), 0);
        assert!(!result.errors.is_empty());
        assert_eq!(result.summary.total, 0);
        let _ = fs::remove_file(path);
    }
}
