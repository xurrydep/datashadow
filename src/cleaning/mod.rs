use crate::commands::file_info;
use crate::error::AppError;
use crate::models::file_info::AnalysisResult;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleaningResult {
    pub source_path: String,
    pub cleaned_path: String,
    pub source_sha256: String,
    pub cleaned_sha256: String,
    pub source_size_bytes: u64,
    pub cleaned_size_bytes: u64,
    pub tool: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CleaningOptions {
    pub remove_all_metadata: bool,
    pub remove_gps: bool,
    pub remove_author: bool,
    pub remove_timestamps: bool,
    pub remove_software: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleaningComparison {
    pub cleaning: CleaningResult,
    pub before: AnalysisResult,
    pub after: AnalysisResult,
    pub removed_findings: usize,
    pub remaining_findings: usize,
}

#[allow(dead_code)]
pub fn clean_metadata_copy(path: &str) -> Result<CleaningResult, AppError> {
    clean_metadata_copy_with_options(path, &CleaningOptions { remove_all_metadata: true, remove_gps: false, remove_author: false, remove_timestamps: false, remove_software: false })
}

pub fn clean_metadata_copy_with_options(path: &str, options: &CleaningOptions) -> Result<CleaningResult, AppError> {
    let src = PathBuf::from(path.trim());
    if !src.is_absolute() {
        return Err(AppError::invalid_path("File path must be absolute."));
    }
    let meta = fs::symlink_metadata(&src).map_err(|e| map_io(e, &src))?;
    if meta.file_type().is_symlink() {
        return Err(AppError::unsupported("Symbolic links are not supported."));
    }
    if !meta.is_file() {
        return Err(AppError::unsupported("Only regular files can be cleaned."));
    }

    let source_sha256 = sha256_file(&src)?;
    let source_size_bytes = fs::metadata(&src).map_err(|e| map_io(e, &src))?.len();
    let cleaned_path = default_cleaned_path(&src);

    let mut notes = Vec::new();
    let tool = if let Some(exiftool) = resolve_exiftool() {
        let mut cmd = Command::new(&exiftool);
        if options.remove_all_metadata {
            cmd.arg("-all=");
            notes.push("Metadata removal attempted with ExifTool (-all=).".to_string());
        } else {
            if options.remove_gps {
                cmd.arg("-gps:all=");
                notes.push("GPS/location metadata removal attempted (-gps:all=).".to_string());
            }
            if options.remove_author {
                cmd.arg("-author=").arg("-creator=").arg("-xmp:creator=").arg("-dc:creator=").arg("-artist=").arg("-copyright=");
                notes.push("Author/creator metadata removal attempted.".to_string());
            }
            if options.remove_timestamps {
                cmd.arg("-alldates=").arg("-createdate=").arg("-modifydate=").arg("-metadatadate=").arg("-filemodifydate=");
                notes.push("Timestamp metadata removal attempted.".to_string());
            }
            if options.remove_software {
                cmd.arg("-software=").arg("-creatorTool=").arg("-producer=").arg("-history=");
                notes.push("Software/history metadata removal attempted.".to_string());
            }
            if !options.remove_gps && !options.remove_author && !options.remove_timestamps && !options.remove_software {
                return Err(AppError::invalid_path("No cleaning option selected."));
            }
        }
        let output = cmd
            .arg("-o")
            .arg(&cleaned_path)
            .arg("--")
            .arg(&src)
            .output()
            .map_err(|e| AppError::internal(format!("Failed to execute ExifTool: {}", e)))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let msg = if !stderr.is_empty() { stderr } else { stdout };
            return Err(AppError::internal(format!("ExifTool cleaning failed: {}", msg)));
        }
        notes.push("Original file was preserved; cleaned copy was created.".to_string());
        "exiftool".to_string()
    } else {
        fs::copy(&src, &cleaned_path).map_err(|e| map_io(e, &cleaned_path))?;
        notes.push("ExifTool not found. Created an exact copy only; no metadata was removed.".to_string());
        notes.push("Install ExifTool to enable metadata cleaning.".to_string());
        "copy-only".to_string()
    };

    let cleaned_sha256 = sha256_file(&cleaned_path)?;
    let cleaned_size_bytes = fs::metadata(&cleaned_path).map_err(|e| map_io(e, &cleaned_path))?.len();

    Ok(CleaningResult {
        source_path: src.to_string_lossy().to_string(),
        cleaned_path: cleaned_path.to_string_lossy().to_string(),
        source_sha256,
        cleaned_sha256,
        source_size_bytes,
        cleaned_size_bytes,
        tool,
        notes,
    })
}

pub fn clean_and_compare(path: &str) -> Result<CleaningComparison, AppError> {
    clean_and_compare_with_options(path, &CleaningOptions { remove_all_metadata: true, remove_gps: false, remove_author: false, remove_timestamps: false, remove_software: false })
}

pub fn clean_and_compare_with_options(path: &str, options: &CleaningOptions) -> Result<CleaningComparison, AppError> {
    let before = file_info::analyze_file(path)?;
    let cleaning = clean_metadata_copy_with_options(path, options)?;
    let after = file_info::analyze_file(&cleaning.cleaned_path)?;

    let before_keys: std::collections::HashSet<String> = before
        .findings
        .iter()
        .map(|f| format!("{}|{}|{}", f.category.to_ascii_lowercase(), f.label.to_ascii_lowercase(), f.value.to_ascii_lowercase()))
        .collect();
    let after_keys: std::collections::HashSet<String> = after
        .findings
        .iter()
        .map(|f| format!("{}|{}|{}", f.category.to_ascii_lowercase(), f.label.to_ascii_lowercase(), f.value.to_ascii_lowercase()))
        .collect();
    let removed_findings = before_keys.difference(&after_keys).count();
    let remaining_findings = after.findings.len();

    let mut comparison = CleaningComparison { cleaning, before, after, removed_findings, remaining_findings };
    let report_path = PathBuf::from(format!("{}.comparison.json", comparison.cleaning.cleaned_path));
    if let Ok(json) = serde_json::to_string_pretty(&comparison) {
        if fs::write(&report_path, json).is_ok() {
            comparison.cleaning.notes.push(format!("Comparison report saved: {}", report_path.to_string_lossy()));
        }
    }

    Ok(comparison)
}

fn default_cleaned_path(src: &Path) -> PathBuf {
    let parent = src.parent().unwrap_or_else(|| Path::new("."));
    let stem = src.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = src.extension().and_then(|s| s.to_str()).unwrap_or("");
    let mut candidate = if ext.is_empty() {
        parent.join(format!("{}_cleaned", stem))
    } else {
        parent.join(format!("{}_cleaned.{}", stem, ext))
    };
    let mut i = 1;
    while candidate.exists() {
        candidate = if ext.is_empty() {
            parent.join(format!("{}_cleaned_{}", stem, i))
        } else {
            parent.join(format!("{}_cleaned_{}.{}", stem, i, ext))
        };
        i += 1;
    }
    candidate
}

fn sha256_file(path: &Path) -> Result<String, AppError> {
    let mut file = fs::File::open(path).map_err(|e| map_io(e, path))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).map_err(|e| map_io(e, path))?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn resolve_exiftool() -> Option<String> {
    for candidate in ["exiftool", "exiftool.exe"] {
        let ok = Command::new(candidate).arg("-ver").output().map(|o| o.status.success()).unwrap_or(false);
        if ok { return Some(candidate.to_string()); }
    }
    None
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
    use std::io::Write;

    #[test]
    fn makes_cleaned_path() {
        let p = PathBuf::from("C:/tmp/photo.jpg");
        let out = default_cleaned_path(&p);
        assert!(out.to_string_lossy().contains("photo_cleaned.jpg"));
    }

    #[test]
    fn hashes_file() {
        let mut path = std::env::temp_dir();
        path.push(format!("datashadow_hash_{}.txt", std::process::id()));
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(b"hello").unwrap();
        let h = sha256_file(&path).unwrap();
        assert_eq!(h.len(), 64);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn clean_and_compare_creates_copy() {
        let mut path = std::env::temp_dir();
        path.push(format!("datashadow_clean_{}.txt", std::process::id()));
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(b"hello").unwrap();
        let cmp = clean_and_compare(path.to_string_lossy().as_ref()).unwrap();
        assert!(Path::new(&cmp.cleaning.cleaned_path).exists());
        assert_eq!(cmp.cleaning.source_sha256.len(), 64);
        assert_eq!(cmp.cleaning.cleaned_sha256.len(), 64);
        let _ = fs::remove_file(&cmp.cleaning.cleaned_path);
        let _ = fs::remove_file(path);
    }
}
