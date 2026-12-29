use crate::models::file_info::{Finding, RiskLevel};
use std::fs::File;
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTypeInfo {
    pub detected_kind: String,
    pub magic_label: Option<String>,
    pub extension: String,
    pub mismatch: bool,
    pub confidence: &'static str, // "high" | "medium" | "low"
}

pub fn detect_file_type(path: &str, extension: &str) -> FileTypeInfo {
    let ext = extension.to_lowercase();
    let magic = read_magic(path).ok().and_then(|bytes| detect_magic(&bytes));

    let (detected_kind, mismatch, confidence) = match (&magic, ext.as_str()) {
        (Some(m), _) if !ext.is_empty() && !m.extensions.is_empty() && !m.extensions.contains(&ext.as_str()) => {
            (m.kind.to_string(), true, "high")
        }
        (Some(m), _) => (m.kind.to_string(), false, "high"),
        (None, "") => ("unknown".to_string(), false, "low"),
        (None, e) => (extension_kind_fallback(e).to_string(), false, "low"),
    };

    FileTypeInfo {
        detected_kind,
        magic_label: magic.map(|m| m.label.to_string()),
        extension: ext,
        mismatch,
        confidence,
    }
}

pub fn file_type_finding(info: &FileTypeInfo, file_name: &str) -> Finding {
    let (risk, reason, impact, recommendation) = if info.mismatch {
        (
            RiskLevel::Medium,
            "The file extension does not match the detected content signature (magic bytes).".to_string(),
            "The file type may be misrepresented. In some cases this can indicate concealment or misleading naming.".to_string(),
            "Verify the file source. Treat the file according to its actual content type, not its extension.".to_string(),
        )
    } else {
        (
            RiskLevel::Info,
            "File type was detected using magic bytes and/or extension.".to_string(),
            "Type detection helps select the appropriate forensic scanners.".to_string(),
            "No action required.".to_string(),
        )
    };

    let value = match &info.magic_label {
        Some(m) => format!("{} ({})", info.detected_kind, m),
        None => info.detected_kind.clone(),
    };

    Finding {
        id: format!("filetype:{}", file_name),
        category: "system".to_string(),
        key: "file.type_detected".to_string(),
        label: "Detected File Type".to_string(),
        value,
        location: "file header".to_string(),
        risk,
        reason,
        impact,
        recommendation,
        cleanable: false,
        source: "file_type_scanner".to_string(),
    }
}

struct MagicMatch {
    kind: &'static str,
    label: &'static str,
    extensions: &'static [&'static str],
}

fn read_magic(path: &str) -> Result<Vec<u8>, std::io::Error> {
    let mut file = File::open(Path::new(path))?;
    let mut buf = [0u8; 64];
    let n = file.read(&mut buf)?;
    Ok(buf[..n].to_vec())
}

fn detect_magic(bytes: &[u8]) -> Option<MagicMatch> {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(MagicMatch { kind: "image/jpeg", label: "JPEG SOI", extensions: &["jpg", "jpeg"] });
    }
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(MagicMatch { kind: "image/png", label: "PNG signature", extensions: &["png"] });
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(MagicMatch { kind: "image/gif", label: "GIF header", extensions: &["gif"] });
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(MagicMatch { kind: "image/webp", label: "RIFF WEBP", extensions: &["webp"] });
    }
    if bytes.starts_with(b"BM") {
        return Some(MagicMatch { kind: "image/bmp", label: "BMP header", extensions: &["bmp"] });
    }
    if bytes.len() >= 4 && (&bytes[0..4] == b"II*\0" || &bytes[0..4] == b"MM\0*") {
        return Some(MagicMatch { kind: "image/tiff", label: "TIFF header", extensions: &["tif", "tiff"] });
    }
    if bytes.starts_with(b"%PDF-") {
        return Some(MagicMatch { kind: "application/pdf", label: "PDF header", extensions: &["pdf"] });
    }
    if bytes.starts_with(&[0x50, 0x4B, 0x03, 0x04]) || bytes.starts_with(&[0x50, 0x4B, 0x05, 0x06]) || bytes.starts_with(&[0x50, 0x4B, 0x07, 0x08]) {
        return Some(MagicMatch { kind: "application/zip", label: "ZIP container", extensions: &["zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "jar"] });
    }
    if bytes.starts_with(&[0x1F, 0x8B]) {
        return Some(MagicMatch { kind: "application/gzip", label: "GZIP header", extensions: &["gz", "tgz"] });
    }
    if bytes.starts_with(b"7z\xBC\xAF\x27\x1C") {
        return Some(MagicMatch { kind: "application/x-7z-compressed", label: "7z header", extensions: &["7z"] });
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return Some(MagicMatch { kind: "image/heif", label: "ISO BMFF ftyp", extensions: &["heic", "heif", "avif", "mp4", "mov"] });
    }
    if bytes.starts_with(b"{\\rtf") {
        return Some(MagicMatch { kind: "application/rtf", label: "RTF header", extensions: &["rtf"] });
    }
    if bytes.starts_with(&[0x7F, b'E', b'L', b'F']) {
        return Some(MagicMatch { kind: "application/x-elf", label: "ELF header", extensions: &[] });
    }
    if bytes.starts_with(b"MZ") {
        return Some(MagicMatch { kind: "application/x-msdownload", label: "PE/MZ header", extensions: &["exe", "dll", "sys"] });
    }
    if is_probably_text(bytes) {
        return Some(MagicMatch { kind: "text/plain", label: "UTF-8/ASCII text (heuristic)", extensions: &["txt", "csv", "json", "xml", "md", "log"] });
    }
    None
}

fn is_probably_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let sample = &bytes[..bytes.len().min(64)];
    let mut printable = 0usize;
    for &b in sample {
        if b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80 {
            printable += 1;
        }
    }
    printable * 100 / sample.len() >= 90
}

fn extension_kind_fallback(ext: &str) -> &'static str {
    match ext {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "tif" | "tiff" => "image/tiff",
        "heic" | "heif" => "image/heif",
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
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp(name: &str, bytes: &[u8]) -> String {
        let mut path = std::env::temp_dir();
        path.push(format!("datashadow_ft_{}_{}", std::process::id(), name));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(bytes).unwrap();
        path.to_string_lossy().to_string()
    }

    #[test]
    fn detects_jpeg() {
        let p = temp("jpeg.jpg", &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]);
        let info = detect_file_type(&p, "jpg");
        assert_eq!(info.detected_kind, "image/jpeg");
        assert!(!info.mismatch);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn detects_pdf() {
        let p = temp("doc.pdf", b"%PDF-1.7\n...");
        let info = detect_file_type(&p, "pdf");
        assert_eq!(info.detected_kind, "application/pdf");
        assert!(!info.mismatch);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn detects_extension_mismatch() {
        let p = temp("mismatch.jpg", b"%PDF-1.7\n...");
        let info = detect_file_type(&p, "jpg");
        assert_eq!(info.detected_kind, "application/pdf");
        assert!(info.mismatch);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn detects_zip_container() {
        let p = temp("doc.docx", &[0x50, 0x4B, 0x03, 0x04, 0x14, 0x00]);
        let info = detect_file_type(&p, "docx");
        assert_eq!(info.detected_kind, "application/zip");
        assert!(!info.mismatch);
        let _ = std::fs::remove_file(p);
    }
}
