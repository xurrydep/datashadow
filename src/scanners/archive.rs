use crate::models::file_info::{Finding, RiskLevel};
use crate::scanners::ScanReport;
use flate2::read::GzDecoder;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const MAX_ENTRIES: usize = 5000;
const MAX_REPORT_ITEMS: usize = 20;
const ZIP_BOMB_RATIO: u64 = 100; // uncompressed/compressed

pub fn scan_archive(path: &str, detected_kind: &str, extension: &str) -> Option<ScanReport> {
    let ext = extension.to_ascii_lowercase();
    // Skip Office/ODF containers; they are handled by the office scanner.
    if matches!(ext.as_str(), "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "jar") {
        return None;
    }

    let is_zip = ext == "zip" || (detected_kind == "application/zip" && ext.is_empty());
    let is_tar = ext == "tar";
    let is_tgz = ext == "tgz" || (ext == "gz" && path.to_ascii_lowercase().ends_with(".tar.gz"));
    let is_gz = ext == "gz" && !is_tgz;
    let is_7z = ext == "7z" || detected_kind == "application/x-7z-compressed";
    let is_rar = ext == "rar";

    if !(is_zip || is_tar || is_tgz || is_gz || is_7z || is_rar) {
        return None;
    }

    if is_7z {
        return Some(scan_7z(path));
    }
    if is_rar {
        return Some(ScanReport {
            findings: vec![finding("archive.rar", "RAR Archive Detected", "Archive container detected", "archive", RiskLevel::Info,
                "Archive was detected.",
                "Archive contents may contain sensitive files or metadata.",
                "Deep listing for RAR is not implemented. Extract and scan contents carefully in a controlled environment.", false)],
            errors: vec!["Deep listing for RAR is not implemented yet.".to_string()],
        });
    }

    if is_zip {
        return Some(scan_zip(path));
    }
    if is_tar {
        return Some(scan_tar(path));
    }
    if is_tgz {
        return Some(scan_tgz(path));
    }
    if is_gz {
        return Some(ScanReport {
            findings: vec![finding("archive.gz", "GZIP Archive Detected", "GZIP container detected", "archive", RiskLevel::Info,
                "GZIP file was detected.", "Compressed content may contain sensitive data.",
                "Decompress in a controlled environment if deeper inspection is needed.", false)],
            errors: vec![],
        });
    }
    None
}

fn scan_zip(path: &str) -> ScanReport {
    let file = match File::open(Path::new(path)) {
        Ok(f) => f,
        Err(e) => return ScanReport { findings: vec![], errors: vec![format!("Archive scanner could not open ZIP: {}", e)] },
    };
    let mut archive = match zip::ZipArchive::new(file) {
        Ok(a) => a,
        Err(e) => return ScanReport { findings: vec![], errors: vec![format!("Archive scanner could not read ZIP: {}", e)] },
    };

    let mut findings = Vec::new();
    let mut errors = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut suspicious: Vec<String> = Vec::new();
    let mut nested: Vec<String> = Vec::new();
    let mut hidden: Vec<String> = Vec::new();
    let mut risky_ext: Vec<String> = Vec::new();
    let mut total_uncompressed: u64 = 0;
    let mut total_compressed: u64 = 0;
    let mut encrypted_count = 0usize;

    let count = archive.len().min(MAX_ENTRIES);
    for i in 0..count {
        let entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(e) => { errors.push(format!("ZIP entry read error: {}", e)); continue; }
        };
        let name = entry.name().to_string();
        let lower = name.to_ascii_lowercase();
        total_uncompressed = total_uncompressed.saturating_add(entry.size());
        total_compressed = total_compressed.saturating_add(entry.compressed_size());
        if entry.encrypted() { encrypted_count += 1; }

        if is_path_traversal(&name) || name.starts_with('/') || name.starts_with('\\') || name.contains('\0') {
            suspicious.push(name.clone());
        }
        if is_nested_archive(&lower) { nested.push(name.clone()); }
        if is_hidden_name(&lower) { hidden.push(name.clone()); }
        if is_sensitive_extension(&lower) { risky_ext.push(name.clone()); }
        names.push(name);
    }

    findings.push(finding("archive.entry_count", "Archive Entry Count", &format!("{}", archive.len()), "archive structure", RiskLevel::Info,
        "Archive contains multiple entries.", "Contained files may include hidden or sensitive data.", "Review archive contents before sharing.", false));

    if archive.len() > MAX_ENTRIES {
        errors.push(format!("Archive entry listing capped at {} entries.", MAX_ENTRIES));
    }
    if encrypted_count > 0 {
        findings.push(finding("archive.encrypted_entries", "Encrypted Entries", &format!("{} encrypted entries detected", encrypted_count), "archive structure", RiskLevel::Info,
            "Some entries are encrypted.", "Encryption limits inspection; hidden content may still exist.", "Inspect with authorized credentials when appropriate.", false));
    }
    if !suspicious.is_empty() {
        findings.push(finding("archive.path_traversal", "Suspicious Entry Paths", &summarize(&suspicious), "archive entries", RiskLevel::High,
            "Archive contains suspicious paths (path traversal/absolute/null-byte).",
            "This can indicate malicious archive structure or unsafe extraction risk.",
            "Do not extract blindly. Use safe extraction with path validation.", false));
    }
    if !nested.is_empty() {
        findings.push(finding("archive.nested", "Nested Archives", &summarize(&nested), "archive entries", RiskLevel::Medium,
            "Archive contains nested archives.", "Nested archives can hide additional files and metadata.",
            "Inspect nested archives separately before sharing.", false));
    }
    if !hidden.is_empty() {
        findings.push(finding("archive.hidden", "Hidden/System Entries", &summarize(&hidden), "archive entries", RiskLevel::Low,
            "Archive contains hidden/system entries.", "May include incidental metadata or hidden files.",
            "Review whether these entries should be shared.", false));
    }
    if !risky_ext.is_empty() {
        findings.push(finding("archive.sensitive_extensions", "Potentially Sensitive File Types", &summarize(&risky_ext), "archive entries", RiskLevel::Medium,
            "Archive contains file types that commonly carry sensitive data.", "May expose credentials, keys, databases, or personal documents.",
            "Review these files before sharing.", false));
    }
    if total_compressed > 0 && total_uncompressed / total_compressed >= ZIP_BOMB_RATIO {
        findings.push(finding("archive.compression_ratio", "High Compression Ratio", &format!("uncompressed={}, compressed={}, ratio~{}:1", total_uncompressed, total_compressed, total_uncompressed / total_compressed), "archive structure", RiskLevel::High,
            "Archive has an unusually high compression ratio.", "Could indicate a zip-bomb/resource exhaustion risk.",
            "Do not extract without strict size/resource limits.", false));
    }
    if !names.is_empty() {
        findings.push(finding("archive.sample_entries", "Sample Entries", &summarize(&names), "archive entries", RiskLevel::Info,
            "Archive entry names were listed (bounded).", "File names themselves can reveal sensitive information.",
            "Review file names before sharing.", false));
    }

    ScanReport { findings, errors }
}

fn scan_tar(path: &str) -> ScanReport {
    let file = match File::open(Path::new(path)) {
        Ok(f) => f,
        Err(e) => return ScanReport { findings: vec![], errors: vec![format!("Archive scanner could not open TAR: {}", e)] },
    };
    scan_tar_reader(file)
}

fn scan_tgz(path: &str) -> ScanReport {
    let file = match File::open(Path::new(path)) {
        Ok(f) => f,
        Err(e) => return ScanReport { findings: vec![], errors: vec![format!("Archive scanner could not open TGZ: {}", e)] },
    };
    let decoder = GzDecoder::new(file);
    scan_tar_reader(decoder)
}

fn scan_7z(path: &str) -> ScanReport {
    let file = match File::open(Path::new(path)) {
        Ok(f) => f,
        Err(e) => return ScanReport { findings: vec![], errors: vec![format!("Archive scanner could not open 7Z: {}", e)] },
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut reader = std::io::BufReader::new(file);
    let password = sevenz_rust::Password::empty();
    let archive = match sevenz_rust::Archive::read(&mut reader, len, password.as_ref()) {
        Ok(a) => a,
        Err(e) => return ScanReport { findings: vec![], errors: vec![format!("Archive scanner could not read 7Z: {}", e)] },
    };

    let mut findings = Vec::new();
    let mut errors = Vec::new();
    let mut names = Vec::new();
    let mut suspicious = Vec::new();
    let mut nested = Vec::new();
    let mut hidden = Vec::new();
    let mut risky_ext = Vec::new();

    for entry in &archive.files {
        if names.len() >= MAX_ENTRIES {
            errors.push(format!("7Z entry listing capped at {} entries.", MAX_ENTRIES));
            break;
        }
        let name = entry.name().to_string();
        let lower = name.to_ascii_lowercase();
        if is_path_traversal(&name) || name.starts_with('/') { suspicious.push(name.clone()); }
        if is_nested_archive(&lower) { nested.push(name.clone()); }
        if is_hidden_name(&lower) { hidden.push(name.clone()); }
        if is_sensitive_extension(&lower) { risky_ext.push(name.clone()); }
        names.push(name);
    }

    findings.push(finding("archive.entry_count", "Archive Entry Count", &format!("{}", names.len()), "archive structure", RiskLevel::Info,
        "Archive contains entries.", "Contained files may include hidden or sensitive data.", "Review archive contents before sharing.", false));
    if !suspicious.is_empty() { findings.push(finding("archive.path_traversal", "Suspicious Entry Paths", &summarize(&suspicious), "archive entries", RiskLevel::High, "Archive contains suspicious paths.", "Unsafe extraction/path traversal risk.", "Do not extract blindly.", false)); }
    if !nested.is_empty() { findings.push(finding("archive.nested", "Nested Archives", &summarize(&nested), "archive entries", RiskLevel::Medium, "Archive contains nested archives.", "Nested archives can hide data.", "Inspect nested archives separately.", false)); }
    if !hidden.is_empty() { findings.push(finding("archive.hidden", "Hidden/System Entries", &summarize(&hidden), "archive entries", RiskLevel::Low, "Archive contains hidden/system entries.", "May include incidental metadata or hidden files.", "Review before sharing.", false)); }
    if !risky_ext.is_empty() { findings.push(finding("archive.sensitive_extensions", "Potentially Sensitive File Types", &summarize(&risky_ext), "archive entries", RiskLevel::Medium, "Archive contains potentially sensitive file types.", "May expose sensitive data.", "Review before sharing.", false)); }
    if !names.is_empty() { findings.push(finding("archive.sample_entries", "Sample Entries", &summarize(&names), "archive entries", RiskLevel::Info, "Archive entry names were listed (bounded).", "File names can reveal sensitive information.", "Review file names before sharing.", false)); }

    ScanReport { findings, errors }
}

fn scan_tar_reader<R: Read>(reader: R) -> ScanReport {
    let mut archive = tar::Archive::new(reader);
    let entries = match archive.entries() {
        Ok(e) => e,
        Err(e) => return ScanReport { findings: vec![], errors: vec![format!("Archive scanner could not read TAR entries: {}", e)] },
    };
    let mut findings = Vec::new();
    let mut errors = Vec::new();
    let mut names = Vec::new();
    let mut suspicious = Vec::new();
    let mut nested = Vec::new();
    let mut hidden = Vec::new();
    let mut risky_ext = Vec::new();
    let mut count = 0usize;

    for entry in entries {
        if count >= MAX_ENTRIES { errors.push(format!("TAR entry listing capped at {} entries.", MAX_ENTRIES)); break; }
        let entry = match entry { Ok(e) => e, Err(e) => { errors.push(format!("TAR entry read error: {}", e)); continue; } };
        let name = match entry.path() { Ok(p) => p.to_string_lossy().to_string(), Err(_) => continue };
        let lower = name.to_ascii_lowercase();
        if is_path_traversal(&name) || name.starts_with('/') { suspicious.push(name.clone()); }
        if is_nested_archive(&lower) { nested.push(name.clone()); }
        if is_hidden_name(&lower) { hidden.push(name.clone()); }
        if is_sensitive_extension(&lower) { risky_ext.push(name.clone()); }
        names.push(name);
        count += 1;
    }

    findings.push(finding("archive.entry_count", "Archive Entry Count", &format!("{}", count), "archive structure", RiskLevel::Info,
        "Archive contains entries.", "Contained files may include hidden or sensitive data.", "Review archive contents before sharing.", false));
    if !suspicious.is_empty() { findings.push(finding("archive.path_traversal", "Suspicious Entry Paths", &summarize(&suspicious), "archive entries", RiskLevel::High, "Archive contains suspicious paths.", "Unsafe extraction/path traversal risk.", "Do not extract blindly.", false)); }
    if !nested.is_empty() { findings.push(finding("archive.nested", "Nested Archives", &summarize(&nested), "archive entries", RiskLevel::Medium, "Archive contains nested archives.", "Nested archives can hide data.", "Inspect nested archives separately.", false)); }
    if !hidden.is_empty() { findings.push(finding("archive.hidden", "Hidden/System Entries", &summarize(&hidden), "archive entries", RiskLevel::Low, "Archive contains hidden/system entries.", "May include incidental metadata or hidden files.", "Review before sharing.", false)); }
    if !risky_ext.is_empty() { findings.push(finding("archive.sensitive_extensions", "Potentially Sensitive File Types", &summarize(&risky_ext), "archive entries", RiskLevel::Medium, "Archive contains potentially sensitive file types.", "May expose sensitive data.", "Review before sharing.", false)); }
    if !names.is_empty() { findings.push(finding("archive.sample_entries", "Sample Entries", &summarize(&names), "archive entries", RiskLevel::Info, "Archive entry names were listed (bounded).", "File names can reveal sensitive information.", "Review file names before sharing.", false)); }

    ScanReport { findings, errors }
}

fn is_path_traversal(name: &str) -> bool {
    let n = name.replace('\\', "/");
    n.split('/').any(|p| p == "..")
}
fn is_nested_archive(lower: &str) -> bool {
    [".zip", ".7z", ".tar", ".gz", ".tgz", ".rar"].iter().any(|e| lower.ends_with(e))
}
fn is_hidden_name(lower: &str) -> bool {
    lower.starts_with('.') || lower.contains("/.") || lower.starts_with("__macosx") || lower.contains("/__macosx")
}
fn is_sensitive_extension(lower: &str) -> bool {
    [".pem", ".key", ".p12", ".pfx", ".kdbx", ".sqlite", ".db", ".env", ".docx", ".pdf", ".xlsx", ".csv", ".txt", ".id_rsa", ".ovpn"]
        .iter().any(|e| lower.ends_with(e))
}
fn summarize(items: &[String]) -> String {
    let mut out = items.iter().take(MAX_REPORT_ITEMS).cloned().collect::<Vec<_>>().join(", ");
    if items.len() > MAX_REPORT_ITEMS { out.push_str(&format!(" ... (+{} more)", items.len() - MAX_REPORT_ITEMS)); }
    out
}
fn finding(key: &str, label: &str, value: &str, location: &str, risk: RiskLevel, reason: &str, impact: &str, recommendation: &str, cleanable: bool) -> Finding {
    Finding {
        id: format!("{}:{}", key, value.chars().take(24).collect::<String>()),
        category: "archive".to_string(),
        key: key.to_string(),
        label: label.to_string(),
        value: value.to_string(),
        location: location.to_string(),
        risk,
        reason: reason.to_string(),
        impact: impact.to_string(),
        recommendation: recommendation.to_string(),
        cleanable,
        source: "archive_scanner".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_traversal_and_nested() {
        assert!(is_path_traversal("../evil.txt"));
        assert!(is_nested_archive("inner.zip"));
        assert!(is_hidden_name("__MACOSX/._file"));
        assert!(is_sensitive_extension("secrets/.env"));
    }
}
