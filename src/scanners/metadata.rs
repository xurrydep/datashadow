use crate::error::AppError;
use crate::models::file_info::{Finding, RiskLevel};
use crate::scanners::ScanReport;
use serde_json::Value;
use std::path::Path;
use std::process::Command;

pub fn scan_metadata(path: &str) -> Result<ScanReport, AppError> {
    let exiftool = match resolve_exiftool() {
        Some(p) => p,
        None => {
            return Ok(ScanReport {
                findings: vec![],
                errors: vec![
                    "ExifTool was not found on this system. Install ExifTool and ensure it is available in PATH to enable metadata extraction.".to_string(),
                ],
            });
        }
    };

    let output = Command::new(&exiftool)
        .arg("-json")
        .arg("-n")
        .arg("-G1")
        .arg("-charset")
        .arg("filename=utf8")
        .arg("--")
        .arg(path)
        .output()
        .map_err(|e| AppError::internal(format!("Failed to execute ExifTool: {}", e)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let msg = if !stderr.is_empty() { stderr } else { stdout };
        return Ok(ScanReport {
            findings: vec![],
            errors: vec![format!("ExifTool returned an error: {}", truncate(&msg, 500))],
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_exiftool_json(&stdout, path)
}

fn resolve_exiftool() -> Option<String> {
    // Prefer PATH lookup by attempting to run `exiftool -ver`.
    for candidate in ["exiftool", "exiftool.exe"] {
        let ok = Command::new(candidate)
            .arg("-ver")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            return Some(candidate.to_string());
        }
    }
    None
}

fn parse_exiftool_json(json_text: &str, path: &str) -> Result<ScanReport, AppError> {
    let parsed: Value = serde_json::from_str(json_text)
        .map_err(|e| AppError::internal(format!("Failed to parse ExifTool JSON: {}", e)))?;

    let obj = parsed
        .as_array()
        .and_then(|a| a.first())
        .and_then(|v| v.as_object())
        .ok_or_else(|| AppError::internal("ExifTool JSON output had an unexpected format."))?;

    let mut findings: Vec<Finding> = Vec::new();
    let _file_name = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");

    for (key, value) in obj {
        if should_skip_key(key) {
            continue;
        }
        let value_str = value_to_string(value);
        if value_str.is_empty() {
            continue;
        }

        if let Some(rule) = classify_key(key) {
            findings.push(Finding {
                id: format!("meta:{}:{}", key, short_hash(&value_str)),
                category: rule.category.to_string(),
                key: key.clone(),
                label: rule.label.to_string(),
                value: truncate(&value_str, 300),
                location: rule.location.to_string(),
                risk: rule.risk,
                reason: rule.reason.to_string(),
                impact: rule.impact.to_string(),
                recommendation: rule.recommendation.to_string(),
                cleanable: rule.cleanable,
                source: "exiftool".to_string(),
            });
        } else {
            // Include other real metadata fields as INFO (transparent, non-fabricated).
            // This keeps the report useful without guessing risk.
            findings.push(Finding {
                id: format!("meta:{}:{}", key, short_hash(&value_str)),
                category: category_from_group(key).to_string(),
                key: key.clone(),
                label: key.clone(),
                value: truncate(&value_str, 300),
                location: "metadata".to_string(),
                risk: RiskLevel::Info,
                reason: "Metadata field present in file.".to_string(),
                impact: "May reveal software, device, or workflow details depending on context.".to_string(),
                recommendation: "Review before sharing. Remove if not needed.".to_string(),
                cleanable: true,
                source: "exiftool".to_string(),
            });
        }
    }

    // Sort for stable output: higher risk first.
    findings.sort_by_key(|f| risk_rank(&f.risk));

    Ok(ScanReport {
        findings,
        errors: vec![],
    })
}

struct Rule {
    category: &'static str,
    label: &'static str,
    location: &'static str,
    risk: RiskLevel,
    reason: &'static str,
    impact: &'static str,
    recommendation: &'static str,
    cleanable: bool,
}

fn classify_key(key: &str) -> Option<Rule> {
    let k = key.to_ascii_lowercase();

    // Generic high-signal patterns first.
    if k.contains("gps") {
        return Some(Rule {
            category: "metadata", label: "GPS / Location Data", location: "location metadata",
            risk: RiskLevel::High,
            reason: "Location-related metadata can reveal where the file was created or processed.",
            impact: "May expose sensitive location information.",
            recommendation: "Remove GPS/location metadata before sharing.", cleanable: true,
        });
    }
    if k.contains("thumbnail") {
        return Some(Rule {
            category: "image", label: "Embedded Thumbnail", location: "embedded thumbnail",
            risk: RiskLevel::High,
            reason: "Embedded thumbnails can retain older image content after edits.",
            impact: "May leak content that was cropped or removed from the main image.",
            recommendation: "Remove embedded thumbnail metadata.", cleanable: true,
        });
    }
    if k.contains("serialnumber") || k.contains("bodyserial") || k.contains("lensserial") {
        return Some(Rule {
            category: "metadata", label: "Device Serial Number", location: "device metadata",
            risk: RiskLevel::Medium,
            reason: "Serial numbers can uniquely identify a device.",
            impact: "May help fingerprint the source device or owner.",
            recommendation: "Remove device serial metadata before sharing.", cleanable: true,
        });
    }
    if k.contains("history") {
        return Some(Rule {
            category: "document", label: "Edit History", location: "edit history metadata",
            risk: RiskLevel::Medium,
            reason: "History entries may reveal prior edits and software usage.",
            impact: "May expose editing workflow or prior file states.",
            recommendation: "Remove history metadata before sharing.", cleanable: true,
        });
    }

    let rule = match k.as_str() {
        "xmp:creator" | "pdf:author" | "xmp:author" | "exif:artist" | "iptc:by-line" | "quicktime:artist" => Rule {
            category: "metadata", label: "Author / Creator", location: "document/image metadata",
            risk: RiskLevel::Medium,
            reason: "Author or creator fields may identify a person.",
            impact: "May expose personal or organizational identity.",
            recommendation: "Remove author/creator fields before sharing if not required.", cleanable: true,
        },
        "exif:ownername" | "exif:camerownername" | "xmp-aux:ownername" => Rule {
            category: "metadata", label: "Owner Name", location: "device metadata",
            risk: RiskLevel::Medium,
            reason: "Owner name may identify the device owner.",
            impact: "May expose personal identity.",
            recommendation: "Remove owner metadata before sharing.", cleanable: true,
        },
        "xmp:creatorworkemail" | "iptc:creatorworkemail" | "xmp:creatorworkurl" => Rule {
            category: "metadata", label: "Creator Contact", location: "metadata",
            risk: RiskLevel::High,
            reason: "Contact fields may contain direct personal/work contact information.",
            impact: "May expose contact details.",
            recommendation: "Remove contact metadata before sharing.", cleanable: true,
        },
        "exif:make" | "exif:model" | "exif:lensmodel" | "exif:lensmake" | "exif:software" | "xmp:creatortool" | "pdf:creator" | "pdf:producer" | "xml:software" => Rule {
            category: "metadata", label: "Device/Software Information", location: "device/software metadata",
            risk: RiskLevel::Low,
            reason: "Device or software fields reveal toolchain details.",
            impact: "May fingerprint the source device or workflow.",
            recommendation: "Remove if source privacy matters.", cleanable: true,
        },
        "exif:datetimeoriginal" | "exif:createdate" | "xmp:createdate" | "pdf:createdate" | "xmp:datecreated" => Rule {
            category: "metadata", label: "Creation Date", location: "timestamp metadata",
            risk: RiskLevel::Low,
            reason: "Creation timestamps reveal when the file was produced.",
            impact: "May expose timeline or activity patterns.",
            recommendation: "Remove timestamps if timing information is sensitive.", cleanable: true,
        },
        "exif:modifydate" | "xmp:modifydate" | "pdf:modifydate" | "system:filemodifydate" | "xmp:metadatadate" => Rule {
            category: "metadata", label: "Modification Date", location: "timestamp metadata",
            risk: RiskLevel::Low,
            reason: "Modification timestamps reveal editing timeline.",
            impact: "May expose workflow timing.",
            recommendation: "Remove timestamps if timing information is sensitive.", cleanable: true,
        },
        "iptc:keywords" | "xmp:subject" | "dc:subject" | "pdf:keywords" => Rule {
            category: "metadata", label: "Keywords / Subject", location: "descriptive metadata",
            risk: RiskLevel::Low,
            reason: "Keywords/subjects may reveal sensitive topics or project names.",
            impact: "May expose internal context.",
            recommendation: "Remove descriptive metadata if sensitive.", cleanable: true,
        },
        "iptc:caption-abstract" | "xmp:description" | "dc:description" => Rule {
            category: "metadata", label: "Description / Caption", location: "descriptive metadata",
            risk: RiskLevel::Low,
            reason: "Descriptions/captions may contain sensitive context.",
            impact: "May expose internal notes or personal details.",
            recommendation: "Remove descriptive metadata if sensitive.", cleanable: true,
        },
        _ => return None,
    };

    // Avoid over-classifying generic file-system tags from exiftool as high risk.
    if k.starts_with("system:directory") || k == "system:filesize" || k == "system:filepermissions" {
        return Some(Rule {
            category: "system",
            label: "File System Field",
            location: "filesystem metadata",
            risk: RiskLevel::Info,
            reason: "Filesystem field reported by ExifTool.",
            impact: "Generally low sensitivity, but included for transparency.",
            recommendation: "No action required.",
            cleanable: false,
        });
    }

    Some(rule)
}

fn should_skip_key(key: &str) -> bool {
    matches!(
        key,
        "SourceFile" | "ExifTool:ExifToolVersion" | "File:FileName" | "File:Directory"
            | "File:FileSize" | "File:FileModifyDate" | "File:FileAccessDate"
            | "File:FileCreateDate" | "File:FilePermissions" | "File:FileType"
            | "File:FileTypeExtension" | "File:MIMEType"
    )
}

fn category_from_group(key: &str) -> &'static str {
    let lower = key.to_ascii_lowercase();
    if lower.starts_with("exif:") || lower.starts_with("xmp") || lower.starts_with("iptc:") {
        "metadata"
    } else if lower.starts_with("pdf:") {
        "document"
    } else if lower.starts_with("icc") {
        "metadata"
    } else {
        "metadata"
    }
}

fn value_to_string(value: &Value) -> String {
    match value {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Array(arr) => arr
            .iter()
            .map(value_to_string)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(_) => serde_json::to_string(value).unwrap_or_default(),
        Value::Null => String::new(),
    }
}

fn short_hash(input: &str) -> String {
    // Small non-cryptographic hash for stable finding IDs.
    let mut h: u64 = 1469598103934665603;
    for b in input.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    format!("{:x}", h)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push_str("...");
    out
}

fn risk_rank(risk: &RiskLevel) -> u8 {
    match risk {
        RiskLevel::Critical => 0,
        RiskLevel::High => 1,
        RiskLevel::Medium => 2,
        RiskLevel::Low => 3,
        RiskLevel::Info => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gps_and_author() {
        let json = r#"[{
            "SourceFile": "test.jpg",
            "EXIF:GPSLatitude": 41.0082,
            "EXIF:GPSLongitude": 28.9784,
            "XMP:Creator": "Jane Doe",
            "EXIF:Make": "Canon"
        }]"#;
        let report = parse_exiftool_json(json, "test.jpg").unwrap();
        assert!(report.findings.iter().any(|f| f.key == "EXIF:GPSLatitude" && matches!(f.risk, RiskLevel::High)));
        assert!(report.findings.iter().any(|f| f.key == "XMP:Creator" && matches!(f.risk, RiskLevel::Medium)));
        assert!(report.findings.iter().any(|f| f.key == "EXIF:Make"));
        assert!(report.errors.is_empty());
    }

    #[test]
    fn skips_system_noise_keys() {
        let json = r#"[{"SourceFile":"x","File:FileName":"x.jpg","EXIF:Make":"Canon"}]"#;
        let report = parse_exiftool_json(json, "x.jpg").unwrap();
        assert!(!report.findings.iter().any(|f| f.key == "SourceFile"));
        assert!(!report.findings.iter().any(|f| f.key == "File:FileName"));
    }
}
