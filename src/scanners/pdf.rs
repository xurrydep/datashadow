use crate::models::file_info::{Finding, RiskLevel};
use crate::scanners::ScanReport;
use std::fs;

const MAX_PDF_SCAN_BYTES: u64 = 50 * 1024 * 1024; // 50 MB bounded scan

pub fn scan_pdf(path: &str, detected_kind: &str) -> Option<ScanReport> {
    let is_pdf = detected_kind == "application/pdf" || path.to_ascii_lowercase().ends_with(".pdf");
    if !is_pdf {
        return None;
    }

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            return Some(ScanReport {
                findings: vec![],
                errors: vec![format!("PDF scanner could not read file metadata: {}", e)],
            })
        }
    };
    if meta.len() > MAX_PDF_SCAN_BYTES {
        return Some(ScanReport {
            findings: vec![],
            errors: vec![format!(
                "PDF scanner skipped deep scan: file is larger than {} bytes limit.",
                MAX_PDF_SCAN_BYTES
            )],
        });
    }

    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            return Some(ScanReport {
                findings: vec![],
                errors: vec![format!("PDF scanner could not read file: {}", e)],
            })
        }
    };

    Some(scan_pdf_bytes(&bytes))
}

fn scan_pdf_bytes(bytes: &[u8]) -> ScanReport {
    let mut findings: Vec<Finding> = Vec::new();
    let content = String::from_utf8_lossy(bytes);
    let lower = content.to_ascii_lowercase();

    // Version
    if let Some(ver) = extract_pdf_version(&content) {
        findings.push(finding(
            "pdf.version", "PDF Version", &ver, "document header", RiskLevel::Info,
            "PDF version was detected from file header.",
            "Version can indicate software generation era and feature support.",
            "No action required.", false, "pdf_scanner",
        ));
    }

    // Metadata fields
    for (needle, key, label, risk, reason, impact) in [
        ("/author", "pdf.author", "PDF Author", RiskLevel::Medium,
            "Author field may identify a person.", "May expose personal or organizational identity."),
        ("/creator", "pdf.creator", "PDF Creator", RiskLevel::Info,
            "Creator field reveals authoring software.", "May disclose workflow/toolchain details."),
        ("/producer", "pdf.producer", "PDF Producer", RiskLevel::Info,
            "Producer field reveals PDF generation software.", "May disclose workflow/toolchain details."),
        ("/creationdate", "pdf.creation_date", "PDF Creation Date", RiskLevel::Low,
            "Creation date reveals when the document was created.", "May expose timeline information."),
        ("/moddate", "pdf.mod_date", "PDF Modification Date", RiskLevel::Low,
            "Modification date reveals editing timeline.", "May expose workflow timing."),
        ("/title", "pdf.title", "PDF Title", RiskLevel::Low,
            "Title metadata may contain sensitive context.", "May expose document subject or internal naming."),
        ("/subject", "pdf.subject", "PDF Subject", RiskLevel::Low,
            "Subject metadata may contain sensitive context.", "May expose internal context."),
        ("/keywords", "pdf.keywords", "PDF Keywords", RiskLevel::Low,
            "Keywords may reveal sensitive topics.", "May expose internal terminology or project names."),
    ] {
        if lower.contains(needle) {
            let value = extract_pdf_string_value(&content, needle).unwrap_or_else(|| "Present".to_string());
            findings.push(finding(
                key, label, &value, "PDF document info", risk,
                reason, impact,
                "Review before sharing. Remove metadata if not needed.", true, "pdf_scanner",
            ));
        }
    }

    // Incremental updates / revisions
    let eof_count = count_occurrences(bytes, b"%%EOF");
    if eof_count > 1 {
        findings.push(finding(
            "pdf.incremental_updates", "Incremental Updates / Revisions",
            &format!("{} %%EOF markers found", eof_count),
            "PDF structure", RiskLevel::Medium,
            "Multiple %%EOF markers may indicate incremental saves or revisions.",
            "Older content may still exist in the file even if no longer visible.",
            "Review revision history and re-save/linearize the PDF after cleaning.", true, "pdf_scanner",
        ));
    }

    // JavaScript
    if lower.contains("/javascript") || lower.contains("/js") {
        findings.push(finding(
            "pdf.javascript", "JavaScript Present", "Detected /JavaScript or /JS markers",
            "PDF objects", RiskLevel::High,
            "JavaScript in PDFs can execute actions and may carry hidden behavior.",
            "Potential security and privacy risk; can trigger actions when opened.",
            "Remove JavaScript unless explicitly required.", true, "pdf_scanner",
        ));
    }

    // Embedded files
    if lower.contains("/embeddedfile") || lower.contains("/filespec") || lower.contains("/embeddedfiles") {
        findings.push(finding(
            "pdf.embedded_files", "Embedded Files / Attachments", "Embedded file markers detected",
            "PDF objects", RiskLevel::High,
            "PDF may contain embedded files or attachments.",
            "Embedded attachments can leak hidden documents or data.",
            "Inspect and remove embedded attachments before sharing.", true, "pdf_scanner",
        ));
    }

    // Annotations / comments
    if lower.contains("/annots") || lower.contains("/annot") {
        findings.push(finding(
            "pdf.annotations", "Annotations Present", "Annotation markers detected",
            "PDF pages/objects", RiskLevel::Medium,
            "Annotations/comments may contain notes or review information.",
            "May expose reviewer names, comments, or internal notes.",
            "Review and remove annotations before sharing.", true, "pdf_scanner",
        ));
    }

    // Forms
    if lower.contains("/acroform") || lower.contains("/xfa") {
        findings.push(finding(
            "pdf.forms", "Form Fields Present", "AcroForm/XFA markers detected",
            "PDF form objects", RiskLevel::Medium,
            "Interactive form structures may contain field data or scripts.",
            "May expose entered data or hidden form metadata.",
            "Review form fields and flatten/remove if not needed.", true, "pdf_scanner",
        ));
    }

    // Encryption
    if lower.contains("/encrypt") {
        findings.push(finding(
            "pdf.encryption", "Encryption Marker Present", "/Encrypt marker detected",
            "PDF trailer/objects", RiskLevel::Info,
            "PDF contains encryption metadata.",
            "Encryption affects access but does not guarantee sensitive metadata is absent.",
            "No action required; verify contents after authorized access.", false, "pdf_scanner",
        ));
    }

    // Digital signatures
    if lower.contains("/sig") || lower.contains("/bytessignature") {
        findings.push(finding(
            "pdf.signature", "Digital Signature Marker", "Signature-related markers detected",
            "PDF signature objects", RiskLevel::Info,
            "PDF may contain digital signatures.",
            "Signatures can contain signer identity/certificate metadata.",
            "Review signature metadata before sharing.", false, "pdf_scanner",
        ));
    }

    // Rich media / launch actions
    if lower.contains("/richmedia") {
        findings.push(finding(
            "pdf.rich_media", "Rich Media Present", "Rich media markers detected",
            "PDF objects", RiskLevel::Medium,
            "Rich media can embed external or interactive content.",
            "May expose embedded media or external references.",
            "Review and remove rich media before sharing.", true, "pdf_scanner",
        ));
    }
    if lower.contains("/launch") {
        findings.push(finding(
            "pdf.launch_action", "Launch Action Present", "/Launch action marker detected",
            "PDF actions", RiskLevel::High,
            "Launch actions can attempt to open external applications/files.",
            "Potential security and privacy risk.",
            "Remove launch actions before sharing.", true, "pdf_scanner",
        ));
    }

    // XMP metadata
    if lower.contains("/metadata") || lower.contains("xmp") {
        findings.push(finding(
            "pdf.xmp", "XMP/Metadata Stream Marker", "Metadata stream markers detected",
            "PDF metadata streams", RiskLevel::Low,
            "XMP/metadata streams may contain authoring and history details.",
            "May expose identity, software, or timestamps.",
            "Inspect and remove metadata streams if not needed.", true, "pdf_scanner",
        ));
    }

    // Redaction annotations
    if lower.contains("/redact") {
        findings.push(finding(
            "pdf.redaction_annotation", "Redaction Annotation Present", "/Redact annotation marker detected",
            "PDF annotations", RiskLevel::High,
            "Redaction annotations may exist but redaction may not be fully applied.",
            "If redaction was not applied/flattened, underlying content may still be recoverable.",
            "Verify redaction is permanently applied and re-scan the exported PDF.", false, "pdf_scanner",
        ));
    }

    // Layers / OCG
    if lower.contains("/ocproperties") || lower.contains("/ocg") {
        findings.push(finding(
            "pdf.layers", "Optional Content / Layers", "OCG/layer markers detected",
            "PDF structure", RiskLevel::Medium,
            "Layered content can hide or reveal information depending on viewer settings.",
            "Hidden layers may contain sensitive content not visible by default.",
            "Review layers and flatten/remove sensitive hidden content before sharing.", true, "pdf_scanner",
        ));
    }

    ScanReport { findings, errors: vec![] }
}

fn finding(key: &str, label: &str, value: &str, location: &str, risk: RiskLevel, reason: &str, impact: &str, recommendation: &str, cleanable: bool, source: &str) -> Finding {
    Finding {
        id: format!("{}:{}", key, value.chars().take(24).collect::<String>()),
        category: "document".to_string(),
        key: key.to_string(),
        label: label.to_string(),
        value: value.to_string(),
        location: location.to_string(),
        risk,
        reason: reason.to_string(),
        impact: impact.to_string(),
        recommendation: recommendation.to_string(),
        cleanable,
        source: source.to_string(),
    }
}

fn extract_pdf_version(content: &str) -> Option<String> {
    let idx = content.find("%PDF-")?;
    let rest = &content[idx + 5..];
    let ver: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    if ver.is_empty() { None } else { Some(format!("%PDF-{}", ver)) }
}

fn extract_pdf_string_value(content: &str, needle: &str) -> Option<String> {
    let lower = content.to_ascii_lowercase();
    let pos = lower.find(needle)?;
    let after = &content[pos + needle.len()..];
    // Handle ( ... ) form
    if let Some(start) = after.find('(') {
        let rest = &after[start + 1..];
        if let Some(end) = rest.find(')') {
            let val = rest[..end].trim().to_string();
            if !val.is_empty() { return Some(val); }
        }
    }
    // Handle <...> hex form (simple)
    if let Some(start) = after.find('<') {
        let rest = &after[start + 1..];
        if let Some(end) = rest.find('>') {
            let val = rest[..end].trim().to_string();
            if !val.is_empty() { return Some(format!("<{}>", val)); }
        }
    }
    None
}

fn count_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() { return 0; }
    haystack.windows(needle.len()).filter(|w| *w == needle).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_pdf_markers() {
        let pdf = b"%PDF-1.7\n1 0 obj << /Author (Alice) /Producer (TestProd) >> endobj\n<< /Annots [<< /Subtype /Redact >>] /JavaScript <<>> /EmbeddedFiles <<>> /OCProperties <<>> >>\n%%EOF\n%%EOF\n";
        let report = scan_pdf_bytes(pdf);
        assert!(report.findings.iter().any(|f| f.key == "pdf.version"));
        assert!(report.findings.iter().any(|f| f.key == "pdf.author"));
        assert!(report.findings.iter().any(|f| f.key == "pdf.javascript"));
        assert!(report.findings.iter().any(|f| f.key == "pdf.embedded_files"));
        assert!(report.findings.iter().any(|f| f.key == "pdf.annotations"));
        assert!(report.findings.iter().any(|f| f.key == "pdf.incremental_updates"));
        assert!(report.findings.iter().any(|f| f.key == "pdf.redaction_annotation"));
        assert!(report.findings.iter().any(|f| f.key == "pdf.layers"));
    }
}
