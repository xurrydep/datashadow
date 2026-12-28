use crate::models::file_info::{Finding, RiskLevel};
use crate::scanners::ScanReport;
use std::fs;

const MAX_TEXT_SCAN_BYTES: u64 = 5 * 1024 * 1024;

pub fn scan_text_content(path: &str, detected_kind: &str, extension: &str) -> Option<ScanReport> {
    let ext = extension.to_ascii_lowercase();
    let is_text = detected_kind == "text/plain" || matches!(ext.as_str(), "txt" | "csv" | "json" | "xml" | "md" | "log" | "rtf");
    if !is_text { return None; }

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) => return Some(ScanReport { findings: vec![], errors: vec![format!("Text scanner could not read file metadata: {}", e)] }),
    };
    if meta.len() > MAX_TEXT_SCAN_BYTES {
        return Some(ScanReport { findings: vec![], errors: vec![format!("Text scanner skipped: file exceeds {} byte limit.", MAX_TEXT_SCAN_BYTES)] });
    }
    let bytes = match fs::read(path) { Ok(b) => b, Err(e) => return Some(ScanReport { findings: vec![], errors: vec![format!("Text scanner could not read file: {}", e)] }) };
    let text = String::from_utf8_lossy(&bytes);

    let mut findings = Vec::new();
    let emails = extract_emails(&text);
    if !emails.is_empty() {
        findings.push(Finding {
            id: "text.emails".to_string(),
            category: "metadata".to_string(),
            key: "text.emails".to_string(),
            label: "Potential Email Address(es)".to_string(),
            value: emails.iter().take(10).cloned().collect::<Vec<_>>().join(", "),
            location: "text content".to_string(),
            risk: RiskLevel::High,
            reason: "Email-like patterns were detected in text content.".to_string(),
            impact: "May expose personal or work contact information.".to_string(),
            recommendation: "Review and remove personal contact information before sharing.".to_string(),
            cleanable: false,
            source: "text_scanner".to_string(),
        });
    }

    let urls = extract_urls(&text);
    if !urls.is_empty() {
        findings.push(Finding {
            id: "text.urls".to_string(),
            category: "metadata".to_string(),
            key: "text.urls".to_string(),
            label: "URL(s) Found".to_string(),
            value: urls.iter().take(10).cloned().collect::<Vec<_>>().join(", "),
            location: "text content".to_string(),
            risk: RiskLevel::Low,
            reason: "URLs were detected in text content.".to_string(),
            impact: "URLs may expose internal systems, accounts, or locations.".to_string(),
            recommendation: "Review URLs before sharing.".to_string(),
            cleanable: false,
            source: "text_scanner".to_string(),
        });
    }

    Some(ScanReport { findings, errors: vec![] })
}

fn extract_emails(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in text.split_whitespace() {
        let t = token.trim_matches(|c: char| ",;:()[]{}<>\"'".contains(c));
        if t.len() < 5 || t.len() > 120 { continue; }
        if let Some(at) = t.find('@') {
            let (local, domain) = t.split_at(at);
            let domain = &domain[1..];
            if !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.') && local.chars().all(is_email_char) && domain.chars().all(is_domain_char) {
                let v = t.to_string();
                if !out.iter().any(|x| x == &v) { out.push(v); }
            }
        }
        if out.len() >= 20 { break; }
    }
    out
}

fn extract_urls(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in text.split_whitespace() {
        let t = token.trim_matches(|c: char| ",;()[]{}<>\"'".contains(c));
        if t.starts_with("https://") || t.starts_with("http://") {
            let v = t.to_string();
            if !out.iter().any(|x| x == &v) { out.push(v); }
        }
        if out.len() >= 20 { break; }
    }
    out
}

fn is_email_char(c: char) -> bool { c.is_ascii_alphanumeric() || "._%+-".contains(c) }
fn is_domain_char(c: char) -> bool { c.is_ascii_alphanumeric() || ".-".contains(c) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finds_email_and_url() {
        let t = "Contact alice@example.com or https://example.com/page";
        let emails = extract_emails(t);
        let urls = extract_urls(t);
        assert_eq!(emails, vec!["alice@example.com"]);
        assert_eq!(urls, vec!["https://example.com/page"]);
    }
}
