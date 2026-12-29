use crate::models::file_info::{Finding, RiskLevel};
use crate::scanners::ScanReport;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const MAX_OFFICE_SCAN_BYTES: u64 = 100 * 1024 * 1024; // 100 MB
const MAX_ENTRY_READ_BYTES: usize = 2 * 1024 * 1024; // 2 MB per entry

pub fn scan_office(path: &str, detected_kind: &str, extension: &str) -> Option<ScanReport> {
    let ext = extension.to_ascii_lowercase();
    let is_office = matches!(ext.as_str(), "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp")
        || detected_kind.contains("officedocument")
        || detected_kind.contains("opendocument")
        || (detected_kind == "application/zip" && matches!(ext.as_str(), "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp"));
    if !is_office {
        return None;
    }

    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => return Some(ScanReport { findings: vec![], errors: vec![format!("Office scanner could not read file metadata: {}", e)] }),
    };
    if meta.len() > MAX_OFFICE_SCAN_BYTES {
        return Some(ScanReport { findings: vec![], errors: vec![format!("Office scanner skipped: file exceeds {} byte limit.", MAX_OFFICE_SCAN_BYTES)] });
    }

    let file = match File::open(Path::new(path)) {
        Ok(f) => f,
        Err(e) => return Some(ScanReport { findings: vec![], errors: vec![format!("Office scanner could not open file: {}", e)] }),
    };
    let mut archive = match zip::ZipArchive::new(file) {
        Ok(a) => a,
        Err(e) => return Some(ScanReport { findings: vec![], errors: vec![format!("Office scanner could not read ZIP container: {}", e)] }),
    };

    let mut findings = Vec::new();
    let mut errors = Vec::new();

    // docProps/core.xml
    if let Some(xml) = read_entry_to_string(&mut archive, "docProps/core.xml", &mut errors) {
        extract_tag(&xml, "dc:creator", "office.author", "Author", RiskLevel::Medium,
            "Document author may identify a person.",
            "May expose personal or organizational identity.",
            "Remove author metadata before sharing.", &mut findings, "docProps/core.xml");
        extract_tag(&xml, "cp:lastModifiedBy", "office.last_modified_by", "Last Modified By", RiskLevel::Medium,
            "Last editor name may identify a person.",
            "May expose who edited the document.",
            "Remove personal metadata before sharing.", &mut findings, "docProps/core.xml");
        extract_tag(&xml, "dcterms:created", "office.created", "Document Created", RiskLevel::Low,
            "Creation timestamp reveals when the document was created.",
            "May expose timeline information.",
            "Remove timestamps if timing is sensitive.", &mut findings, "docProps/core.xml");
        extract_tag(&xml, "dcterms:modified", "office.modified", "Document Modified", RiskLevel::Low,
            "Modification timestamp reveals editing timeline.",
            "May expose workflow timing.",
            "Remove timestamps if timing is sensitive.", &mut findings, "docProps/core.xml");
        extract_tag(&xml, "cp:revision", "office.revision", "Revision Number", RiskLevel::Info,
            "Revision count reveals editing history depth.",
            "May indicate how many edits occurred.",
            "Consider resetting metadata by exporting a clean copy.", &mut findings, "docProps/core.xml");
        extract_tag(&xml, "cp:lastPrinted", "office.last_printed", "Last Printed", RiskLevel::Low,
            "Last printed timestamp reveals usage history.",
            "May expose workflow timing.",
            "Remove timestamps if timing is sensitive.", &mut findings, "docProps/core.xml");
        extract_tag(&xml, "dc:subject", "office.subject", "Subject", RiskLevel::Low,
            "Subject metadata may contain sensitive context.",
            "May expose project or document context.", "Remove if not needed.", &mut findings, "docProps/core.xml");
        extract_tag(&xml, "dc:description", "office.description", "Description", RiskLevel::Low,
            "Description metadata may contain sensitive context.",
            "May expose internal notes or context.", "Remove if not needed.", &mut findings, "docProps/core.xml");
        extract_tag(&xml, "cp:keywords", "office.keywords", "Keywords", RiskLevel::Low,
            "Keywords may reveal sensitive topics or project names.",
            "May expose internal terminology.", "Remove if not needed.", &mut findings, "docProps/core.xml");
    }

    // docProps/app.xml
    if let Some(xml) = read_entry_to_string(&mut archive, "docProps/app.xml", &mut errors) {
        extract_tag(&xml, "Company", "office.company", "Company", RiskLevel::Medium,
            "Company field may identify an organization.",
            "May expose organizational identity.",
            "Remove company metadata before sharing.", &mut findings, "docProps/app.xml");
        extract_tag(&xml, "Manager", "office.manager", "Manager", RiskLevel::Medium,
            "Manager field may identify a person.",
            "May expose personal/organizational identity.",
            "Remove manager metadata before sharing.", &mut findings, "docProps/app.xml");
        extract_tag(&xml, "Application", "office.application", "Authoring Application", RiskLevel::Info,
            "Application field reveals software used to create/edit the document.",
            "May disclose toolchain details.",
            "Remove if not needed.", &mut findings, "docProps/app.xml");
        extract_tag(&xml, "AppVersion", "office.app_version", "Application Version", RiskLevel::Info,
            "Application version reveals software version.",
            "May disclose toolchain details.",
            "Remove if not needed.", &mut findings, "docProps/app.xml");
        extract_tag(&xml, "TotalTime", "office.total_time", "Total Editing Time", RiskLevel::Low,
            "Total editing time reveals work duration.",
            "May expose workflow information.",
            "Remove if not needed.", &mut findings, "docProps/app.xml");
        extract_tag(&xml, "Template", "office.template", "Template", RiskLevel::Info,
            "Template path/name may reveal local paths or naming conventions.",
            "May expose local environment details.",
            "Remove template metadata if sensitive.", &mut findings, "docProps/app.xml");
    }

    // ODF meta.xml
    if let Some(xml) = read_entry_to_string(&mut archive, "meta.xml", &mut errors) {
        extract_tag(&xml, "dc:creator", "office.author", "Author", RiskLevel::Medium,
            "Document author may identify a person.",
            "May expose personal or organizational identity.",
            "Remove author metadata before sharing.", &mut findings, "meta.xml");
        extract_tag(&xml, "meta:initial-creator", "office.initial_creator", "Initial Creator", RiskLevel::Medium,
            "Initial creator may identify the original author.",
            "May expose personal identity.",
            "Remove author metadata before sharing.", &mut findings, "meta.xml");
        extract_tag(&xml, "dc:date", "office.modified", "Document Modified", RiskLevel::Low,
            "Modification timestamp reveals editing timeline.",
            "May expose workflow timing.",
            "Remove timestamps if timing is sensitive.", &mut findings, "meta.xml");
        extract_tag(&xml, "meta:creation-date", "office.created", "Document Created", RiskLevel::Low,
            "Creation timestamp reveals when the document was created.",
            "May expose timeline information.",
            "Remove timestamps if timing is sensitive.", &mut findings, "meta.xml");
        extract_tag(&xml, "meta:editing-duration", "office.editing_duration", "Editing Duration", RiskLevel::Low,
            "Editing duration reveals work patterns.",
            "May expose workflow information.",
            "Remove if not needed.", &mut findings, "meta.xml");
        extract_tag(&xml, "meta:generator", "office.application", "Authoring Application", RiskLevel::Info,
            "Generator field reveals software used.",
            "May disclose toolchain details.",
            "Remove if not needed.", &mut findings, "meta.xml");
    }

    // Comments
    for name in ["word/comments.xml", "word/commentsExtended.xml", "xl/comments1.xml", "ppt/comments/comment1.xml"] {
        if let Some(xml) = read_entry_to_string(&mut archive, name, &mut errors) {
            findings.push(finding(
                "office.comments", "Comments Present", &format!("Comment content found in {}", name),
                name, RiskLevel::Medium,
                "Document contains comments which may include review notes.",
                "May expose reviewer names, internal notes, or sensitive discussion.",
                "Review and remove comments before sharing.", true, "office_scanner",
            ));
            for author in extract_attr_values(&xml, "w:author") {
                findings.push(finding(
                    "office.comment_author", "Comment Author", &author,
                    name, RiskLevel::Medium,
                    "Comment author name may identify a person.",
                    "May expose reviewer identity.",
                    "Remove comments or personal metadata before sharing.", true, "office_scanner",
                ));
            }
        } else if entry_exists(&mut archive, name) {
            findings.push(finding(
                "office.comments", "Comments Present", &format!("Comment content found in {}", name),
                name, RiskLevel::Medium,
                "Document contains comments which may include review notes.",
                "May expose reviewer names, internal notes, or sensitive discussion.",
                "Review and remove comments before sharing.", true, "office_scanner",
            ));
        }
    }

    // Track changes / revisions (DOCX)
    if let Some(xml) = read_entry_to_string(&mut archive, "word/document.xml", &mut errors) {
        let has_ins = xml.contains("<w:ins") || xml.contains("<w:ins ");
        let has_del = xml.contains("<w:del") || xml.contains("<w:del ");
        if has_ins || has_del {
            findings.push(finding(
                "office.tracked_changes", "Tracked Changes Present",
                if has_ins && has_del { "Insertions and deletions detected" } else if has_ins { "Insertions detected" } else { "Deletions detected" },
                "word/document.xml", RiskLevel::High,
                "Tracked changes can reveal prior content and edit history.",
                "May expose deleted/modified text that should not be shared.",
                "Accept/reject changes and remove revision markup before sharing.", true, "office_scanner",
            ));
        }
    }

    // Hidden sheets (XLSX)
    if let Some(xml) = read_entry_to_string(&mut archive, "xl/workbook.xml", &mut errors) {
        let hidden_count = xml.matches("state=\"hidden\"").count() + xml.matches("state=\"veryHidden\"").count();
        if hidden_count > 0 {
            findings.push(finding(
                "office.hidden_sheets", "Hidden Sheets", &format!("{} hidden sheet marker(s) detected", hidden_count),
                "xl/workbook.xml", RiskLevel::High,
                "Hidden sheets may contain data not visible during normal viewing.",
                "May expose sensitive data intentionally or accidentally hidden.",
                "Review hidden sheets and remove sensitive content before sharing.", true, "office_scanner",
            ));
        }
    }

    // ODF tracked changes / annotations (basic)
    if let Some(xml) = read_entry_to_string(&mut archive, "content.xml", &mut errors) {
        if xml.contains("text:tracked-changes") || xml.contains("track-changes") {
            findings.push(finding(
                "office.tracked_changes", "Tracked Changes Present", "Tracked change markers detected",
                "content.xml", RiskLevel::High,
                "Tracked changes can reveal prior content and edit history.",
                "May expose deleted/modified text that should not be shared.",
                "Accept/reject changes and remove revision markup before sharing.", true, "office_scanner",
            ));
        }
        if xml.contains("office:annotation") {
            findings.push(finding(
                "office.comments", "Comments/Annotations Present", "Annotation markers detected in content.xml",
                "content.xml", RiskLevel::Medium,
                "Document contains comments/annotations.",
                "May expose reviewer notes or internal discussion.",
                "Review and remove comments before sharing.", true, "office_scanner",
            ));
        }
    }

    // Macros
    for name in ["word/vbaProject.bin", "xl/vbaProject.bin", "ppt/vbaProject.bin"] {
        if entry_exists(&mut archive, name) {
            findings.push(finding(
                "office.macros", "VBA Macros Present", &format!("Macro container found: {}", name),
                name, RiskLevel::High,
                "VBA macros can contain code and embedded metadata.",
                "May expose automation logic, paths, usernames, or security risks.",
                "Remove macros unless required.", true, "office_scanner",
            ));
            break;
        }
    }

    // Embedded objects
    let mut embedded_count = 0usize;
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index(i) {
            let name = entry.name().to_ascii_lowercase();
            if name.contains("embeddings/") || name.contains("oleobject") {
                embedded_count += 1;
            }
        }
    }
    if embedded_count > 0 {
        findings.push(finding(
            "office.embedded_objects", "Embedded Objects", &format!("{} embedded object/embedding entries detected", embedded_count),
            "package entries", RiskLevel::High,
            "Embedded objects may contain hidden files or metadata.",
            "May expose attached documents or sensitive embedded content.",
            "Inspect and remove embedded objects before sharing.", true, "office_scanner",
        ));
    }

    // Custom properties / people / printer settings
    if let Some(xml) = read_entry_to_string(&mut archive, "docProps/custom.xml", &mut errors) {
        if xml.contains("<property") || xml.contains("cp:property") {
            findings.push(finding(
                "office.custom_properties", "Custom Properties Present", "Custom document properties detected",
                "docProps/custom.xml", RiskLevel::Medium,
                "Custom properties may contain names, emails, IDs, or internal metadata.",
                "May expose internal workflow or personal information.",
                "Review and remove custom properties before sharing.", true, "office_scanner",
            ));
        }
    }
    if entry_exists(&mut archive, "word/people.xml") {
        findings.push(finding(
            "office.people", "People/Author List Present", "word/people.xml found",
            "word/people.xml", RiskLevel::Medium,
            "People metadata may list document authors/reviewers.",
            "May expose identities of collaborators.",
            "Remove personal metadata before sharing.", true, "office_scanner",
        ));
    }
    if let Some(xml) = read_entry_to_string(&mut archive, "word/settings.xml", &mut errors) {
        if xml.to_ascii_lowercase().contains("printer") {
            findings.push(finding(
                "office.printer_settings", "Printer Settings Present", "Printer-related settings detected",
                "word/settings.xml", RiskLevel::Low,
                "Printer settings may reveal device/network printer names.",
                "May expose internal infrastructure names.",
                "Remove printer settings if not needed.", true, "office_scanner",
            ));
        }
    }

    Some(ScanReport { findings, errors })
}

fn read_entry_to_string(archive: &mut zip::ZipArchive<File>, name: &str, errors: &mut Vec<String>) -> Option<String> {
    let mut entry = match archive.by_name(name) {
        Ok(e) => e,
        Err(_) => return None,
    };
    let mut buf = Vec::new();
    let mut limited = entry.by_ref().take((MAX_ENTRY_READ_BYTES + 1) as u64);
    if let Err(e) = limited.read_to_end(&mut buf) {
        errors.push(format!("Office scanner could not read {}: {}", name, e));
        return None;
    }
    if buf.len() > MAX_ENTRY_READ_BYTES {
        errors.push(format!("Office scanner truncated {} (entry too large).", name));
    }
    Some(String::from_utf8_lossy(&buf).to_string())
}

fn entry_exists(archive: &mut zip::ZipArchive<File>, name: &str) -> bool {
    archive.by_name(name).is_ok()
}

fn extract_tag(xml: &str, tag: &str, key: &str, label: &str, risk: RiskLevel, reason: &str, impact: &str, recommendation: &str, findings: &mut Vec<Finding>, location: &str) {
    // Minimal XML tag extraction: <tag ...>value</tag> or <tag>value</tag>
    let open = format!("<{}", tag);
    let close = format!("</{}>", tag);
    let Some(start) = xml.find(&open) else { return; };
    let Some(gt) = xml[start..].find('>') else { return; };
    let content_start = start + gt + 1;
    let Some(end_rel) = xml[content_start..].find(&close) else { return; };
    let value = xml[content_start..content_start + end_rel].trim();
    if value.is_empty() { return; }
    findings.push(finding(key, label, value, location, risk, reason, impact, recommendation, true, "office_scanner"));
}

fn extract_attr_values(xml: &str, attr: &str) -> Vec<String> {
    let needle = format!("{}=\"", attr);
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        if let Some(end) = after.find('"') {
            let val = after[..end].trim();
            if !val.is_empty() && !out.iter().any(|v: &String| v == val) {
                out.push(val.to_string());
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_xml_tag() {
        let xml = r#"<cp:coreProperties><dc:creator>Alice</dc:creator><cp:lastModifiedBy>Bob</cp:lastModifiedBy></cp:coreProperties>"#;
        let mut findings = Vec::new();
        extract_tag(xml, "dc:creator", "office.author", "Author", RiskLevel::Medium, "r", "i", "rec", &mut findings, "docProps/core.xml");
        extract_tag(xml, "cp:lastModifiedBy", "office.last_modified_by", "Last Modified By", RiskLevel::Medium, "r", "i", "rec", &mut findings, "docProps/core.xml");
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].value, "Alice");
        assert_eq!(findings[1].value, "Bob");
    }

    #[test]
    fn extracts_comment_authors() {
        let xml = r#"<w:comments><w:comment w:author="Alice" w:id="1"/><w:comment w:author="Bob" w:id="2"/><w:comment w:author="Alice" w:id="3"/></w:comments>"#;
        let authors = extract_attr_values(xml, "w:author");
        assert_eq!(authors, vec!["Alice".to_string(), "Bob".to_string()]);
    }
}
