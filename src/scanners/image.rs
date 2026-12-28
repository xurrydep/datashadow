use crate::models::file_info::{Finding, RiskLevel};
use crate::scanners::ScanReport;
use std::fs;

const MAX_IMAGE_SCAN_BYTES: u64 = 50 * 1024 * 1024;

pub fn scan_image(path: &str, detected_kind: &str, extension: &str) -> Option<ScanReport> {
    let ext = extension.to_ascii_lowercase();
    let is_image = detected_kind.starts_with("image/") || matches!(ext.as_str(), "jpg" | "jpeg" | "png" | "webp" | "gif" | "tif" | "tiff" | "heic" | "bmp");
    if !is_image { return None; }

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) => return Some(ScanReport { findings: vec![], errors: vec![format!("Image scanner could not read file metadata: {}", e)] }),
    };
    if meta.len() > MAX_IMAGE_SCAN_BYTES {
        return Some(ScanReport { findings: vec![], errors: vec![format!("Image scanner skipped deep scan: file exceeds {} byte limit.", MAX_IMAGE_SCAN_BYTES)] });
    }
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => return Some(ScanReport { findings: vec![], errors: vec![format!("Image scanner could not read file: {}", e)] }),
    };

    let mut findings = Vec::new();
    let kind = detected_kind.to_string();

    if kind == "image/jpeg" || ext == "jpg" || ext == "jpeg" {
        scan_jpeg(&bytes, &mut findings);
    } else if kind == "image/png" || ext == "png" {
        scan_png(&bytes, &mut findings);
    }

    Some(ScanReport { findings, errors: vec![] })
}

fn scan_jpeg(bytes: &[u8], findings: &mut Vec<Finding>) {
    // JPEG SOI/EOI
    if bytes.len() < 4 || !bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return;
    }
    // Find EOI (FFD9)
    if let Some(pos) = find_last_marker(bytes, &[0xFF, 0xD9]) {
        let trailing = bytes.len().saturating_sub(pos + 2);
        if trailing > 0 {
            findings.push(finding(
                "image.trailing_data", "Trailing Data After Image End",
                &format!("{} bytes after JPEG EOI marker", trailing),
                "file tail", RiskLevel::High,
                "Data exists after the JPEG end-of-image marker.",
                "May contain appended hidden files, messages, or payloads.",
                "Inspect trailing bytes before sharing; remove if not expected.", false,
            ));
        }
    }

    // APP1 EXIF marker presence
    if contains_marker(bytes, &[0xFF, 0xE1]) {
        findings.push(finding(
            "image.exif_container", "EXIF Container Present", "JPEG APP1 (EXIF) marker detected",
            "JPEG metadata segments", RiskLevel::Info,
            "EXIF container is present (metadata fields are reported separately).",
            "May contain GPS, device, timestamps, and thumbnails.",
            "Review metadata findings and remove if needed.", true,
        ));
    }
    // COM comment marker
    if contains_marker(bytes, &[0xFF, 0xFE]) {
        findings.push(finding(
            "image.jpeg_comment", "JPEG Comment Segment", "JPEG COM marker detected",
            "JPEG comment segment", RiskLevel::Medium,
            "JPEG comment segments can contain arbitrary text.",
            "May expose notes, usernames, software info, or hidden messages.",
            "Review and remove comment segments before sharing.", true,
        ));
    }
    // Photoshop APP13
    if contains_marker(bytes, &[0xFF, 0xED]) {
        findings.push(finding(
            "image.app13", "Photoshop/App13 Metadata", "APP13 marker detected",
            "JPEG metadata segments", RiskLevel::Low,
            "APP13 segments may contain Photoshop/IPTC metadata.",
            "May expose editing history or author info.",
            "Review and remove if not needed.", true,
        ));
    }
}

fn scan_png(bytes: &[u8], findings: &mut Vec<Finding>) {
    // PNG signature
    if bytes.len() < 8 || !bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return;
    }
    let mut pos = 8usize;
    let mut text_chunks: Vec<String> = Vec::new();
    let mut saw_iend = false;
    let mut iend_end: usize = 0;

    while pos + 8 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos+1], bytes[pos+2], bytes[pos+3]]) as usize;
        let ctype = &bytes[pos+4..pos+8];
        let data_start = pos + 8;
        let data_end = data_start.saturating_add(len);
        let next = data_end.saturating_add(4); // CRC
        if next > bytes.len() { break; }

        if ctype == b"tEXt" || ctype == b"iTXt" || ctype == b"zTXt" {
            let preview = String::from_utf8_lossy(&bytes[data_start..data_end.min(data_start + 80)]).replace('\0', ":").trim().to_string();
            if !preview.is_empty() { text_chunks.push(format!("{}: {}", String::from_utf8_lossy(ctype), preview)); }
        }
        if ctype == b"eXIf" {
            findings.push(finding("image.png_exif", "PNG EXIF Chunk", "eXIf chunk present", "PNG chunks", RiskLevel::Info,
                "PNG contains an EXIF chunk.", "May contain device/GPS/timestamp metadata.", "Review and remove if needed.", true));
        }
        if ctype == b"IEND" {
            saw_iend = true;
            iend_end = next;
            break;
        }
        pos = next;
        if ctype == b"IEND" { break; }
    }

    if !text_chunks.is_empty() {
        let summary = text_chunks.iter().take(3).cloned().collect::<Vec<_>>().join(" | ");
        findings.push(finding(
            "image.png_text", "PNG Text Metadata", &summary,
            "PNG text chunks", RiskLevel::Medium,
            "PNG text chunks can contain metadata or embedded messages.",
            "May expose authoring info, software, descriptions, or hidden text.",
            "Review and remove unnecessary text chunks before sharing.", true,
        ));
    }

    if saw_iend && iend_end < bytes.len() {
        let trailing = bytes.len() - iend_end;
        if trailing > 0 {
            findings.push(finding(
                "image.trailing_data", "Trailing Data After Image End",
                &format!("{} bytes after PNG IEND chunk", trailing),
                "file tail", RiskLevel::High,
                "Data exists after the PNG end marker.",
                "May contain appended hidden files or payloads.",
                "Inspect trailing bytes before sharing; remove if not expected.", false,
            ));
        }
    }
}

fn contains_marker(bytes: &[u8], marker: &[u8]) -> bool {
    bytes.windows(marker.len()).any(|w| w == marker)
}

fn find_last_marker(bytes: &[u8], marker: &[u8]) -> Option<usize> {
    bytes.windows(marker.len()).rposition(|w| w == marker)
}

fn finding(key: &str, label: &str, value: &str, location: &str, risk: RiskLevel, reason: &str, impact: &str, recommendation: &str, cleanable: bool) -> Finding {
    Finding {
        id: format!("{}:{}", key, value.chars().take(24).collect::<String>()),
        category: "image".to_string(),
        key: key.to_string(),
        label: label.to_string(),
        value: value.to_string(),
        location: location.to_string(),
        risk,
        reason: reason.to_string(),
        impact: impact.to_string(),
        recommendation: recommendation.to_string(),
        cleanable,
        source: "image_scanner".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_jpeg_trailing_data() {
        let mut bytes = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        bytes.extend_from_slice(&[0x00; 8]);
        bytes.extend_from_slice(&[0xFF, 0xD9]);
        bytes.extend_from_slice(b"hidden");
        let mut findings = Vec::new();
        scan_jpeg(&bytes, &mut findings);
        assert!(findings.iter().any(|f| f.key == "image.trailing_data"));
    }

    #[test]
    fn detects_png_text_chunk() {
        // Minimal PNG with tEXt chunk and IEND
        let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        // tEXt chunk: length=9, type=tEXt, data="Author:Me", crc=0
        let data = b"Author:Me";
        bytes.extend_from_slice(&(data.len() as u32).to_be_bytes());
        bytes.extend_from_slice(b"tEXt");
        bytes.extend_from_slice(data);
        bytes.extend_from_slice(&[0,0,0,0]);
        // IEND
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(b"IEND");
        bytes.extend_from_slice(&[0,0,0,0]);
        let mut findings = Vec::new();
        scan_png(&bytes, &mut findings);
        assert!(findings.iter().any(|f| f.key == "image.png_text"));
    }
}
