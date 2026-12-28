use crate::models::file_info::{Finding, RiskLevel};

/// Central risk normalization (Phase 4).
/// Keeps scanner output deterministic while making risk/labels/recommendations consistent.
pub fn normalize_finding(mut f: Finding) -> Finding {
    // Normalize obvious GPS/location signals.
    let k = f.key.to_ascii_lowercase();
    let l = f.label.to_ascii_lowercase();
    let v = f.value.to_ascii_lowercase();

    if k.contains("gps") || l.contains("gps") || l.contains("location") {
        f.risk = elevate(f.risk, RiskLevel::High);
        if f.recommendation.to_ascii_lowercase().contains("no action") || f.recommendation.is_empty() {
            f.recommendation = "Remove location/GPS metadata before sharing.".to_string();
        }
        f.cleanable = true;
    }

    // Direct personal identifiers
    if k.contains("email") || l.contains("email") {
        f.risk = elevate(f.risk, RiskLevel::High);
        f.cleanable = true;
    }
    if k.contains("author") || k.contains("creator") || l.contains("author") || l.contains("creator") || k.contains("lastmodifiedby") || l.contains("last modified by") {
        f.risk = elevate(f.risk, RiskLevel::Medium);
        f.cleanable = true;
    }

    // Hidden/embedded content signals
    if k.contains("hidden") || k.contains("embedded") || k.contains("macro") || k.contains("tracked_changes") || k.contains("trailing_data") {
        f.risk = elevate(f.risk, RiskLevel::High);
    }
    if k.contains("javascript") {
        f.risk = elevate(f.risk, RiskLevel::High);
    }

    // Timestamps/software are usually low/info unless scanner set higher
    if (k.contains("date") || k.contains("time") || l.contains("date") || l.contains("time")) && matches!(f.risk, RiskLevel::Info) {
        f.risk = RiskLevel::Low;
    }
    if k.contains("software") || k.contains("producer") || k.contains("application") || l.contains("software") {
        f.risk = elevate(f.risk, RiskLevel::Info);
    }

    // Ensure explanation fields are never empty
    if f.reason.trim().is_empty() { f.reason = "Detected by scanner rule.".to_string(); }
    if f.impact.trim().is_empty() { f.impact = "May expose information when shared.".to_string(); }
    if f.recommendation.trim().is_empty() { f.recommendation = "Review before sharing.".to_string(); }
    if f.location.trim().is_empty() { f.location = "file".to_string(); }
    if f.source.trim().is_empty() { f.source = "unknown".to_string(); }
    if f.category.trim().is_empty() { f.category = "metadata".to_string(); }

    // Prevent absurdly long values
    if f.value.chars().count() > 500 {
        f.value = f.value.chars().take(500).collect::<String>() + "...";
    }

    // If value looks empty/placeholder, keep but mark as info
    if v.is_empty() {
        f.value = "(empty)".to_string();
    }

    f
}

fn elevate(current: RiskLevel, min: RiskLevel) -> RiskLevel {
    if rank(&current) <= rank(&min) { current } else { min }
}

fn rank(r: &RiskLevel) -> u8 {
    match r {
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

    fn base() -> Finding {
        Finding {
            id: "x".into(), category: "metadata".into(), key: "exif:gpslatitude".into(),
            label: "GPS Latitude".into(), value: "1.0".into(), location: "".into(),
            risk: RiskLevel::Info, reason: "".into(), impact: "".into(), recommendation: "".into(),
            cleanable: false, source: "test".into(),
        }
    }

    #[test]
    fn elevates_gps_to_high() {
        let f = normalize_finding(base());
        assert!(matches!(f.risk, RiskLevel::High));
        assert!(f.cleanable);
        assert!(!f.reason.is_empty());
    }

    #[test]
    fn fills_missing_fields() {
        let mut f = base();
        f.reason.clear(); f.impact.clear(); f.recommendation.clear(); f.location.clear();
        let f = normalize_finding(f);
        assert!(!f.reason.is_empty());
        assert!(!f.impact.is_empty());
        assert!(!f.recommendation.is_empty());
        assert_eq!(f.location, "file");
    }
}
