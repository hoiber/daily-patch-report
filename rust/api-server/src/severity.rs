use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

/// CVSS base score to qualitative rating (v3/v4 bands).
pub fn parse_severity(score: Option<f64>) -> Option<Severity> {
    let s = score?;
    if s >= 9.0 {
        Some(Severity::Critical)
    } else if s >= 7.0 {
        Some(Severity::High)
    } else if s >= 4.0 {
        Some(Severity::Medium)
    } else {
        Some(Severity::Low)
    }
}

/// Parse the uppercase string form used in query params ("CRITICAL", ...).
pub fn parse_severity_name(s: &str) -> Option<Severity> {
    match s {
        "CRITICAL" => Some(Severity::Critical),
        "HIGH" => Some(Severity::High),
        "MEDIUM" => Some(Severity::Medium),
        "LOW" => Some(Severity::Low),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bands() {
        assert_eq!(parse_severity(Some(9.0)), Some(Severity::Critical));
        assert_eq!(parse_severity(Some(9.8)), Some(Severity::Critical));
        assert_eq!(parse_severity(Some(7.0)), Some(Severity::High));
        assert_eq!(parse_severity(Some(4.0)), Some(Severity::Medium));
        assert_eq!(parse_severity(Some(3.9)), Some(Severity::Low));
        assert_eq!(parse_severity(None), None);
    }
}
