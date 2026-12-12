/// Upstream feeds (NVD references, MSRC remediations, RSS/Atom links) are untrusted:
/// reject anything that isn't a plain http(s) URL before it reaches a rendered link,
/// so a javascript:/data: URI can't ride along (see threat_model.md).
pub fn is_safe_http_url(url: Option<&str>) -> bool {
    let url = match url {
        Some(u) if !u.is_empty() => u,
        _ => return false,
    };
    match reqwest::Url::parse(url) {
        Ok(u) => matches!(u.scheme(), "http" | "https"),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe() {
        assert!(is_safe_http_url(Some("https://example.com/x")));
        assert!(is_safe_http_url(Some("http://example.com/x")));
    }

    #[test]
    fn unsafe_urls() {
        assert!(!is_safe_http_url(Some("javascript:alert(1)")));
        assert!(!is_safe_http_url(Some("data:text/html,hi")));
        assert!(!is_safe_http_url(Some("")));
        assert!(!is_safe_http_url(None));
        assert!(!is_safe_http_url(Some("not a url")));
    }
}
