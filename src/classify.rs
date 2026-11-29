//! # Lightweight HTTP Asset, OS & Referrer Classifiers (OJP)
//! Zero-allocation helpers for web ingress & ephemeral visitor telemetry.

use crate::event::sanitize_bounded;

/// Classify requested URI path into a clean asset category
pub fn classify_asset(path: &str) -> &'static str {
    if path.ends_with(".mp4") || path.ends_with(".webm") {
        "DEMO_VIDEO"
    } else if path.starts_with("/bin/") || path.starts_with("/static/bin/") {
        "BINARY"
    } else if path == "/terms" || path == "/privacy" || path.starts_with("/docs") {
        "DOCS"
    } else {
        "STOREFRONT"
    }
}

/// Lightweight OS/Client family classifier from User-Agent
pub fn classify_os(ua: &str) -> &'static str {
    let lower = ua.to_ascii_lowercase();
    if lower.contains("googlebot")
        || lower.contains("bot")
        || lower.contains("crawler")
        || lower.contains("curl")
        || lower.contains("wget")
        || lower.contains("python")
    {
        "Bot/Crawler"
    } else if lower.contains("iphone") || lower.contains("ipad") || lower.contains("ios") {
        "iOS"
    } else if lower.contains("android") {
        "Android"
    } else if lower.contains("macintosh") || lower.contains("mac os") {
        "macOS"
    } else if lower.contains("windows") {
        "Windows"
    } else if lower.contains("linux") {
        "Linux"
    } else {
        "Other"
    }
}

/// Extract clean host from Referer header with ANSI scrubbing
pub fn extract_referrer_host(raw: &str) -> Option<String> {
    let scrubbed = sanitize_bounded(raw.trim(), 512);
    if scrubbed.is_empty() {
        return None;
    }
    let without_scheme = scrubbed
        .strip_prefix("https://")
        .or_else(|| scrubbed.strip_prefix("http://"))
        .unwrap_or(&scrubbed);
    let host = without_scheme.split('/').next().unwrap_or("").trim();
    if host.is_empty() {
        None
    } else {
        Some(host.chars().take(128).collect())
    }
}
