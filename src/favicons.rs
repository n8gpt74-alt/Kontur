#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;
use wry::http::{header, Response};

use crate::security::is_local_or_private_host;

const MAX_FAVICON_BYTES: usize = 256 * 1024;
const FAVICON_EXTS: &[&str] = &["ico", "png", "svg", "webp", "jpg", "gif"];

pub fn sanitize_host_filename(host: &str) -> Option<String> {
    let trimmed = host.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 180
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.contains('\0')
    {
        return None;
    }
    let clean: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || !clean.contains('.') {
        return None;
    }
    Some(clean)
}

pub fn find_cached_favicon(host: &str, cache_dir: &Path) -> Option<(PathBuf, &'static str)> {
    let safe = sanitize_host_filename(host)?;
    for &ext in FAVICON_EXTS {
        let candidate = cache_dir.join(format!("{safe}.{ext}"));
        if candidate.is_file() {
            return Some((candidate, ext));
        }
    }
    None
}

pub fn favicon_url_for_page(page_url: &str, cache_dir: &Path) -> Option<String> {
    if page_url.starts_with("kontur://") || page_url == "about:blank" {
        return None;
    }
    let parsed = Url::parse(page_url).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host == "kontur.newtab" || host == "kontur.weather" || is_local_or_private_host(&host) {
        return None;
    }
    if find_cached_favicon(&host, cache_dir).is_some() {
        Some(format!("http://kontur.newtab/favicon/{host}"))
    } else {
        None
    }
}

pub fn detect_valid_image_ext(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 4 && bytes[0..4] == [0x00, 0x00, 0x01, 0x00] {
        return Some("ico");
    }
    if bytes.len() >= 8 && bytes[0..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some("png");
    }
    if bytes.len() >= 3 && bytes[0..3] == [0xFF, 0xD8, 0xFF] {
        return Some("jpg");
    }
    if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        return Some("gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("webp");
    }
    let head = std::str::from_utf8(&bytes[..bytes.len().min(256)]).ok()?.trim_start();
    let head_lower = head.to_ascii_lowercase();
    if head_lower.starts_with("<svg") || (head_lower.starts_with("<?xml") && head_lower.contains("<svg")) {
        return Some("svg");
    }
    None
}

pub fn fetch_and_cache_favicon(host: &str, cache_dir: &Path) -> Option<PathBuf> {
    let clean_host = host.trim().to_ascii_lowercase();
    if clean_host == "kontur.newtab"
        || clean_host == "kontur.weather"
        || is_local_or_private_host(&clean_host)
    {
        return None;
    }
    let safe = sanitize_host_filename(&clean_host)?;
    if let Some((existing, _)) = find_cached_favicon(&clean_host, cache_dir) {
        return Some(existing);
    }

    fs::create_dir_all(cache_dir).ok()?;

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(3))
        .timeout_read(Duration::from_secs(4))
        .redirects(3)
        .build();

    let url = format!("https://{clean_host}/favicon.ico");
    let resp = agent
        .get(&url)
        .set("User-Agent", "KonturGX/0.1")
        .call()
        .ok()?;

    let mut bytes = Vec::new();
    resp.into_reader()
        .take((MAX_FAVICON_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;

    if bytes.is_empty() || bytes.len() > MAX_FAVICON_BYTES {
        return None;
    }

    let ext = detect_valid_image_ext(&bytes)?;
    let out_path = cache_dir.join(format!("{safe}.{ext}"));
    fs::write(&out_path, &bytes).ok()?;
    Some(out_path)
}

fn mime_for_favicon_ext(ext: &str) -> &'static str {
    match ext {
        "ico" => "image/x-icon",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "webp" => "image/webp",
        "jpg" => "image/jpeg",
        "gif" => "image/gif",
        _ => "application/octet-stream",
    }
}

pub fn serve_favicon_response(host: &str, cache_dir: &Path) -> Response<Cow<'static, [u8]>> {
    let Some((path, ext)) = find_cached_favicon(host, cache_dir) else {
        return Response::builder()
            .status(404)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .body(Cow::Borrowed(&b"Favicon not cached"[..]))
            .unwrap_or_else(|_| Response::new(Cow::Borrowed(&b""[..])));
    };

    let Ok(bytes) = fs::read(path) else {
        return Response::builder()
            .status(404)
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .body(Cow::Borrowed(&b"Favicon unreadable"[..]))
            .unwrap_or_else(|_| Response::new(Cow::Borrowed(&b""[..])));
    };

    Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, mime_for_favicon_ext(ext))
        .header(header::CACHE_CONTROL, "public, max-age=86400")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .body(Cow::Owned(bytes))
        .unwrap_or_else(|_| Response::new(Cow::Borrowed(&b""[..])))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_valid_image_ext_rejects_html() {
        assert_eq!(detect_valid_image_ext(b"<html><body>404</body></html>"), None);
        assert_eq!(detect_valid_image_ext(b"<!DOCTYPE html>"), None);
        assert_eq!(
            detect_valid_image_ext(&[0x00, 0x00, 0x01, 0x00, 0x01, 0x00]),
            Some("ico")
        );
        assert_eq!(
            detect_valid_image_ext(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1]),
            Some("png")
        );
        assert_eq!(
            detect_valid_image_ext(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
            Some("svg")
        );
    }

    #[test]
    fn test_favicon_serve_and_traversal_block() {
        let tmp = std::env::temp_dir().join(format!("kontur_gx_fav_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");

        assert_eq!(sanitize_host_filename("../etc/passwd"), None);
        assert_eq!(sanitize_host_filename("ya.ru"), Some("ya.ru".to_string()));

        let png_bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00];
        fs::write(tmp.join("ya.ru.png"), &png_bytes).expect("write");

        let url = favicon_url_for_page("https://ya.ru/search", &tmp);
        assert_eq!(url, Some("http://kontur.newtab/favicon/ya.ru".to_string()));

        let ok = serve_favicon_response("ya.ru", &tmp);
        assert_eq!(ok.status(), 200);
        assert_eq!(ok.body().as_ref(), png_bytes.as_slice());

        let bad = serve_favicon_response("../ya.ru", &tmp);
        assert_eq!(bad.status(), 404);

        let _ = fs::remove_dir_all(&tmp);
    }
}
