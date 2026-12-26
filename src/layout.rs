#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::path::Path;
use url::Url;
use wry::http::{header, Request, Response};

use crate::favicons::serve_favicon_response;
use crate::security::render_idn_warning_html;
use crate::themes::serve_media_response;

const BUILTIN_BG_MAGE: &[u8] = include_bytes!("assets/bg_mage.jpg");
const BUILTIN_BG_LIONS: &[u8] = include_bytes!("assets/bg_lions.jpg");
const BUILTIN_BG_LIONS_MP4: &[u8] = include_bytes!("assets/bg_lions.mp4");
const BUILTIN_BG_CYBER_MP4: &[u8] = include_bytes!("assets/bg_cyber.mp4");
const BUILTIN_BG_SHADOW_MP4: &[u8] = include_bytes!("assets/bg_shadow.mp4");
const BUILTIN_BG_STORM: &[u8] = include_bytes!("assets/storm-background.jpg");
const WEATHER_HTML: &str = include_str!("weather.html");

fn serve_embedded_range_bytes(
    bytes: &'static [u8],
    mime: &'static str,
    range_header: Option<&str>,
) -> Response<Cow<'static, [u8]>> {
    let total = bytes.len();
    if let Some(raw_range) = range_header {
        let lower = raw_range.trim().to_ascii_lowercase();
        if let Some(spec) = lower.strip_prefix("bytes=") {
            let first = spec.split(',').next().unwrap_or("").trim();
            if let Some((start_s, end_s)) = first.split_once('-') {
                let start_res = if start_s.is_empty() {
                    Ok(0usize)
                } else {
                    start_s.parse::<usize>()
                };
                if let Ok(start) = start_res {
                    if total == 0 || start >= total {
                        return Response::builder()
                            .status(416)
                            .header(header::CONTENT_RANGE, format!("bytes */{total}"))
                            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
                            .body(Cow::Borrowed(&b""[..]))
                            .unwrap_or_else(|_| Response::new(Cow::Borrowed(&b""[..])));
                    }
                    let end = if end_s.is_empty() {
                        total - 1
                    } else {
                        end_s
                            .parse::<usize>()
                            .unwrap_or(total - 1)
                            .min(total - 1)
                    };
                    if start <= end {
                        let slice = &bytes[start..=end];
                        let len = slice.len();
                        return Response::builder()
                            .status(206)
                            .header(header::CONTENT_TYPE, mime)
                            .header(header::CONTENT_LENGTH, len.to_string())
                            .header(
                                header::CONTENT_RANGE,
                                format!("bytes {start}-{end}/{total}"),
                            )
                            .header(header::ACCEPT_RANGES, "bytes")
                            .header(header::CACHE_CONTROL, "public, max-age=86400")
                            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
                            .body(Cow::Borrowed(slice))
                            .unwrap_or_else(|_| Response::new(Cow::Borrowed(&b""[..])));
                    }
                }
            }
        }
    }

    Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CONTENT_LENGTH, total.to_string())
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CACHE_CONTROL, "public, max-age=86400")
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .body(Cow::Borrowed(bytes))
        .unwrap_or_else(|_| Response::new(Cow::Borrowed(&b""[..])))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VisibleTools {
    pub bookmarks: bool,
    pub ai_panel: bool,
    pub history: bool,
    pub vault: bool,
    pub downloads: bool,
    pub notes: bool,
    pub runet_panels: bool,
}

impl Default for VisibleTools {
    fn default() -> Self {
        Self {
            bookmarks: true,
            ai_panel: true,
            history: true,
            vault: true,
            downloads: true,
            notes: true,
            runet_panels: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct UiSettings {
    pub sidebar_position: String,
    pub tab_layout: String,
    pub tools: VisibleTools,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            sidebar_position: "left".to_string(),
            tab_layout: "top".to_string(),
            tools: VisibleTools::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LayoutRect {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

pub fn compute_layout_rects(
    win_w: f64,
    win_h: f64,
    sidebar_pos: &str,
    tab_layout: &str,
    bookmarks_bar_visible: bool,
    has_active_panel: bool,
    side_panel_w: f64,
) -> (Option<LayoutRect>, LayoutRect) {
    let base_top = if tab_layout == "vertical" { 48.0 } else { 88.0 };
    let top_h = base_top + if bookmarks_bar_visible { 28.0 } else { 0.0 };
    let sidebar_w = if tab_layout == "vertical" { 240.0 } else { 54.0 };
    let content_y = top_h;
    let content_h = (win_h - top_h).max(100.0);

    let panel_w = if has_active_panel {
        side_panel_w.min((win_w - sidebar_w - 200.0).max(220.0))
    } else {
        0.0
    };

    if sidebar_pos == "right" {
        let content_w = (win_w - sidebar_w - panel_w).max(160.0);
        let panel_rect = if has_active_panel {
            Some(LayoutRect {
                x: content_w,
                y: content_y,
                w: panel_w,
                h: content_h,
            })
        } else {
            None
        };
        let content_rect = LayoutRect {
            x: 0.0,
            y: content_y,
            w: content_w,
            h: content_h,
        };
        (panel_rect, content_rect)
    } else {
        let panel_rect = if has_active_panel {
            Some(LayoutRect {
                x: sidebar_w,
                y: content_y,
                w: panel_w,
                h: content_h,
            })
        } else {
            None
        };
        let content_x = sidebar_w + panel_w;
        let content_w = (win_w - content_x).max(160.0);
        let content_rect = LayoutRect {
            x: content_x,
            y: content_y,
            w: content_w,
            h: content_h,
        };
        (panel_rect, content_rect)
    }
}

pub fn is_internal_kontur_uri(uri: &str) -> bool {
    let lower = uri.trim().to_ascii_lowercase();
    for prefix in [
        "kontur://newtab",
        "http://kontur.newtab",
        "https://kontur.newtab",
        "kontur://weather",
        "http://kontur.weather",
        "https://kontur.weather",
    ] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            if rest.is_empty() || rest.starts_with('/') || rest.starts_with('?') {
                return true;
            }
        }
    }
    false
}

pub fn is_internal_loading_exempt(uri: &str) -> bool {
    let lower = uri.trim().to_ascii_lowercase();
    lower.starts_with("kontur://") || is_internal_kontur_uri(&lower) || lower == "about:blank"
}

pub fn normalize_display_url(url: &str) -> String {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    for (http_prefix, kontur_prefix) in [
        ("https://kontur.newtab", "kontur://newtab"),
        ("http://kontur.newtab", "kontur://newtab"),
        ("https://kontur.weather", "kontur://weather"),
        ("http://kontur.weather", "kontur://weather"),
    ] {
        if let Some(rest_lower) = lower.strip_prefix(http_prefix) {
            if rest_lower.is_empty() || rest_lower.starts_with('/') || rest_lower.starts_with('?') {
                let rest = &trimmed[http_prefix.len()..];
                if rest.is_empty() || rest == "/" {
                    return kontur_prefix.to_string();
                }
                return format!("{kontur_prefix}{rest}");
            }
        }
    }
    trimmed.to_string()
}

pub fn reorder_tabs_in_vec<T, FId, FWs, FPin>(
    tabs: &mut Vec<T>,
    workspace_id: &str,
    tab_id: u64,
    target_tab_id: u64,
    id_of: FId,
    ws_of: FWs,
    pinned_of: FPin,
) -> bool
where
    FId: Fn(&T) -> u64,
    FWs: Fn(&T) -> &str,
    FPin: Fn(&T) -> bool,
{
    if tab_id == target_tab_id {
        return false;
    }
    let Some(from_idx) = tabs.iter().position(|t| id_of(t) == tab_id) else {
        return false;
    };
    let Some(to_idx) = tabs.iter().position(|t| id_of(t) == target_tab_id) else {
        return false;
    };
    if ws_of(&tabs[from_idx]) != workspace_id || ws_of(&tabs[to_idx]) != workspace_id {
        return false;
    }
    if pinned_of(&tabs[from_idx]) != pinned_of(&tabs[to_idx]) {
        return false;
    }

    let moved_forward = from_idx < to_idx;
    let item = tabs.remove(from_idx);
    let Some(new_to_idx) = tabs.iter().position(|t| id_of(t) == target_tab_id) else {
        tabs.insert(from_idx, item);
        return false;
    };
    let insert_at = if moved_forward {
        new_to_idx + 1
    } else {
        new_to_idx
    };
    tabs.insert(insert_at, item);
    true
}

pub fn close_tabs_to_right_ids<T, FId, FWs, FPin>(
    tabs: &[T],
    workspace_id: &str,
    anchor_tab_id: u64,
    id_of: FId,
    ws_of: FWs,
    pinned_of: FPin,
) -> Vec<u64>
where
    FId: Fn(&T) -> u64,
    FWs: Fn(&T) -> &str,
    FPin: Fn(&T) -> bool,
{
    let Some(anchor_pos) = tabs
        .iter()
        .position(|t| id_of(t) == anchor_tab_id && ws_of(t) == workspace_id)
    else {
        return Vec::new();
    };

    tabs.iter()
        .enumerate()
        .filter(|(idx, t)| *idx > anchor_pos && ws_of(t) == workspace_id && !pinned_of(t))
        .map(|(_, t)| id_of(t))
        .collect()
}

pub fn serve_kontur_protocol(
    req: Request<Vec<u8>>,
    media_dir: &Path,
    favicons_dir: &Path,
    newtab_html: &'static str,
) -> Response<Cow<'static, [u8]>> {
    let uri = req.uri().to_string();
    let range_hdr = req
        .headers()
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok());
    if let Some(pos) = uri.find("/media/") {
        let raw_name = &uri[pos + "/media/".len()..];
        let clean_name = raw_name.split(['?', '#']).next().unwrap_or(raw_name);
        let decoded = urlencoding::decode(clean_name)
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| clean_name.to_string());
        return serve_media_response(&decoded, range_hdr, media_dir);
    }

    if let Some(pos) = uri.find("/favicon/") {
        let raw_host = &uri[pos + "/favicon/".len()..];
        let clean_host = raw_host.split(['?', '#']).next().unwrap_or(raw_host);
        let decoded = urlencoding::decode(clean_host)
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| clean_host.to_string());
        return serve_favicon_response(&decoded, favicons_dir);
    }

    if let Some(pos) = uri.find("/builtin-bg/") {
        let raw_name = &uri[pos + "/builtin-bg/".len()..];
        let clean_name = raw_name.split(['?', '#']).next().unwrap_or(raw_name);
        return match clean_name {
            "mage.jpg" => serve_embedded_range_bytes(BUILTIN_BG_MAGE, "image/jpeg", range_hdr),
            "lions.jpg" => serve_embedded_range_bytes(BUILTIN_BG_LIONS, "image/jpeg", range_hdr),
            "storm.jpg" => serve_embedded_range_bytes(BUILTIN_BG_STORM, "image/jpeg", range_hdr),
            "lions.mp4" => serve_embedded_range_bytes(BUILTIN_BG_LIONS_MP4, "video/mp4", range_hdr),
            "cyber.mp4" => serve_embedded_range_bytes(BUILTIN_BG_CYBER_MP4, "video/mp4", range_hdr),
            "shadow.mp4" => {
                serve_embedded_range_bytes(BUILTIN_BG_SHADOW_MP4, "video/mp4", range_hdr)
            }
            _ => Response::builder()
                .status(404)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Cow::Borrowed(&b""[..]))
                .unwrap_or_else(|_| Response::new(Cow::Borrowed(&b""[..]))),
        };
    }

    if let Some(pos) = uri.find("/assets/") {
        let raw_name = &uri[pos + "/assets/".len()..];
        let clean_name = raw_name.split(['?', '#']).next().unwrap_or(raw_name);
        return match clean_name {
            "storm-background.jpg" => {
                serve_embedded_range_bytes(BUILTIN_BG_STORM, "image/jpeg", range_hdr)
            }
            _ => Response::builder()
                .status(404)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Cow::Borrowed(&b""[..]))
                .unwrap_or_else(|_| Response::new(Cow::Borrowed(&b""[..]))),
        };
    }

    let body: Cow<'static, [u8]> = if uri.contains("idn-warning") {
        let parsed = Url::parse(&uri).or_else(|_| {
            Url::parse(&format!(
                "http://kontur.newtab/{}",
                uri.trim_start_matches('/')
            ))
        });
        let mut host = String::new();
        let mut target_url = String::new();
        if let Ok(u) = parsed {
            for (k, v) in u.query_pairs() {
                if k == "host" {
                    host = v.into_owned();
                } else if k == "url" {
                    target_url = v.into_owned();
                }
            }
        }
        Cow::Owned(render_idn_warning_html(&host, &target_url).into_bytes())
    } else if uri.contains("weather") {
        Cow::Borrowed(WEATHER_HTML.as_bytes())
    } else if uri.contains("newtab") {
        Cow::Borrowed(newtab_html.as_bytes())
    } else {
        Cow::Borrowed(b"<!DOCTYPE html><html lang=\"ru\"><body style=\"background:#0a0d16;color:#eef4ff;font-family:sans-serif;padding:32px;\"><h2>\xD0\x9A\xD0\xBE\xD0\xBD\xD1\x82\xD1\x83\xD1\x80 GX</h2><p>\xD0\x92\xD0\xBD\xD1\x83\xD1\x82\xD1\x80\xD0\xB5\xD0\xBD\xD0\xBD\xD1\x8F\xD1\x8F \xD1\x81\xD1\x82\xD1\x80\xD0\xB0\xD0\xBD\xD0\xB8\xD1\x86\xD0\xB0</p></body></html>")
    };
    Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(body)
        .unwrap_or_else(|_| Response::new(Cow::Borrowed(&b""[..])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_compute_layout_rects_left_and_right_sidebar() {
        let (panel_l, content_l) =
            compute_layout_rects(1360.0, 860.0, "left", "top", true, false, 390.0);
        assert!(panel_l.is_none());
        assert_eq!(content_l.x, 54.0);
        assert_eq!(content_l.y, 116.0);
        assert_eq!(content_l.w, 1360.0 - 54.0);

        let (panel_r, content_r) =
            compute_layout_rects(1360.0, 860.0, "right", "top", true, false, 390.0);
        assert!(panel_r.is_none());
        assert_eq!(content_r.x, 0.0);
        assert_eq!(content_r.y, 116.0);
        assert_eq!(content_r.w, 1360.0 - 54.0);

        let (panel_rp, content_rp) =
            compute_layout_rects(1360.0, 860.0, "right", "top", true, true, 390.0);
        let pr = panel_rp.expect("panel rect expected");
        assert_eq!(content_rp.x, 0.0);
        assert_eq!(content_rp.w, 1360.0 - 54.0 - 390.0);
        assert_eq!(pr.x, content_rp.w);
        assert_eq!(pr.w, 390.0);
    }

    #[test]
    fn test_reorder_tabs_in_vec_and_close_right() {
        #[derive(Debug, PartialEq)]
        struct MockTab {
            id: u64,
            ws: &'static str,
            pinned: bool,
        }

        let mut tabs = vec![
            MockTab { id: 1, ws: "work", pinned: true },
            MockTab { id: 2, ws: "work", pinned: false },
            MockTab { id: 3, ws: "work", pinned: false },
            MockTab { id: 4, ws: "work", pinned: false },
            MockTab { id: 5, ws: "personal", pinned: false },
        ];

        assert_eq!(
            close_tabs_to_right_ids(&tabs, "work", 2, |t| t.id, |t| t.ws, |t| t.pinned),
            vec![3, 4]
        );
        assert_eq!(
            close_tabs_to_right_ids(&tabs, "work", 1, |t| t.id, |t| t.ws, |t| t.pinned),
            vec![2, 3, 4]
        );

        assert!(reorder_tabs_in_vec(
            &mut tabs,
            "work",
            2,
            4,
            |t| t.id,
            |t| t.ws,
            |t| t.pinned
        ));
        assert_eq!(
            tabs.iter().map(|t| t.id).collect::<Vec<_>>(),
            vec![1, 3, 4, 2, 5]
        );
        assert!(!reorder_tabs_in_vec(
            &mut tabs,
            "work",
            1,
            3,
            |t| t.id,
            |t| t.ws,
            |t| t.pinned
        ));
    }

    #[test]
    fn test_serve_kontur_protocol_routes() {
        let tmp = std::env::temp_dir().join(format!("kontur_gx_proto_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let media = tmp.join("media");
        let favs = tmp.join("favs");
        fs::create_dir_all(&media).expect("media");
        fs::create_dir_all(&favs).expect("favs");
        fs::write(media.join("wall.png"), b"PNGDATA").expect("write");

        let req_newtab = Request::builder()
            .uri("kontur://newtab")
            .body(Vec::new())
            .expect("req");
        let resp_nt = serve_kontur_protocol(req_newtab, &media, &favs, "<title>NT</title>");
        assert_eq!(resp_nt.status(), 200);
        assert_eq!(resp_nt.body().as_ref(), b"<title>NT</title>");

        let req_media = Request::builder()
            .uri("http://kontur.newtab/media/wall.png")
            .body(Vec::new())
            .expect("req");
        let resp_m = serve_kontur_protocol(req_media, &media, &favs, "");
        assert_eq!(resp_m.status(), 200);
        assert_eq!(resp_m.body().as_ref(), b"PNGDATA");

        let req_warn = Request::builder()
            .uri("kontur://newtab/idn-warning?host=xn--p1ai&url=https://xn--p1ai/")
            .body(Vec::new())
            .expect("req");
        let resp_w = serve_kontur_protocol(req_warn, &media, &favs, "");
        assert_eq!(resp_w.status(), 200);
        let body_str = String::from_utf8_lossy(resp_w.body());
        assert!(body_str.contains("xn--p1ai"));

        let req_mage = Request::builder()
            .uri("http://kontur.newtab/builtin-bg/mage.jpg")
            .body(Vec::new())
            .expect("req");
        let resp_mage = serve_kontur_protocol(req_mage, &media, &favs, "");
        assert_eq!(resp_mage.status(), 200);
        assert!(resp_mage.body().starts_with(&[0xFF, 0xD8, 0xFF]));

        let req_lions = Request::builder()
            .uri("http://kontur.newtab/builtin-bg/lions.jpg")
            .body(Vec::new())
            .expect("req");
        let resp_lions = serve_kontur_protocol(req_lions, &media, &favs, "");
        assert_eq!(resp_lions.status(), 200);
        assert!(resp_lions.body().starts_with(&[0xFF, 0xD8, 0xFF]));

        let req_missing_bg = Request::builder()
            .uri("http://kontur.newtab/builtin-bg/missing.jpg")
            .body(Vec::new())
            .expect("req");
        let resp_missing = serve_kontur_protocol(req_missing_bg, &media, &favs, "");
        assert_eq!(resp_missing.status(), 404);

        for name in ["lions.mp4", "cyber.mp4", "shadow.mp4"] {
            let req_mp4 = Request::builder()
                .uri(format!("http://kontur.newtab/builtin-bg/{name}"))
                .header(header::RANGE, "bytes=0-31")
                .body(Vec::new())
                .expect("req");
            let resp_mp4 = serve_kontur_protocol(req_mp4, &media, &favs, "");
            assert_eq!(resp_mp4.status(), 206);
            assert_eq!(
                resp_mp4.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
                Some("video/mp4")
            );
            assert_eq!(resp_mp4.body().len(), 32);
            assert!(resp_mp4.body().windows(4).any(|w| w == b"ftyp"));
        }

        let req_416 = Request::builder()
            .uri("http://kontur.newtab/builtin-bg/shadow.mp4")
            .header(header::RANGE, "bytes=999999999-")
            .body(Vec::new())
            .expect("req");
        let resp_416 = serve_kontur_protocol(req_416, &media, &favs, "");
        assert_eq!(resp_416.status(), 416);

        assert!(is_internal_kontur_uri("kontur://weather"));
        assert!(is_internal_kontur_uri("http://kontur.weather/"));
        assert!(!is_internal_kontur_uri("https://kontur.weather.evil.com/"));
        assert_eq!(normalize_display_url("http://kontur.weather/"), "kontur://weather");
        assert_eq!(
            normalize_display_url("https://kontur.weather.evil.com/"),
            "https://kontur.weather.evil.com/"
        );

        let req_weather = Request::builder()
            .uri("kontur://weather")
            .body(Vec::new())
            .expect("req");
        let resp_weather = serve_kontur_protocol(req_weather, &media, &favs, "");
        assert_eq!(resp_weather.status(), 200);
        let weather_str = String::from_utf8_lossy(resp_weather.body());
        assert!(weather_str.contains("Weather Forecast"));
        assert!(weather_str.contains("__gxSetWeatherData"));
        assert!(weather_str.contains("weather_request"));

        for storm_uri in [
            "http://kontur.weather/assets/storm-background.jpg",
            "http://kontur.newtab/builtin-bg/storm.jpg",
        ] {
            let req_storm = Request::builder()
                .uri(storm_uri)
                .body(Vec::new())
                .expect("req");
            let resp_storm = serve_kontur_protocol(req_storm, &media, &favs, "");
            assert_eq!(resp_storm.status(), 200);
            assert!(resp_storm.body().starts_with(&[0xFF, 0xD8, 0xFF]));
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
