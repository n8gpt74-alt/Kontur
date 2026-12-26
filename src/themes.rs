#![forbid(unsafe_code)]

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use wry::http::{header, Response};

const MAX_MEDIA_BYTES: u64 = 150 * 1024 * 1024;

fn default_mode() -> String {
    "solid".to_string()
}
fn default_accent() -> String {
    "#5b8def".to_string()
}
fn default_glow() -> String {
    "#3b4252".to_string()
}
fn default_bg() -> String {
    "#111317".to_string()
}
fn default_radius() -> u32 {
    10
}
fn default_bg_dim() -> u32 {
    35
}
fn default_bg_fit() -> String {
    "cover".to_string()
}
fn default_chrome_opacity() -> u32 {
    86
}
fn default_tab_style() -> String {
    "cards".to_string()
}
fn default_density() -> String {
    "normal".to_string()
}
fn default_font_family() -> String {
    "system".to_string()
}
fn default_anim_speed() -> String {
    "normal".to_string()
}
fn default_anim_intensity() -> u32 {
    65
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ThemeConfig {
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_accent")]
    pub accent: String,
    #[serde(default = "default_glow")]
    pub glow: String,
    #[serde(default = "default_bg")]
    pub bg: String,
    #[serde(default = "default_radius")]
    pub radius: u32,
    #[serde(default)]
    pub bg_media_file: Option<String>,
    #[serde(default)]
    pub bg_media_kind: Option<String>,
    #[serde(default)]
    pub bg_blur: u32,
    #[serde(default = "default_bg_dim")]
    pub bg_dim: u32,
    #[serde(default = "default_bg_fit")]
    pub bg_fit: String,
    #[serde(default)]
    pub apply_bg_to_chrome: bool,
    #[serde(default = "default_chrome_opacity")]
    pub chrome_opacity: u32,
    #[serde(default = "default_tab_style")]
    pub tab_style: String,
    #[serde(default = "default_density")]
    pub density: String,
    #[serde(default = "default_font_family")]
    pub font_family: String,
    #[serde(default = "default_anim_speed")]
    pub anim_speed: String,
    #[serde(default = "default_anim_intensity")]
    pub anim_intensity: u32,
}

impl Default for ThemeConfig {
    fn default() -> Self {
        Self {
            mode: default_mode(),
            accent: default_accent(),
            glow: default_glow(),
            bg: default_bg(),
            radius: default_radius(),
            bg_media_file: None,
            bg_media_kind: None,
            bg_blur: 0,
            bg_dim: default_bg_dim(),
            bg_fit: default_bg_fit(),
            apply_bg_to_chrome: false,
            chrome_opacity: default_chrome_opacity(),
            tab_style: default_tab_style(),
            density: default_density(),
            font_family: default_font_family(),
            anim_speed: default_anim_speed(),
            anim_intensity: default_anim_intensity(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaAssetInfo {
    pub filename: String,
    pub kind: String,
    pub media_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CustomLiveScene {
    pub id: String,
    pub name: String,
    pub filename: String,
    pub kind: String,
}

pub fn scene_display_name_from_path(path: &Path) -> String {
    let raw = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .replace('_', " ");
    let cleaned = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() {
        return "Ролик".to_string();
    }
    cleaned.chars().take(24).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExportedThemeFile {
    pub name: String,
    pub theme: ThemeConfig,
}

pub fn media_url_for(filename: &str) -> String {
    format!("http://kontur.newtab/media/{filename}")
}

fn unix_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_safe_single_filename(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.contains('\0')
    {
        return false;
    }
    let mut comps = Path::new(trimmed).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

pub fn import_media_file(src: &Path, media_dir: &Path) -> Result<MediaAssetInfo> {
    if !src.is_file() {
        bail!("Файл фона не найден: {}", src.display());
    }
    let meta = fs::metadata(src)
        .with_context(|| format!("Не удалось прочитать метаданные {}", src.display()))?;
    if meta.len() > MAX_MEDIA_BYTES {
        bail!("Файл фона превышает лимит 50 МБ");
    }

    let ext = src
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let kind = match ext.as_str() {
        "png" | "jpg" | "jpeg" | "webp" | "gif" => "image",
        "mp4" | "webm" => "video",
        _ => bail!("Поддерживаются форматы PNG, JPG, WebP, GIF, MP4 и WebM"),
    };

    fs::create_dir_all(media_dir)
        .with_context(|| format!("Не удалось создать папку тем {}", media_dir.display()))?;

    let mut filename = format!("bg_{}.{ext}", unix_ts());
    let mut dest = media_dir.join(&filename);
    let mut counter = 1u32;
    while dest.exists() {
        filename = format!("bg_{}_{counter}.{ext}", unix_ts());
        dest = media_dir.join(&filename);
        counter += 1;
    }

    fs::copy(src, &dest)
        .with_context(|| format!("Не удалось скопировать фон в {}", dest.display()))?;

    Ok(MediaAssetInfo {
        media_url: media_url_for(&filename),
        filename,
        kind: kind.to_string(),
    })
}

pub fn pick_media_file_dialog(media_dir: &Path) -> Result<Option<MediaAssetInfo>> {
    Ok(pick_live_scene_file_dialog(media_dir)?.map(|(_, info)| info))
}

pub fn pick_live_scene_file_dialog(media_dir: &Path) -> Result<Option<(String, MediaAssetInfo)>> {
    #[cfg(windows)]
    {
        let script = concat!(
            "Add-Type -AssemblyName System.Windows.Forms; ",
            "$d = New-Object System.Windows.Forms.OpenFileDialog; ",
            "$d.Title = 'Выберите фон или видео для Контур GX'; ",
            "$d.Filter = 'Видео и изображения|*.mp4;*.webm;*.png;*.jpg;*.jpeg;*.webp;*.gif|Все файлы|*.*'; ",
            "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Write-Output $d.FileName }"
        );
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", script])
            .output()
            .context("Не удалось открыть диалог выбора файла")?;
        if !output.status.success() {
            bail!("Диалог выбора файла завершился с ошибкой");
        }
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if chosen.is_empty() {
            return Ok(None);
        }
        let chosen_path = Path::new(&chosen);
        let name = scene_display_name_from_path(chosen_path);
        let info = import_media_file(chosen_path, media_dir)?;
        Ok(Some((name, info)))
    }

    #[cfg(not(windows))]
    {
        let _ = media_dir;
        Ok(None)
    }
}

fn mime_for_ext(filename: &str) -> &'static str {
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        _ => "application/octet-stream",
    }
}

pub fn serve_media_response(
    filename: &str,
    range_header: Option<&str>,
    media_dir: &Path,
) -> Response<Cow<'static, [u8]>> {
    if !is_safe_single_filename(filename) {
        return Response::builder()
            .status(400)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Cow::Borrowed(&b"Bad media filename"[..]))
            .unwrap_or_else(|_| Response::new(Cow::Borrowed(b"")));
    }

    let path = media_dir.join(filename.trim());
    let Ok(bytes) = fs::read(&path) else {
        return Response::builder()
            .status(404)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Cow::Borrowed(&b"Not found"[..]))
            .unwrap_or_else(|_| Response::new(Cow::Borrowed(b"")));
    };

    let mime = mime_for_ext(filename);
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
                            .body(Cow::Borrowed(&[][..]))
                            .unwrap_or_else(|_| Response::new(Cow::Borrowed(b"")));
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
                        let slice = bytes[start..=end].to_vec();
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
                            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
                            .body(Cow::Owned(slice))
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
        .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .body(Cow::Owned(bytes))
        .unwrap_or_else(|_| Response::new(Cow::Borrowed(&b""[..])))
}

pub fn export_theme_file(name: &str, cfg: &ThemeConfig, dest_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("Не удалось создать папку экспорта {}", dest_dir.display()))?;
    let clean_name = if name.trim().is_empty() {
        "custom"
    } else {
        name.trim()
    };
    let slug: String = clean_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let slug = slug.trim_matches('_');
    let slug = if slug.is_empty() { "theme" } else { slug };
    let path = dest_dir.join(format!("kontur_theme_{slug}_{}.gxtheme.json", unix_ts()));
    let payload = ExportedThemeFile {
        name: clean_name.to_string(),
        theme: cfg.clone(),
    };
    let raw = serde_json::to_string_pretty(&payload)?;
    fs::write(&path, raw)
        .with_context(|| format!("Не удалось сохранить файл темы {}", path.display()))?;
    Ok(path)
}

pub fn import_theme_file(path: &Path) -> Result<(String, ThemeConfig)> {
    if !path.is_file() {
        bail!("Файл темы не найден: {}", path.display());
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Не удалось прочитать файл темы {}", path.display()))?;
    if let Ok(wrapped) = serde_json::from_str::<ExportedThemeFile>(&raw) {
        return Ok((wrapped.name, wrapped.theme));
    }
    let cfg: ThemeConfig = serde_json::from_str(&raw)
        .map_err(|e| anyhow!("Некорректный формат файла .gxtheme.json: {e}"))?;
    let fallback_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Импорт")
        .to_string();
    Ok((fallback_name, cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_theme_config_backward_compat() {
        let old_json = r##"{"mode":"solid","accent":"#00e5ff","glow":"#6e40ff","bg":"#0b0d13","radius":12}"##;
        let parsed: ThemeConfig = serde_json::from_str(old_json).expect("old JSON parses cleanly");
        assert_eq!(parsed.mode, "solid");
        assert_eq!(parsed.accent, "#00e5ff");
        assert_eq!(parsed.radius, 12);
        assert_eq!(parsed.bg_fit, "cover");
        assert_eq!(parsed.tab_style, "cards");
        assert_eq!(parsed.density, "normal");
        assert_eq!(parsed.font_family, "system");
        assert_eq!(parsed.chrome_opacity, 86);
        assert!(!parsed.apply_bg_to_chrome);
    }

    #[test]
    fn test_media_import_and_range_response() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("kontur_gx_theme_media_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp)?;

        let src = tmp.join("clip.mp4");
        fs::write(&src, b"0123456789ABCDEF")?;

        let media_dir = tmp.join("media");
        let info = import_media_file(&src, &media_dir)?;
        assert_eq!(info.kind, "video");
        assert!(info.filename.ends_with(".mp4"));
        assert!(info.media_url.contains(&info.filename));

        let bad_resp = serve_media_response("../secret.txt", None, &media_dir);
        assert_eq!(bad_resp.status(), 400);

        let full_resp = serve_media_response(&info.filename, None, &media_dir);
        assert_eq!(full_resp.status(), 200);
        assert_eq!(full_resp.body().as_ref(), b"0123456789ABCDEF");

        let range_resp = serve_media_response(&info.filename, Some("bytes=2-5"), &media_dir);
        assert_eq!(range_resp.status(), 206);
        assert_eq!(range_resp.body().as_ref(), b"2345");
        assert_eq!(
            range_resp
                .headers()
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()),
            Some("bytes 2-5/16")
        );

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn test_theme_export_import() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("kontur_gx_theme_exp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp)?;

        let cfg = ThemeConfig {
            mode: "particles".to_string(),
            tab_style: "pills".to_string(),
            radius: 14,
            apply_bg_to_chrome: true,
            ..Default::default()
        };

        let exported = export_theme_file("Cyber Neon", &cfg, &tmp)?;
        assert!(exported.is_file());
        let (name, loaded) = import_theme_file(&exported)?;
        assert_eq!(name, "Cyber Neon");
        assert_eq!(loaded, cfg);

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn test_scene_display_name_from_path() {
        assert_eq!(
            scene_display_name_from_path(Path::new("C:\\Videos\\my_cool_neon_city.mp4")),
            "my cool neon city"
        );
        assert_eq!(
            scene_display_name_from_path(Path::new("анимация_космос_очень_длинное_название.webm")),
            "анимация космос очень дл"
        );
        assert_eq!(scene_display_name_from_path(Path::new("_.mp4")), "Ролик");
    }
}
