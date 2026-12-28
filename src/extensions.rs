#![forbid(unsafe_code)]

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_EXTENSION_BYTES: usize = 40 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StoreSource {
    ChromeWebStore,
    EdgeAddons,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogExtension {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub source: StoreSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledExtension {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub enabled: bool,
    pub options_page: Option<String>,
    pub popup_page: Option<String>,
    pub dir_path: String,
    pub permissions: Vec<String>,
    pub host_permissions: Vec<String>,
}

pub fn builtin_store_catalog() -> Vec<CatalogExtension> {
    vec![
        CatalogExtension {
            id: "eimadpbcbfnmbkopoojfekhnkhdbieeh".to_string(),
            name: "Dark Reader".to_string(),
            description: "Тёмная тема для любого сайта с настройкой яркости и контраста".to_string(),
            category: "Внешний вид".to_string(),
            source: StoreSource::ChromeWebStore,
        },
        CatalogExtension {
            id: "gebbhagfogifgggkldgodflihgfeippi".to_string(),
            name: "Return YouTube Dislike".to_string(),
            description: "Возвращает отображение счётчика дизлайков под видео на YouTube".to_string(),
            category: "Видео".to_string(),
            source: StoreSource::ChromeWebStore,
        },
        CatalogExtension {
            id: "mnjggcdmjocbbbhaepdhchncahnbgone".to_string(),
            name: "SponsorBlock для YouTube".to_string(),
            description: "Пропускает рекламные интеграции, заставки и напоминания в роликах".to_string(),
            category: "Видео".to_string(),
            source: StoreSource::ChromeWebStore,
        },
        CatalogExtension {
            id: "ddkjiahejlhfcafbddmgiahcphecmpfh".to_string(),
            name: "uBlock Origin Lite".to_string(),
            description: "Лёгкий и быстрый блокировщик рекламы на движке MV3 Declarative Net Request".to_string(),
            category: "Приватность".to_string(),
            source: StoreSource::ChromeWebStore,
        },
        CatalogExtension {
            id: "clngdbkpkpeebahjckkjfobafhncgmne".to_string(),
            name: "Stylus".to_string(),
            description: "Пользовательские CSS-темы и стилизация любых веб-сайтов".to_string(),
            category: "Кастомизация".to_string(),
            source: StoreSource::ChromeWebStore,
        },
        CatalogExtension {
            id: "nffaoalbilbmmfgbnbgppjihopabppdk".to_string(),
            name: "Video Speed Controller".to_string(),
            description: "Ускорение и управление любым HTML5-видео с клавиатуры".to_string(),
            category: "Видео".to_string(),
            source: StoreSource::ChromeWebStore,
        },
    ]
}

fn is_chromium_ext_id(s: &str) -> bool {
    s.len() == 32 && s.chars().all(|c| matches!(c, 'a'..='p'))
}

pub fn parse_store_extension_input(input: &str) -> Option<(StoreSource, String)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();
    if is_chromium_ext_id(&lower) {
        return Some((StoreSource::ChromeWebStore, lower));
    }

    let source = if lower.contains("microsoftedge.microsoft.com/addons") {
        Some(StoreSource::EdgeAddons)
    } else if lower.contains("chromewebstore.google.com")
        || lower.contains("chrome.google.com/webstore")
    {
        Some(StoreSource::ChromeWebStore)
    } else {
        None
    }?;

    let clean_path = trimmed
        .split(['?', '#'])
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches('/');

    for seg in clean_path.split('/').rev() {
        let seg_lower = seg.to_ascii_lowercase();
        if is_chromium_ext_id(&seg_lower) {
            return Some((source, seg_lower));
        }
    }

    None
}

pub fn crx_to_zip_bytes(data: &[u8]) -> Result<&[u8]> {
    if data.starts_with(b"PK\x03\x04") {
        return Ok(data);
    }
    if data.len() < 12 || &data[0..4] != b"Cr24" {
        bail!("Файл не является валидным пакетом CRX или ZIP");
    }

    let version = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let offset = match version {
        3 => {
            let hdr_len = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
            12usize
                .checked_add(hdr_len)
                .ok_or_else(|| anyhow!("Переполнение заголовка CRX3"))?
        }
        2 => {
            if data.len() < 16 {
                bail!("Повреждённый заголовок CRX2");
            }
            let pk_len = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
            let sig_len = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;
            16usize
                .checked_add(pk_len)
                .and_then(|v| v.checked_add(sig_len))
                .ok_or_else(|| anyhow!("Переполнение заголовка CRX2"))?
        }
        other => bail!("Неподдерживаемая версия CRX: {other}"),
    };

    if offset >= data.len() {
        bail!("Пустой ZIP-поток внутри CRX");
    }
    let slice = &data[offset..];
    if !slice.starts_with(b"PK") {
        bail!("После заголовка CRX не обнаружена сигнатура ZIP");
    }
    Ok(slice)
}

pub fn ensure_extension_dirs(ext_root: &Path) -> Result<(PathBuf, PathBuf, PathBuf)> {
    let unpacked = ext_root.join("unpacked");
    let disabled = ext_root.join("disabled");
    let tmp = ext_root.join("tmp");
    fs::create_dir_all(&unpacked)?;
    fs::create_dir_all(&disabled)?;
    fs::create_dir_all(&tmp)?;
    Ok((unpacked, disabled, tmp))
}

fn is_safe_ext_folder_name(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 64
        && !trimmed.contains("..")
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.contains(':')
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn resolve_locale_message(dir: &Path, raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(inner) = trimmed
        .strip_prefix("__MSG_")
        .and_then(|s| s.strip_suffix("__"))
    else {
        return trimmed.to_string();
    };

    for loc in ["ru", "en", "en_US", "en_GB"] {
        let p = dir.join("_locales").join(loc).join("messages.json");
        if let Ok(content) = fs::read_to_string(&p) {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) {
                if let Some(msg) = json
                    .get(inner)
                    .and_then(|v| v.get("message"))
                    .and_then(|m| m.as_str())
                {
                    if !msg.trim().is_empty() {
                        return msg.trim().to_string();
                    }
                }
            }
        }
    }

    trimmed.to_string()
}

fn read_manifest_info(dir: &Path, id: &str, enabled: bool) -> Option<InstalledExtension> {
    let manifest_path = dir.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path).ok()?;
    let json: serde_json::Value = serde_json::from_str(&raw).ok()?;

    let raw_name = json.get("name").and_then(|v| v.as_str()).unwrap_or(id);
    let resolved_name = resolve_locale_message(dir, raw_name);
    let name = if resolved_name.starts_with("__MSG_") || resolved_name.is_empty() {
        id.to_string()
    } else {
        resolved_name
    };

    let version = json
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("1.0")
        .to_string();
    let raw_desc = json
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let resolved_desc = resolve_locale_message(dir, raw_desc);
    let description = if resolved_desc.starts_with("__MSG_") {
        String::new()
    } else {
        resolved_desc
    };

    let options_page = json
        .get("options_ui")
        .and_then(|v| v.get("page"))
        .and_then(|v| v.as_str())
        .or_else(|| json.get("options_page").and_then(|v| v.as_str()))
        .map(|s| s.to_string());

    let popup_page = json
        .get("action")
        .and_then(|v| v.get("default_popup"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            json.get("browser_action")
                .and_then(|v| v.get("default_popup"))
                .and_then(|v| v.as_str())
        })
        .map(|s| s.to_string());

    let read_string_list = |key: &str| -> Vec<String> {
        json.get(key)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    let permissions = read_string_list("permissions");
    let host_permissions = read_string_list("host_permissions");

    Some(InstalledExtension {
        id: id.to_string(),
        name,
        version,
        description,
        enabled,
        options_page,
        popup_page,
        dir_path: dir.to_string_lossy().to_string(),
        permissions,
        host_permissions,
    })
}

pub fn list_installed_extensions(ext_root: &Path) -> Vec<InstalledExtension> {
    let Ok((unpacked, disabled, _)) = ensure_extension_dirs(ext_root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (dir, enabled) in [(unpacked, true), (disabled, false)] {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let id = entry.file_name().to_string_lossy().to_string();
                    if let Some(info) = read_manifest_info(&path, &id, enabled) {
                        out.push(info);
                    }
                }
            }
        }
    }
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if ty.is_file() {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

fn extract_zip_bytes_to_dir(zip_bytes: &[u8], tmp_root: &Path, dest_dir: &Path) -> Result<()> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let stage_zip = tmp_root.join(format!("ext_{ts}.zip"));
    let stage_dir = tmp_root.join(format!("ext_dir_{ts}"));
    let _ = fs::remove_file(&stage_zip);
    let _ = fs::remove_dir_all(&stage_dir);
    fs::write(&stage_zip, zip_bytes)?;

    #[cfg(windows)]
    {
        let zip_ps = stage_zip.to_string_lossy().replace('\'', "''");
        let out_ps = stage_dir.to_string_lossy().replace('\'', "''");
        let script = format!(
            "Add-Type -AssemblyName System.IO.Compression.FileSystem; \
             [System.IO.Compression.ZipFile]::ExtractToDirectory('{zip_ps}', '{out_ps}');"
        );
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .output()
            .context("Не удалось запустить распаковку ZIP-архива расширения")?;
        let _ = fs::remove_file(&stage_zip);
        if !output.status.success() {
            let _ = fs::remove_dir_all(&stage_dir);
            let err_txt = String::from_utf8_lossy(&output.stderr);
            bail!("Ошибка распаковки расширения: {}", err_txt.trim());
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (zip_bytes, tmp_root, dest_dir);
        let _ = fs::remove_file(&stage_zip);
        bail!("Распаковка ZIP поддерживается только на Windows");
    }

    let root_candidate = if stage_dir.join("manifest.json").is_file() {
        stage_dir.clone()
    } else {
        let mut subdirs: Vec<PathBuf> = fs::read_dir(&stage_dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        if subdirs.len() == 1 && subdirs[0].join("manifest.json").is_file() {
            subdirs.remove(0)
        } else {
            let _ = fs::remove_dir_all(&stage_dir);
            bail!("В архиве расширения не найден manifest.json");
        }
    };

    let _ = fs::remove_dir_all(dest_dir);
    copy_dir_recursive(&root_candidate, dest_dir)?;
    let _ = fs::remove_dir_all(&stage_dir);
    Ok(())
}

pub fn install_from_store_id(
    ext_root: &Path,
    source: StoreSource,
    id: &str,
) -> Result<InstalledExtension> {
    let clean_id = id.trim().to_ascii_lowercase();
    if !is_chromium_ext_id(&clean_id) {
        bail!("Некорректный ID расширения Chromium (ожидается 32 символа a-p)");
    }

    let url = match source {
        StoreSource::ChromeWebStore => format!(
            "https://clients2.google.com/service/update2/crx?response=redirect&prodversion=131.0.0.0&acceptformat=crx2,crx3&x=id%3D{clean_id}%26uc"
        ),
        StoreSource::EdgeAddons => format!(
            "https://edge.microsoft.com/extensionwebstorebase/v1/crx?response=redirect&prod=chromiumcrx&prodchannel=&x=id%3D{clean_id}%26installsource%3Dondemand%26uc"
        ),
    };

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(Duration::from_secs(30))
        .redirects(5)
        .build();

    let resp = agent
        .get(&url)
        .set(
            "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        )
        .call()
        .with_context(|| format!("Не удалось скачать пакет расширения {clean_id}"))?;

    let mut raw = Vec::new();
    resp.into_reader()
        .take((MAX_EXTENSION_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_EXTENSION_BYTES {
        bail!("Пакет расширения превышает лимит 40 МБ");
    }

    let zip_bytes = crx_to_zip_bytes(&raw)?;
    let (unpacked, disabled, tmp) = ensure_extension_dirs(ext_root)?;
    let _ = fs::remove_dir_all(disabled.join(&clean_id));
    let dest = unpacked.join(&clean_id);
    extract_zip_bytes_to_dir(zip_bytes, &tmp, &dest)?;

    read_manifest_info(&dest, &clean_id, true)
        .ok_or_else(|| anyhow!("Установленное расширение не содержит валидный manifest.json"))
}

pub fn install_from_local_path(ext_root: &Path, src_path: &Path) -> Result<InstalledExtension> {
    let (unpacked, disabled, tmp) = ensure_extension_dirs(ext_root)?;
    let stem = src_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("local_ext");
    let slug: String = stem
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
    let mut id = if slug.is_empty() {
        format!(
            "local_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        )
    } else {
        slug.chars().take(48).collect()
    };
    if !is_safe_ext_folder_name(&id) {
        id = "local_ext".to_string();
    }

    let _ = fs::remove_dir_all(disabled.join(&id));
    let dest = unpacked.join(&id);

    if src_path.is_dir() {
        if !src_path.join("manifest.json").is_file() {
            bail!("В выбранной папке отсутствует manifest.json");
        }
        let _ = fs::remove_dir_all(&dest);
        copy_dir_recursive(src_path, &dest)?;
    } else if src_path.is_file() {
        let raw = fs::read(src_path)
            .with_context(|| format!("Не удалось прочитать {}", src_path.display()))?;
        if raw.len() > MAX_EXTENSION_BYTES {
            bail!("Пакет расширения превышает лимит 40 МБ");
        }
        let zip_bytes = crx_to_zip_bytes(&raw)?;
        extract_zip_bytes_to_dir(zip_bytes, &tmp, &dest)?;
    } else {
        bail!("Путь не найден: {}", src_path.display());
    }

    read_manifest_info(&dest, &id, true)
        .ok_or_else(|| anyhow!("Не удалось прочитать manifest.json после установки"))
}

pub fn set_extension_enabled(ext_root: &Path, id: &str, enabled: bool) -> Result<()> {
    if !is_safe_ext_folder_name(id) {
        bail!("Недопустимый идентификатор расширения");
    }
    let (unpacked, disabled, _) = ensure_extension_dirs(ext_root)?;
    let (src_root, dst_root) = if enabled {
        (disabled, unpacked)
    } else {
        (unpacked, disabled)
    };
    let src = src_root.join(id.trim());
    let dst = dst_root.join(id.trim());
    if !src.is_dir() {
        if dst.is_dir() {
            return Ok(());
        }
        bail!("Расширение '{id}' не найдено");
    }
    let _ = fs::remove_dir_all(&dst);
    fs::rename(&src, &dst).or_else(|_| {
        copy_dir_recursive(&src, &dst)?;
        fs::remove_dir_all(&src)?;
        Ok(())
    })
}

pub fn delete_extension(ext_root: &Path, id: &str) -> Result<()> {
    if !is_safe_ext_folder_name(id) {
        bail!("Недопустимый идентификатор расширения");
    }
    let (unpacked, disabled, _) = ensure_extension_dirs(ext_root)?;
    let _ = fs::remove_dir_all(unpacked.join(id.trim()));
    let _ = fs::remove_dir_all(disabled.join(id.trim()));
    Ok(())
}

fn normalize_win_path_key(raw: &str) -> String {
    raw.trim()
        .replace('\\', "/")
        .trim_start_matches("//?/")
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

pub fn resolve_runtime_extension_id(profile_dir: &Path, ext: &InstalledExtension) -> Option<String> {
    let target_dir = normalize_win_path_key(&ext.dir_path);
    let id_suffix = format!("/{}", ext.id.to_ascii_lowercase());

    for rel in ["EBWebView/Default/Preferences", "EBWebView/Default/Secure Preferences"] {
        let pref_path = profile_dir.join(rel);
        let Ok(raw) = fs::read_to_string(&pref_path) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        let Some(settings) = json
            .get("extensions")
            .and_then(|e| e.get("settings"))
            .and_then(|s| s.as_object())
        else {
            continue;
        };
        for (runtime_id, entry) in settings {
            let rid = runtime_id.to_ascii_lowercase();
            if !is_chromium_ext_id(&rid) {
                continue;
            }
            if let Some(p) = entry.get("path").and_then(|v| v.as_str()) {
                let norm = normalize_win_path_key(p);
                if (!target_dir.is_empty() && norm == target_dir) || norm.ends_with(&id_suffix) {
                    return Some(rid);
                }
            }
        }
    }

    let fallback = ext.id.to_ascii_lowercase();
    if is_chromium_ext_id(&fallback) {
        Some(fallback)
    } else {
        None
    }
}

pub fn pick_extension_file_dialog() -> Result<Option<PathBuf>> {
    #[cfg(windows)]
    {
        let script = concat!(
            "Add-Type -AssemblyName System.Windows.Forms; ",
            "$d = New-Object System.Windows.Forms.OpenFileDialog; ",
            "$d.Title = 'Выберите пакет расширения (.crx или .zip)'; ",
            "$d.Filter = 'Расширения Chrome/Edge|*.crx;*.zip|Все файлы|*.*'; ",
            "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Write-Output $d.FileName }"
        );
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", script])
            .output()
            .context("Не удалось открыть диалог выбора расширения")?;
        if !output.status.success() {
            bail!("Диалог выбора файла завершился с ошибкой");
        }
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(chosen)))
        }
    }

    #[cfg(not(windows))]
    {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_store_extension_input() {
        assert_eq!(
            parse_store_extension_input("eimadpbcbfnmbkopoojfekhnkhdbieeh"),
            Some((
                StoreSource::ChromeWebStore,
                "eimadpbcbfnmbkopoojfekhnkhdbieeh".to_string()
            ))
        );
        assert_eq!(
            parse_store_extension_input(
                "https://chromewebstore.google.com/detail/dark-reader/eimadpbcbfnmbkopoojfekhnkhdbieeh?hl=ru"
            ),
            Some((
                StoreSource::ChromeWebStore,
                "eimadpbcbfnmbkopoojfekhnkhdbieeh".to_string()
            ))
        );
        assert_eq!(
            parse_store_extension_input(
                "https://microsoftedge.microsoft.com/addons/detail/dark-reader/nifkafgclggjkhghbfdbkofkacclobbo"
            ),
            Some((
                StoreSource::EdgeAddons,
                "nifkafgclggjkhghbfdbkofkacclobbo".to_string()
            ))
        );
        assert_eq!(parse_store_extension_input("https://ya.ru"), None);
    }

    #[test]
    fn test_crx3_and_crx2_to_zip_bytes() -> Result<()> {
        let mut crx3 = Vec::new();
        crx3.extend_from_slice(b"Cr24");
        crx3.extend_from_slice(&3u32.to_le_bytes());
        crx3.extend_from_slice(&4u32.to_le_bytes());
        crx3.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        crx3.extend_from_slice(b"PK\x03\x04ZIPDATA");
        let zip3 = crx_to_zip_bytes(&crx3)?;
        assert_eq!(zip3, b"PK\x03\x04ZIPDATA");

        let mut crx2 = Vec::new();
        crx2.extend_from_slice(b"Cr24");
        crx2.extend_from_slice(&2u32.to_le_bytes());
        crx2.extend_from_slice(&2u32.to_le_bytes());
        crx2.extend_from_slice(&3u32.to_le_bytes());
        crx2.extend_from_slice(&[1, 2, 3, 4, 5]);
        crx2.extend_from_slice(b"PK\x03\x04ZIP2");
        let zip2 = crx_to_zip_bytes(&crx2)?;
        assert_eq!(zip2, b"PK\x03\x04ZIP2");

        assert!(crx_to_zip_bytes(b"NOTCRX").is_err());
        Ok(())
    }

    #[test]
    fn test_extensions_list_toggle_delete() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("kontur_gx_ext_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let ext_root = tmp.join("extensions");
        let (unpacked, _, _) = ensure_extension_dirs(&ext_root)?;

        let ext_dir = unpacked.join("sample_ext");
        fs::create_dir_all(&ext_dir)?;
        fs::write(
            ext_dir.join("manifest.json"),
            r#"{"manifest_version":3,"name":"Sample Ext","version":"1.2.3","description":"Demo"}"#,
        )?;

        let list1 = list_installed_extensions(&ext_root);
        assert_eq!(list1.len(), 1);
        assert!(list1[0].enabled);
        assert_eq!(list1[0].name, "Sample Ext");

        set_extension_enabled(&ext_root, "sample_ext", false)?;
        let list2 = list_installed_extensions(&ext_root);
        assert_eq!(list2.len(), 1);
        assert!(!list2[0].enabled);

        set_extension_enabled(&ext_root, "sample_ext", true)?;
        assert!(list_installed_extensions(&ext_root)[0].enabled);

        delete_extension(&ext_root, "sample_ext")?;
        assert!(list_installed_extensions(&ext_root).is_empty());

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn test_manifest_permissions_parsed() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("kontur_gx_ext_perm_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp)?;
        fs::write(
            tmp.join("manifest.json"),
            r#"{"manifest_version":3,"name":"Perm Ext","version":"1.0","permissions":["storage","tabs","  "],"host_permissions":["https://example.com/*","<all_urls>"],"optional_permissions":["bookmarks"]}"#,
        )?;
        let info = read_manifest_info(&tmp, "perm_ext", true).expect("manifest parsed");
        assert_eq!(info.permissions, vec!["storage".to_string(), "tabs".to_string()]);
        assert_eq!(
            info.host_permissions,
            vec!["https://example.com/*".to_string(), "<all_urls>".to_string()]
        );
        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn test_resolve_runtime_extension_id() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("kontur_gx_rt_ext_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let pref_dir = tmp.join("EBWebView/Default");
        fs::create_dir_all(&pref_dir)?;

        let ext = InstalledExtension {
            id: "local_dark".to_string(),
            name: "Local Dark".to_string(),
            version: "1.0".to_string(),
            description: String::new(),
            enabled: true,
            options_page: Some("options.html".to_string()),
            popup_page: Some("popup.html".to_string()),
            dir_path: r"C:\Kontur\data\extensions\unpacked\local_dark".to_string(),
            permissions: Vec::new(),
            host_permissions: Vec::new(),
        };

        assert_eq!(resolve_runtime_extension_id(&tmp, &ext), None);

        fs::write(
            pref_dir.join("Preferences"),
            r#"{"extensions":{"settings":{"abcdefghijklmnopabcdefghijklmnop":{"path":"c:\\kontur\\data\\extensions\\unpacked\\local_dark"}}}}"#,
        )?;
        assert_eq!(
            resolve_runtime_extension_id(&tmp, &ext).as_deref(),
            Some("abcdefghijklmnopabcdefghijklmnop")
        );

        let store_ext = InstalledExtension {
            id: "eimadpbcbfnmbkopoojfekhnkhdbieeh".to_string(),
            name: "Dark Reader".to_string(),
            version: "4.9".to_string(),
            description: String::new(),
            enabled: true,
            options_page: None,
            popup_page: Some("popup.html".to_string()),
            dir_path: r"C:\Other\dir".to_string(),
            permissions: Vec::new(),
            host_permissions: Vec::new(),
        };
        assert_eq!(
            resolve_runtime_extension_id(&tmp, &store_ext).as_deref(),
            Some("eimadpbcbfnmbkopoojfekhnkhdbieeh")
        );

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }
}
