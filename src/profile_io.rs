#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::vault_storage::{
    BookmarkEntry, BrowserStorage, DomainNoteRecord, SiteRule, TabCollectionRecord,
    ThemePresetRecord, UserScriptEntry, WorkspaceRecord,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileBackupBundle {
    pub version: u32,
    pub exported_at: i64,
    #[serde(default)]
    pub bookmarks: Vec<BookmarkEntry>,
    #[serde(default)]
    pub site_rules: Vec<SiteRule>,
    #[serde(default)]
    pub domain_notes: Vec<DomainNoteRecord>,
    #[serde(default)]
    pub user_scripts: Vec<UserScriptEntry>,
    #[serde(default)]
    pub theme_presets: Vec<ThemePresetRecord>,
    #[serde(default)]
    pub tab_collections: Vec<TabCollectionRecord>,
    #[serde(default)]
    pub workspaces: Vec<WorkspaceRecord>,
    #[serde(default)]
    pub settings: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileImportSummary {
    pub bookmarks: usize,
    pub site_rules: usize,
    pub notes: usize,
    pub scripts: usize,
    pub presets: usize,
    pub collections: usize,
    pub workspaces: usize,
    pub settings: usize,
}

pub fn export_profile_bundle(storage: &BrowserStorage, dest_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("Не удалось создать папку {}", dest_dir.display()))?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let bundle = ProfileBackupBundle {
        version: 1,
        exported_at: ts,
        bookmarks: storage.list_bookmarks().unwrap_or_default(),
        site_rules: storage.list_all_site_rules().unwrap_or_default(),
        domain_notes: storage.list_all_domain_notes().unwrap_or_default(),
        user_scripts: storage.list_user_scripts().unwrap_or_default(),
        theme_presets: storage.list_theme_presets().unwrap_or_default(),
        tab_collections: storage.list_tab_collections().unwrap_or_default(),
        workspaces: storage.list_workspaces().unwrap_or_default(),
        settings: storage.list_all_settings().unwrap_or_default(),
    };

    let out_path = dest_dir.join(format!("kontur_profile_{ts}.gxprofile.json"));
    let json = serde_json::to_string_pretty(&bundle)?;
    fs::write(&out_path, json)
        .with_context(|| format!("Не удалось сохранить профиль в {}", out_path.display()))?;
    Ok(out_path)
}

pub fn import_profile_bundle(storage: &BrowserStorage, path: &Path) -> Result<ProfileImportSummary> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Не удалось прочитать файл профиля {}", path.display()))?;
    let bundle: ProfileBackupBundle =
        serde_json::from_str(&raw).context("Некорректный формат файла .gxprofile.json")?;

    let mut summary = ProfileImportSummary {
        bookmarks: 0,
        site_rules: 0,
        notes: 0,
        scripts: 0,
        presets: 0,
        collections: 0,
        workspaces: 0,
        settings: 0,
    };

    for ws in &bundle.workspaces {
        if storage.create_workspace(&ws.id, &ws.name, &ws.icon).is_ok() {
            summary.workspaces += 1;
        }
    }
    for b in &bundle.bookmarks {
        if storage
            .add_bookmark(&b.url, &b.title, &b.folder, b.read_later)
            .is_ok()
        {
            summary.bookmarks += 1;
        }
    }
    for r in &bundle.site_rules {
        if storage.upsert_site_rule(r).is_ok() {
            summary.site_rules += 1;
        }
    }
    for n in &bundle.domain_notes {
        if storage.upsert_domain_note(&n.host, &n.note).is_ok() {
            summary.notes += 1;
        }
    }
    let existing_scripts = storage.list_user_scripts().unwrap_or_default();
    for s in &bundle.user_scripts {
        let already = existing_scripts
            .iter()
            .any(|ex| ex.name == s.name && ex.match_pattern == s.match_pattern);
        if !already
            && storage
                .add_user_script(&s.name, &s.match_pattern, &s.code)
                .is_ok()
        {
            summary.scripts += 1;
        }
    }
    for p in &bundle.theme_presets {
        if storage.save_theme_preset(&p.name, &p.config_json).is_ok() {
            summary.presets += 1;
        }
    }
    let existing_cols = storage.list_tab_collections().unwrap_or_default();
    for c in &bundle.tab_collections {
        let already = existing_cols.iter().any(|ex| ex.name == c.name);
        if !already && storage.save_tab_collection(&c.name, &c.tabs_json).is_ok() {
            summary.collections += 1;
        }
    }
    for (k, v) in &bundle.settings {
        if storage.set_setting(k, v).is_ok() {
            summary.settings += 1;
        }
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_profile_export_and_import_roundtrip() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("kontur_gx_prof_io_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp)?;

        let src = BrowserStorage::open(&tmp.join("src.sqlite"))?;
        src.add_bookmark("https://habr.com", "Хабр", "IT", false)?;
        src.upsert_domain_note("habr.com", "Хорошие статьи")?;
        src.create_workspace("studio", "Студия", "code")?;
        src.save_theme_preset("Ночная", r#"{"mode":"aurora"}"#)?;
        src.save_tab_collection("Вечер", r#"[{"title":"Хабр","url":"https://habr.com"}]"#)?;
        src.set_setting("search_engine", "google")?;

        let exported = export_profile_bundle(&src, &tmp)?;
        assert!(exported.is_file());

        let dst = BrowserStorage::open(&tmp.join("dst.sqlite"))?;
        let summary = import_profile_bundle(&dst, &exported)?;
        assert_eq!(summary.bookmarks, 1);
        assert_eq!(summary.notes, 1);
        assert_eq!(summary.presets, 1);
        assert_eq!(summary.collections, 1);
        assert_eq!(dst.get_domain_note("habr.com")?, "Хорошие статьи");
        assert_eq!(dst.get_setting("search_engine")?, Some("google".to_string()));
        assert!(dst.list_workspaces()?.iter().any(|w| w.id == "studio"));

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }
}
