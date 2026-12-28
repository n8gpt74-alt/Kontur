#![forbid(unsafe_code)]

use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{rand_core::RngCore, Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

const VAULT_MAGIC: &[u8; 8] = b"KGXVAULT";
const VAULT_AAD: &[u8] = b"kontur-gx-vault-v1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const AUTO_LOCK_SECS: u64 = 300; // 5 минут
const AUTO_LOCK_MIN_SECS: u64 = 60;
const AUTO_LOCK_MAX_SECS: u64 = 86_400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: i64,
    pub url: String,
    pub title: String,
    pub visited_at: i64,
    pub visit_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedTabRecord {
    pub workspace_id: String,
    pub url: String,
    pub title: String,
    pub position: i64,
    pub is_pinned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteRule {
    pub host: String,
    pub force_dark: Option<bool>,
    pub shield_enabled: Option<bool>,
    pub muted: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BookmarkEntry {
    pub id: i64,
    pub url: String,
    pub title: String,
    pub folder: String,
    pub read_later: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserScriptEntry {
    pub id: i64,
    pub name: String,
    pub match_pattern: String,
    pub code: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredDownloadRecord {
    pub id: i64,
    pub filename: String,
    pub url: String,
    pub path: String,
    pub status: String,
    pub sha256: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThemePresetRecord {
    pub id: i64,
    pub name: String,
    pub config_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceRecord {
    pub id: String,
    pub name: String,
    pub icon: String,
    pub position: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TabCollectionRecord {
    pub id: i64,
    pub name: String,
    pub tabs_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DomainNoteRecord {
    pub host: String,
    pub note: String,
}

pub struct BrowserStorage {
    conn: Connection,
}

impl BrowserStorage {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Не удалось создать каталог БД {}", parent.display()))?;
        }

        let conn = Connection::open(db_path)
            .with_context(|| format!("Не удалось открыть SQLite {}", db_path.display()))?;

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -16000;
            PRAGMA mmap_size = 67108864;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                visited_at INTEGER NOT NULL,
                visit_count INTEGER NOT NULL DEFAULT 1
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS history_fts USING fts5(
                title,
                url,
                content='history',
                content_rowid='id'
            );

            CREATE TRIGGER IF NOT EXISTS history_ai AFTER INSERT ON history BEGIN
                INSERT INTO history_fts(rowid, title, url) VALUES (new.id, new.title, new.url);
            END;

            CREATE TRIGGER IF NOT EXISTS history_ad AFTER DELETE ON history BEGIN
                INSERT INTO history_fts(history_fts, rowid, title, url)
                VALUES ('delete', old.id, old.title, old.url);
            END;

            CREATE TRIGGER IF NOT EXISTS history_au AFTER UPDATE ON history BEGIN
                INSERT INTO history_fts(history_fts, rowid, title, url)
                VALUES ('delete', old.id, old.title, old.url);
                INSERT INTO history_fts(rowid, title, url) VALUES (new.id, new.title, new.url);
            END;

            CREATE TABLE IF NOT EXISTS saved_tabs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                workspace_id TEXT NOT NULL,
                url TEXT NOT NULL,
                title TEXT NOT NULL,
                position INTEGER NOT NULL,
                is_pinned INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS per_site_rules (
                host TEXT PRIMARY KEY,
                force_dark INTEGER,
                shield_enabled INTEGER,
                muted INTEGER,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS bookmarks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                folder TEXT NOT NULL DEFAULT 'Общие',
                read_later INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS domain_notes (
                host TEXT PRIMARY KEY,
                note TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS user_scripts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                match_pattern TEXT NOT NULL,
                code TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS downloads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                url TEXT NOT NULL,
                path TEXT NOT NULL,
                status TEXT NOT NULL,
                sha256 TEXT,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS theme_presets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                config_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS workspaces (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                icon TEXT NOT NULL DEFAULT 'briefcase',
                position INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tab_collections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                tabs_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            ",
        )
        .context("Ошибка инициализации схемы SQLite")?;

        let storage = Self { conn };
        storage.seed_default_user_scripts()?;
        storage.seed_default_workspaces()?;
        Ok(storage)
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM app_settings WHERE key = ?1")?;
        let mut rows = stmt.query(params![key])?;
        if let Some(row) = rows.next()? {
            let val: String = row.get(0)?;
            Ok(Some(val))
        } else {
            Ok(None)
        }
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO app_settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn record_visit(&self, url: &str, title: &str) -> Result<()> {
        let now = unix_timestamp();
        let clean_title = if title.trim().is_empty() { url } else { title.trim() };
        self.conn.execute(
            "
            INSERT INTO history (url, title, visited_at, visit_count)
            VALUES (?1, ?2, ?3, 1)
            ON CONFLICT(url) DO UPDATE SET
                title = excluded.title,
                visited_at = excluded.visited_at,
                visit_count = history.visit_count + 1
            ",
            params![url, clean_title, now],
        )?;
        Ok(())
    }

    pub fn search_history(&self, query: &str, limit: usize) -> Result<Vec<HistoryEntry>> {
        let trimmed = query.trim();
        let cap = limit.clamp(1, 100) as i64;
        if trimmed.is_empty() {
            let mut stmt = self.conn.prepare(
                "SELECT id, url, title, visited_at, visit_count
                 FROM history
                 ORDER BY visited_at DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![cap], |row| {
                Ok(HistoryEntry {
                    id: row.get(0)?,
                    url: row.get(1)?,
                    title: row.get(2)?,
                    visited_at: row.get(3)?,
                    visit_count: row.get(4)?,
                })
            })?;
            let mut res = Vec::new();
            for item in rows {
                res.push(item?);
            }
            return Ok(res);
        }

        let safe_fts: String = trimmed
            .split_whitespace()
            .map(|w| {
                let cleaned: String = w
                    .chars()
                    .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
                    .collect();
                if cleaned.is_empty() {
                    String::new()
                } else {
                    format!("\"{cleaned}\"*")
                }
            })
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");

        if safe_fts.is_empty() {
            return Ok(Vec::new());
        }

        let mut stmt = self.conn.prepare(
            "SELECT h.id, h.url, h.title, h.visited_at, h.visit_count
             FROM history_fts f
             JOIN history h ON h.id = f.rowid
             WHERE history_fts MATCH ?1
             ORDER BY bm25(history_fts), h.visited_at DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![safe_fts, cap], |row| {
            Ok(HistoryEntry {
                id: row.get(0)?,
                url: row.get(1)?,
                title: row.get(2)?,
                visited_at: row.get(3)?,
                visit_count: row.get(4)?,
            })
        })?;
        let mut res = Vec::new();
        for item in rows {
            res.push(item?);
        }
        Ok(res)
    }

    pub fn save_tabs(&mut self, workspace_id: &str, tabs: &[SavedTabRecord]) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM saved_tabs WHERE workspace_id = ?1",
            params![workspace_id],
        )?;
        for tab in tabs {
            tx.execute(
                "INSERT INTO saved_tabs (workspace_id, url, title, position, is_pinned)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    tab.workspace_id,
                    tab.url,
                    tab.title,
                    tab.position,
                    if tab.is_pinned { 1_i64 } else { 0_i64 }
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_tabs(&self, workspace_id: &str) -> Result<Vec<SavedTabRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT workspace_id, url, title, position, is_pinned
             FROM saved_tabs
             WHERE workspace_id = ?1
             ORDER BY position ASC",
        )?;
        let rows = stmt.query_map(params![workspace_id], |row| {
            let pinned: i64 = row.get(4)?;
            Ok(SavedTabRecord {
                workspace_id: row.get(0)?,
                url: row.get(1)?,
                title: row.get(2)?,
                position: row.get(3)?,
                is_pinned: pinned != 0,
            })
        })?;
        let mut res = Vec::new();
        for item in rows {
            res.push(item?);
        }
        Ok(res)
    }

    pub fn upsert_site_rule(&self, rule: &SiteRule) -> Result<()> {
        let now = unix_timestamp();
        self.conn.execute(
            "INSERT INTO per_site_rules (host, force_dark, shield_enabled, muted, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(host) DO UPDATE SET
                force_dark = COALESCE(excluded.force_dark, per_site_rules.force_dark),
                shield_enabled = COALESCE(excluded.shield_enabled, per_site_rules.shield_enabled),
                muted = COALESCE(excluded.muted, per_site_rules.muted),
                updated_at = excluded.updated_at",
            params![
                rule.host.to_ascii_lowercase(),
                rule.force_dark.map(|b| if b { 1_i64 } else { 0_i64 }),
                rule.shield_enabled.map(|b| if b { 1_i64 } else { 0_i64 }),
                rule.muted.map(|b| if b { 1_i64 } else { 0_i64 }),
                now
            ],
        )?;
        Ok(())
    }

    pub fn get_site_rule(&self, host: &str) -> Result<Option<SiteRule>> {
        let mut stmt = self.conn.prepare(
            "SELECT host, force_dark, shield_enabled, muted FROM per_site_rules WHERE host = ?1",
        )?;
        let mut rows = stmt.query(params![host.to_ascii_lowercase()])?;
        if let Some(row) = rows.next()? {
            let fd: Option<i64> = row.get(1)?;
            let sh: Option<i64> = row.get(2)?;
            let mu: Option<i64> = row.get(3)?;
            return Ok(Some(SiteRule {
                host: row.get(0)?,
                force_dark: fd.map(|v| v != 0),
                shield_enabled: sh.map(|v| v != 0),
                muted: mu.map(|v| v != 0),
            }));
        }
        Ok(None)
    }

    pub fn list_shield_disabled_hosts(&self) -> Result<std::collections::HashSet<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT host FROM per_site_rules WHERE shield_enabled = 0")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut set = std::collections::HashSet::new();
        for r in rows {
            set.insert(r?.to_ascii_lowercase());
        }
        Ok(set)
    }

    pub fn add_bookmark(
        &self,
        url: &str,
        title: &str,
        folder: &str,
        read_later: bool,
    ) -> Result<()> {
        let now = unix_timestamp();
        let clean_title = if title.trim().is_empty() {
            url
        } else {
            title.trim()
        };
        let clean_folder = if folder.trim().is_empty() {
            "Общие"
        } else {
            folder.trim()
        };
        self.conn.execute(
            "INSERT INTO bookmarks (url, title, folder, read_later, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(url) DO UPDATE SET
                title = excluded.title,
                folder = excluded.folder,
                read_later = excluded.read_later",
            params![
                url.trim(),
                clean_title,
                clean_folder,
                if read_later { 1_i64 } else { 0_i64 },
                now
            ],
        )?;
        Ok(())
    }

    pub fn remove_bookmark(&self, url: &str) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM bookmarks WHERE url = ?1", params![url.trim()])?;
        Ok(changed > 0)
    }

    pub fn is_bookmarked(&self, url: &str) -> bool {
        self.conn
            .query_row(
                "SELECT 1 FROM bookmarks WHERE url = ?1 LIMIT 1",
                params![url.trim()],
                |_| Ok(1_i64),
            )
            .is_ok()
    }

    pub fn list_bookmarks(&self) -> Result<Vec<BookmarkEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, url, title, folder, read_later, created_at
             FROM bookmarks
             ORDER BY read_later DESC, created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let rl: i64 = row.get(4)?;
            Ok(BookmarkEntry {
                id: row.get(0)?,
                url: row.get(1)?,
                title: row.get(2)?,
                folder: row.get(3)?,
                read_later: rl != 0,
                created_at: row.get(5)?,
            })
        })?;
        let mut res = Vec::new();
        for item in rows {
            res.push(item?);
        }
        Ok(res)
    }

    pub fn import_chromium_bookmarks(&self, json_str: &str) -> Result<usize> {
        let val: serde_json::Value =
            serde_json::from_str(json_str).context("Некорректный JSON файла Bookmarks")?;
        let mut collected = Vec::new();
        if let Some(roots) = val.get("roots").and_then(|r| r.as_object()) {
            for (root_name, node) in roots {
                collect_chromium_nodes(node, root_name, &mut collected);
            }
        }
        let mut count = 0_usize;
        for (url, title, folder) in collected {
            if self.add_bookmark(&url, &title, &folder, false).is_ok() {
                count += 1;
            }
        }
        Ok(count)
    }

    fn seed_default_user_scripts(&self) -> Result<()> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM user_scripts", [], |r| r.get(0))?;
        if count > 0 {
            return Ok(());
        }
        let defaults = [
            (
                "Скрытие cookie-баннеров",
                "*",
                r#"setTimeout(function(){document.querySelectorAll('[id*="cookie" i],[class*="cookie" i]').forEach(function(e){if(e.offsetHeight<260 && getComputedStyle(e).position==='fixed'){e.style.display='none';}});},1200);"#,
                1i64,
            ),
            (
                "Плавная прокрутка (Smooth Scroll)",
                "*",
                "try{document.documentElement.style.scrollBehavior='smooth';}catch(e){}",
                1i64,
            ),
            (
                "Мягкое затемнение изображений",
                "*",
                "try{var s=document.createElement('style');s.textContent='img{filter:brightness(0.9);}';document.head.appendChild(s);}catch(e){}",
                0i64,
            ),
        ];
        for (name, pat, code, en) in defaults {
            self.conn.execute(
                "INSERT INTO user_scripts (name, match_pattern, code, enabled) VALUES (?1, ?2, ?3, ?4)",
                params![name, pat, code, en],
            )?;
        }
        Ok(())
    }

    pub fn list_user_scripts(&self) -> Result<Vec<UserScriptEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, match_pattern, code, enabled FROM user_scripts ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(UserScriptEntry {
                id: row.get(0)?,
                name: row.get(1)?,
                match_pattern: row.get(2)?,
                code: row.get(3)?,
                enabled: row.get::<_, i64>(4)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn add_user_script(&self, name: &str, match_pattern: &str, code: &str) -> Result<()> {
        let n = name.trim();
        let pat = if match_pattern.trim().is_empty() { "*" } else { match_pattern.trim() };
        let c = code.trim();
        if n.is_empty() || c.is_empty() {
            bail!("Название и JS-код скрипта не могут быть пустыми");
        }
        self.conn.execute(
            "INSERT INTO user_scripts (name, match_pattern, code, enabled) VALUES (?1, ?2, ?3, 1)",
            params![n, pat, c],
        )?;
        Ok(())
    }

    pub fn toggle_user_script(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE user_scripts SET enabled = CASE WHEN enabled = 0 THEN 1 ELSE 0 END WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn delete_user_script(&self, id: i64) -> Result<()> {
        self.conn.execute("DELETE FROM user_scripts WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn enabled_scripts_bundle(&self, host: Option<&str>) -> String {
        let scripts = self.list_user_scripts().unwrap_or_default();
        let mut bundle = String::new();
        for s in scripts {
            if !s.enabled {
                continue;
            }
            let pat = s.match_pattern.trim();
            let matched = pat == "*"
                || host
                    .map(|h| h.to_ascii_lowercase().contains(&pat.to_ascii_lowercase()))
                    .unwrap_or(false);
            if matched {
                bundle.push_str("(function(){try{");
                bundle.push_str(&s.code);
                bundle.push_str("}catch(e){}})();
");
            }
        }
        bundle
    }

    pub fn clear_browser_data(
        &self,
        clear_history: bool,
        clear_bookmarks: bool,
        clear_notes: bool,
        clear_rules: bool,
    ) -> Result<()> {
        if clear_history {
            self.conn.execute("DELETE FROM history", [])?;
        }
        if clear_bookmarks {
            self.conn.execute("DELETE FROM bookmarks", [])?;
        }
        if clear_notes {
            self.conn.execute("DELETE FROM domain_notes", [])?;
        }
        if clear_rules {
            self.conn.execute("DELETE FROM per_site_rules", [])?;
        }
        Ok(())
    }

    pub fn add_download(
        &self,
        filename: &str,
        url: &str,
        path: &str,
        status: &str,
        sha256: Option<&str>,
    ) -> Result<()> {
        let now = unix_timestamp();
        self.conn.execute(
            "INSERT INTO downloads (filename, url, path, status, sha256, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![filename, url, path, status, sha256, now],
        )?;
        Ok(())
    }

    pub fn update_download_status(&self, url: &str, path: &str, status: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE downloads SET status = ?1 WHERE path = ?2 OR url = ?3",
            params![status, path, url],
        )?;
        Ok(())
    }

    pub fn update_download_sha256(&self, path: &str, sha256: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE downloads SET sha256 = ?1 WHERE path = ?2",
            params![sha256, path],
        )?;
        Ok(())
    }

    pub fn list_downloads(&self, limit: usize) -> Result<Vec<StoredDownloadRecord>> {
        let cap = limit.clamp(1, 200) as i64;
        let mut stmt = self.conn.prepare(
            "SELECT id, filename, url, path, status, sha256, created_at
             FROM downloads
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![cap], |row| {
            Ok(StoredDownloadRecord {
                id: row.get(0)?,
                filename: row.get(1)?,
                url: row.get(2)?,
                path: row.get(3)?,
                status: row.get(4)?,
                sha256: row.get(5)?,
                created_at: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_download_by_path(&self, path: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM downloads WHERE path = ?1", params![path])?;
        Ok(())
    }

    pub fn clear_downloads(&self) -> Result<()> {
        self.conn.execute("DELETE FROM downloads", [])?;
        Ok(())
    }

    pub fn save_theme_preset(&self, name: &str, config_json: &str) -> Result<()> {
        let clean = name.trim();
        if clean.is_empty() {
            bail!("Введите название пресета темы");
        }
        let now = unix_timestamp();
        self.conn.execute(
            "INSERT INTO theme_presets (name, config_json, created_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(name) DO UPDATE SET
                config_json = excluded.config_json,
                created_at = excluded.created_at",
            params![clean, config_json, now],
        )?;
        Ok(())
    }

    pub fn list_theme_presets(&self) -> Result<Vec<ThemePresetRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, config_json, created_at FROM theme_presets ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ThemePresetRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                config_json: row.get(2)?,
                created_at: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_theme_preset(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM theme_presets WHERE id = ?1", params![id])?;
        Ok(())
    }

    fn seed_default_workspaces(&self) -> Result<()> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM workspaces", [], |r| r.get(0))?;
        if count > 0 {
            return Ok(());
        }
        let defaults = [
            ("work", "Работа", "briefcase", 0i64),
            ("personal", "Личное", "home", 1i64),
            ("gaming", "Игры", "gamepad", 2i64),
        ];
        for (id, name, icon, pos) in defaults {
            self.conn.execute(
                "INSERT INTO workspaces (id, name, icon, position) VALUES (?1, ?2, ?3, ?4)",
                params![id, name, icon, pos],
            )?;
        }
        Ok(())
    }

    pub fn list_workspaces(&self) -> Result<Vec<WorkspaceRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, icon, position FROM workspaces ORDER BY position ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(WorkspaceRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                icon: row.get(2)?,
                position: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn create_workspace(&self, id: &str, name: &str, icon: &str) -> Result<WorkspaceRecord> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            bail!("Введите название рабочего пространства");
        }
        let clean_id: String = id
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(40)
            .collect();
        if clean_id.is_empty() {
            bail!("Некорректный ID рабочего пространства");
        }
        let clean_icon = if matches!(
            icon.trim(),
            "briefcase" | "home" | "gamepad" | "star" | "code" | "globe"
        ) {
            icon.trim().to_string()
        } else {
            "star".to_string()
        };
        let next_pos: i64 = self
            .conn
            .query_row("SELECT COALESCE(MAX(position), -1) + 1 FROM workspaces", [], |r| {
                r.get(0)
            })?;
        self.conn.execute(
            "INSERT INTO workspaces (id, name, icon, position) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET name = excluded.name, icon = excluded.icon",
            params![clean_id, clean_name, clean_icon, next_pos],
        )?;
        Ok(WorkspaceRecord {
            id: clean_id,
            name: clean_name.to_string(),
            icon: clean_icon,
            position: next_pos,
        })
    }

    pub fn rename_workspace(&self, id: &str, name: &str) -> Result<()> {
        let clean = name.trim();
        if clean.is_empty() {
            bail!("Название не может быть пустым");
        }
        self.conn.execute(
            "UPDATE workspaces SET name = ?1 WHERE id = ?2",
            params![clean, id.trim()],
        )?;
        Ok(())
    }

    pub fn delete_workspace(&self, id: &str) -> Result<()> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM workspaces", [], |r| r.get(0))?;
        if count <= 1 {
            bail!("Нельзя удалить единственное рабочее пространство");
        }
        self.conn
            .execute("DELETE FROM workspaces WHERE id = ?1", params![id.trim()])?;
        self.conn.execute(
            "DELETE FROM saved_tabs WHERE workspace_id = ?1",
            params![id.trim()],
        )?;
        Ok(())
    }

    pub fn save_tab_collection(&self, name: &str, tabs_json: &str) -> Result<()> {
        let clean = name.trim();
        if clean.is_empty() {
            bail!("Введите название коллекции");
        }
        let now = unix_timestamp();
        self.conn.execute(
            "INSERT INTO tab_collections (name, tabs_json, created_at) VALUES (?1, ?2, ?3)",
            params![clean, tabs_json, now],
        )?;
        Ok(())
    }

    pub fn list_tab_collections(&self) -> Result<Vec<TabCollectionRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, tabs_json, created_at FROM tab_collections ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TabCollectionRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                tabs_json: row.get(2)?,
                created_at: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_tab_collection(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM tab_collections WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn list_all_site_rules(&self) -> Result<Vec<SiteRule>> {
        let mut stmt = self
            .conn
            .prepare("SELECT host, force_dark, shield_enabled, muted FROM per_site_rules ORDER BY host ASC")?;
        let rows = stmt.query_map([], |row| {
            let fd: Option<i64> = row.get(1)?;
            let sh: Option<i64> = row.get(2)?;
            let mu: Option<i64> = row.get(3)?;
            Ok(SiteRule {
                host: row.get(0)?,
                force_dark: fd.map(|v| v != 0),
                shield_enabled: sh.map(|v| v != 0),
                muted: mu.map(|v| v != 0),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_all_domain_notes(&self) -> Result<Vec<DomainNoteRecord>> {
        let mut stmt = self
            .conn
            .prepare("SELECT host, note FROM domain_notes ORDER BY host ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok(DomainNoteRecord {
                host: row.get(0)?,
                note: row.get(1)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_all_settings(&self) -> Result<std::collections::HashMap<String, String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT key, value FROM app_settings ORDER BY key ASC")?;
        let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
        let mut map = std::collections::HashMap::new();
        for r in rows {
            let (k, v) = r?;
            map.insert(k, v);
        }
        Ok(map)
    }

    pub fn auto_import_browser_bookmarks(&self, custom_path: Option<&str>) -> Result<(usize, Vec<String>)> {
        let mut candidates: Vec<(String, PathBuf)> = Vec::new();
        if let Some(cp) = custom_path.map(str::trim).filter(|s| !s.is_empty()) {
            candidates.push(("Файл пользователя".to_string(), PathBuf::from(cp)));
        } else {
            for (label, profile_dir) in known_chromium_profile_dirs() {
                candidates.push((label, profile_dir.join("Bookmarks")));
            }
        }

        let mut total = 0_usize;
        let mut sources = Vec::new();
        for (label, path) in candidates {
            if path.is_file() {
                if let Ok(content) = fs::read_to_string(&path) {
                    if let Ok(n) = self.import_chromium_bookmarks(&content) {
                        total += n;
                        sources.push(format!("{label}: {n}"));
                    }
                }
            }
        }
        Ok((total, sources))
    }

    pub fn auto_import_browser_history(&self) -> Result<(usize, Vec<String>)> {
        let mut total = 0_usize;
        let mut sources = Vec::new();
        let pid = std::process::id();

        for (idx, (label, profile_dir)) in known_chromium_profile_dirs().into_iter().enumerate() {
            let hist_path = profile_dir.join("History");
            if !hist_path.is_file() {
                continue;
            }
            let tmp_copy = std::env::temp_dir().join(format!("kgx_hist_import_{pid}_{idx}.sqlite"));
            if fs::copy(&hist_path, &tmp_copy).is_err() {
                continue;
            }
            let imported = (|| -> Result<usize> {
                let conn = Connection::open_with_flags(
                    &tmp_copy,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                let mut stmt = conn.prepare(
                    "SELECT url, title FROM urls WHERE url LIKE 'http%' ORDER BY last_visit_time DESC LIMIT 400",
                )?;
                let rows = stmt.query_map([], |row| {
                    let u: String = row.get(0)?;
                    let t: String = row.get(1)?;
                    Ok((u, t))
                })?;
                let mut count = 0_usize;
                for item in rows.flatten() {
                    let (url, title) = item;
                    if (url.starts_with("http://") || url.starts_with("https://"))
                        && self.record_visit(&url, &title).is_ok()
                    {
                        count += 1;
                    }
                }
                Ok(count)
            })();
            let _ = fs::remove_file(&tmp_copy);
            if let Ok(n) = imported {
                if n > 0 {
                    total += n;
                    sources.push(format!("{label}: {n}"));
                }
            }
        }

        Ok((total, sources))
    }

    pub fn get_domain_note(&self, host: &str) -> Result<String> {
        let mut stmt = self
            .conn
            .prepare("SELECT note FROM domain_notes WHERE host = ?1")?;
        let mut rows = stmt.query(params![host.to_ascii_lowercase()])?;
        if let Some(row) = rows.next()? {
            return Ok(row.get(0)?);
        }
        Ok(String::new())
    }

    pub fn upsert_domain_note(&self, host: &str, note: &str) -> Result<()> {
        let now = unix_timestamp();
        self.conn.execute(
            "INSERT INTO domain_notes (host, note, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(host) DO UPDATE SET
                note = excluded.note,
                updated_at = excluded.updated_at",
            params![host.to_ascii_lowercase(), note, now],
        )?;
        Ok(())
    }
}

fn known_chromium_profile_dirs() -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        let base = PathBuf::from(local_app_data);
        out.push((
            "Google Chrome".to_string(),
            base.join("Google/Chrome/User Data/Default"),
        ));
        out.push((
            "Microsoft Edge".to_string(),
            base.join("Microsoft/Edge/User Data/Default"),
        ));
        out.push((
            "Яндекс Браузер".to_string(),
            base.join("Yandex/YandexBrowser/User Data/Default"),
        ));
        out.push((
            "Brave".to_string(),
            base.join("BraveSoftware/Brave-Browser/User Data/Default"),
        ));
    }
    if let Some(app_data) = std::env::var_os("APPDATA") {
        let base = PathBuf::from(app_data);
        out.push((
            "Opera".to_string(),
            base.join("Opera Software/Opera Stable"),
        ));
        out.push((
            "Opera GX".to_string(),
            base.join("Opera Software/Opera GX Stable"),
        ));
    }
    out
}

fn collect_chromium_nodes(
    node: &serde_json::Value,
    folder: &str,
    out: &mut Vec<(String, String, String)>,
) {
    let node_type = node.get("type").and_then(|v| v.as_str()).unwrap_or("");
    if node_type == "url" {
        if let Some(url) = node.get("url").and_then(|v| v.as_str()) {
            let title = node
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(url)
                .to_string();
            if url.starts_with("http://") || url.starts_with("https://") {
                out.push((url.to_string(), title, folder.to_string()));
            }
        }
        return;
    }

    let next_folder = node
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(folder);

    if let Some(children) = node.get("children").and_then(|v| v.as_array()) {
        for child in children {
            collect_chromium_nodes(child, next_folder, out);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultEntry {
    pub id: String,
    pub title: String,
    pub origin: String,
    pub username: String,
    pub password: String,
    pub totp_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicVaultEntry {
    pub id: String,
    pub title: String,
    pub origin: String,
    pub username: String,
    pub has_totp: bool,
    pub totp_code: Option<String>,
    pub totp_remaining: u64,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct VaultPayload {
    entries: Vec<VaultEntry>,
}

pub struct CryptoVault {
    vault_path: PathBuf,
    master_key: Option<[u8; KEY_LEN]>,
    salt: [u8; SALT_LEN],
    entries: Vec<VaultEntry>,
    last_activity: Instant,
    auto_lock_secs: u64,
}

fn normalize_auto_lock_secs(secs: u64) -> u64 {
    if secs == 0 || (AUTO_LOCK_MIN_SECS..=AUTO_LOCK_MAX_SECS).contains(&secs) {
        secs
    } else {
        AUTO_LOCK_SECS
    }
}

impl CryptoVault {
    pub fn new(vault_path: PathBuf) -> Self {
        Self {
            vault_path,
            master_key: None,
            salt: [0u8; SALT_LEN],
            entries: Vec::new(),
            last_activity: Instant::now(),
            auto_lock_secs: AUTO_LOCK_SECS,
        }
    }

    pub fn set_auto_lock_secs(&mut self, secs: u64) -> u64 {
        self.auto_lock_secs = normalize_auto_lock_secs(secs);
        self.auto_lock_secs
    }

    pub fn auto_lock_secs(&self) -> u64 {
        self.auto_lock_secs
    }

    pub fn exists(&self) -> bool {
        self.vault_path.exists()
    }

    pub fn is_unlocked(&self) -> bool {
        self.master_key.is_some()
    }

    pub fn lock(&mut self) {
        if let Some(mut key) = self.master_key.take() {
            key.zeroize();
        }
        for entry in &mut self.entries {
            entry.zeroize();
        }
        self.entries.clear();
        self.salt.zeroize();
    }

    pub fn check_auto_lock(&mut self) -> bool {
        if self.auto_lock_secs == 0 {
            return false;
        }
        if self.is_unlocked()
            && self.last_activity.elapsed() >= Duration::from_secs(self.auto_lock_secs)
        {
            self.lock();
            return true;
        }
        false
    }

    pub fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    pub fn remaining_lock_secs(&self) -> u64 {
        if !self.is_unlocked() || self.auto_lock_secs == 0 {
            return 0;
        }
        self.auto_lock_secs
            .saturating_sub(self.last_activity.elapsed().as_secs())
    }

    pub fn create_or_unlock(&mut self, master_password: &str) -> Result<()> {
        if master_password.chars().count() < 6 {
            bail!("Мастер-пароль должен содержать минимум 6 символов");
        }

        if !self.vault_path.exists() {
            let mut salt = [0u8; SALT_LEN];
            OsRng.fill_bytes(&mut salt);
            let key = derive_key_argon2id(master_password, &salt)?;
            self.salt = salt;
            self.master_key = Some(key);
            self.entries = Vec::new();
            self.touch();
            self.save_atomic()?;
            return Ok(());
        }

        let raw = fs::read(&self.vault_path)
            .with_context(|| format!("Не удалось прочитать файл сейфа {}", self.vault_path.display()))?;
        if raw.len() < VAULT_MAGIC.len() + SALT_LEN + NONCE_LEN + 16 {
            bail!("Файл криптосейфа повреждён или имеет неверный размер");
        }
        if &raw[..VAULT_MAGIC.len()] != VAULT_MAGIC {
            bail!("Неверная сигнатура файла криптосейфа");
        }

        let salt_start = VAULT_MAGIC.len();
        let nonce_start = salt_start + SALT_LEN;
        let cipher_start = nonce_start + NONCE_LEN;

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&raw[salt_start..nonce_start]);
        let mut key = derive_key_argon2id(master_password, &salt)?;

        let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
        let nonce = XNonce::from_slice(&raw[nonce_start..cipher_start]);
        let mut plaintext = match cipher.decrypt(
            nonce,
            Payload {
                msg: &raw[cipher_start..],
                aad: VAULT_AAD,
            },
        ) {
            Ok(pt) => pt,
            Err(_) => {
                key.zeroize();
                bail!("Неверный мастер-пароль или повреждённые данные сейфа");
            }
        };

        let mut payload: VaultPayload = serde_json::from_slice(&plaintext)
            .context("Не удалось декодировать содержимое криптосейфа")?;
        plaintext.zeroize();

        self.salt = salt;
        self.master_key = Some(key);
        self.entries = std::mem::take(&mut payload.entries);
        self.touch();
        Ok(())
    }

    pub fn add_entry(
        &mut self,
        title: String,
        origin_or_url: String,
        username: String,
        password: String,
        totp_input: Option<String>,
    ) -> Result<PublicVaultEntry> {
        if !self.is_unlocked() {
            bail!("Криптосейф заблокирован");
        }
        self.touch();

        let normalized_origin = normalize_origin(&origin_or_url)?;
        let id = format!("gx_{}_{}", unix_timestamp(), self.entries.len() + 1);
        let totp_secret = totp_input
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let entry = VaultEntry {
            id: id.clone(),
            title: title.trim().to_string(),
            origin: normalized_origin,
            username: username.trim().to_string(),
            password,
            totp_secret,
        };

        let public = to_public_entry(&entry);
        self.entries.push(entry);
        self.save_atomic()?;
        Ok(public)
    }

    pub fn delete_entry(&mut self, id: &str) -> Result<bool> {
        if !self.is_unlocked() {
            bail!("Криптосейф заблокирован");
        }
        self.touch();
        let before = self.entries.len();
        let mut kept = Vec::with_capacity(before);
        for mut item in self.entries.drain(..) {
            if item.id == id {
                item.zeroize();
            } else {
                kept.push(item);
            }
        }
        self.entries = kept;
        let removed = self.entries.len() != before;
        if removed {
            self.save_atomic()?;
        }
        Ok(removed)
    }

    pub fn export_encrypted_backup(&self, dest_dir: &Path) -> Result<PathBuf> {
        if !self.vault_path.exists() {
            bail!("Файл криптосейфа ещё не создан");
        }
        fs::create_dir_all(dest_dir)
            .with_context(|| format!("Не удалось создать каталог {}", dest_dir.display()))?;
        let dest_path = dest_dir.join(format!("kontur_gx_backup_{}.vault", unix_timestamp()));
        fs::copy(&self.vault_path, &dest_path).with_context(|| {
            format!(
                "Не удалось скопировать резервную копию в {}",
                dest_path.display()
            )
        })?;
        Ok(dest_path)
    }

    pub fn import_encrypted_backup(&mut self, backup_path: &Path) -> Result<()> {
        if !backup_path.is_file() {
            bail!("Файл резервной копии не найден: {}", backup_path.display());
        }
        let raw = fs::read(backup_path).with_context(|| {
            format!("Не удалось прочитать файл {}", backup_path.display())
        })?;
        if raw.len() < VAULT_MAGIC.len() + SALT_LEN + NONCE_LEN + 16
            || &raw[..VAULT_MAGIC.len()] != VAULT_MAGIC
        {
            bail!("Выбранный файл не является валидным криптосейфом Контур GX");
        }

        self.lock();

        if let Some(parent) = self.vault_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if self.vault_path.exists() {
            let pre_bak = self.vault_path.with_extension("vault.pre_import.bak");
            let _ = fs::copy(&self.vault_path, &pre_bak);
        }

        let tmp_path = self.vault_path.with_extension("vault.import.tmp");
        {
            let mut f = File::create(&tmp_path)
                .with_context(|| format!("Не удалось создать {}", tmp_path.display()))?;
            f.write_all(&raw)?;
            f.sync_all()?;
        }

        let mut last_err = None;
        for attempt in 0..3 {
            match fs::rename(&tmp_path, &self.vault_path) {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 2 {
                        std::thread::sleep(Duration::from_millis(40));
                    }
                }
            }
        }
        if let Some(e) = last_err {
            return Err(e)
                .with_context(|| format!("Не удалось заменить {}", self.vault_path.display()));
        }
        Ok(())
    }

    pub fn list_public_entries(&mut self) -> Result<Vec<PublicVaultEntry>> {
        if !self.is_unlocked() {
            bail!("Криптосейф заблокирован");
        }
        self.touch();
        Ok(self.entries.iter().map(to_public_entry).collect())
    }

    pub fn list_public_entries_passive(&self) -> Vec<PublicVaultEntry> {
        if !self.is_unlocked() {
            return Vec::new();
        }
        self.entries.iter().map(to_public_entry).collect()
    }

    pub fn update_entry(
        &mut self,
        id: &str,
        title: String,
        origin_or_url: String,
        username: String,
        password: String,
        totp_input: Option<String>,
    ) -> Result<PublicVaultEntry> {
        if !self.is_unlocked() {
            bail!("Криптосейф заблокирован");
        }
        self.touch();

        let normalized_origin = normalize_origin(&origin_or_url)?;
        let totp_secret = totp_input
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let idx = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| anyhow!("Запись не найдена в сейфе"))?;

        let old_password = self.entries[idx].password.clone();
        let next_password = if password.is_empty() {
            old_password
        } else {
            password
        };

        self.entries[idx].title = title.trim().to_string();
        self.entries[idx].origin = normalized_origin;
        self.entries[idx].username = username.trim().to_string();
        self.entries[idx].password.zeroize();
        self.entries[idx].password = next_password;
        if let Some(mut old_totp) = self.entries[idx].totp_secret.take() {
            old_totp.zeroize();
        }
        self.entries[idx].totp_secret = totp_secret;

        let public = to_public_entry(&self.entries[idx]);
        self.save_atomic()?;
        Ok(public)
    }

    pub fn get_password_for_copy(&mut self, id: &str) -> Result<String> {
        if !self.is_unlocked() {
            bail!("Криптосейф заблокирован");
        }
        self.touch();
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| anyhow!("Запись не найдена"))?;
        Ok(entry.password.clone())
    }

    pub fn count_matching_origin(&self, current_tab_url: &str) -> usize {
        if !self.is_unlocked()
            || current_tab_url.starts_with("kontur://")
            || current_tab_url == "about:blank"
        {
            return 0;
        }
        let Ok(tab_origin) = normalize_origin(current_tab_url) else {
            return 0;
        };
        self.entries
            .iter()
            .filter(|e| e.origin == tab_origin)
            .count()
    }

    pub fn autofill_first_for_url(
        &mut self,
        current_tab_url: &str,
    ) -> Result<(String, Option<String>, String)> {
        if !self.is_unlocked() {
            bail!("Криптосейф заблокирован");
        }
        self.touch();

        let tab_origin = normalize_origin(current_tab_url)?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.origin == tab_origin)
            .ok_or_else(|| anyhow!("Нет сохранённых паролей для {tab_origin}"))?;

        let js = build_autofill_js(&entry.username, &entry.password)?;
        let totp_opt = entry
            .totp_secret
            .as_deref()
            .and_then(|sec| generate_totp_now(sec).ok())
            .map(|(code, _)| code);

        Ok((js, totp_opt, entry.title.clone()))
    }

    pub fn autofill_entry_to_tab(&mut self, entry_id: &str, current_tab_url: &str) -> Result<String> {
        if !self.is_unlocked() {
            bail!("Криптосейф заблокирован");
        }
        self.touch();

        let tab_origin = normalize_origin(current_tab_url)?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == entry_id)
            .ok_or_else(|| anyhow!("Запись не найдена в сейфе"))?;

        if entry.origin != tab_origin {
            bail!(
                "Защита от фишинга: origin вкладки ({tab_origin}) не совпадает с origin записи ({})",
                entry.origin
            );
        }

        build_autofill_js(&entry.username, &entry.password)
    }

    pub fn import_passwords_csv(&mut self, csv_text: &str) -> Result<(usize, usize)> {
        if !self.is_unlocked() {
            bail!("Криптосейф заблокирован");
        }
        self.touch();

        let rows = parse_browser_passwords_csv(csv_text)?;
        let mut added = 0_usize;
        let mut skipped = 0_usize;

        for row in rows {
            if row.password.is_empty() || row.url.trim().is_empty() {
                skipped += 1;
                continue;
            }
            let Ok(normalized_origin) = normalize_origin(&row.url) else {
                skipped += 1;
                continue;
            };
            let clean_user = row.username.trim().to_string();
            let duplicate = self.entries.iter().any(|existing| {
                existing.origin == normalized_origin
                    && existing.username.eq_ignore_ascii_case(&clean_user)
            });
            if duplicate {
                skipped += 1;
                continue;
            }
            let clean_title = if row.title.trim().is_empty() {
                Url::parse(&normalized_origin)
                    .ok()
                    .and_then(|u| u.host_str().map(|s| s.to_string()))
                    .unwrap_or_else(|| normalized_origin.clone())
            } else {
                row.title.trim().to_string()
            };
            let id = format!("gx_csv_{}_{}", unix_timestamp(), self.entries.len() + 1);
            self.entries.push(VaultEntry {
                id,
                title: clean_title,
                origin: normalized_origin,
                username: clean_user,
                password: row.password,
                totp_secret: None,
            });
            added += 1;
        }

        if added > 0 {
            self.save_atomic()?;
        }
        Ok((added, skipped))
    }

    fn save_atomic(&self) -> Result<()> {
        let key = self
            .master_key
            .as_ref()
            .ok_or_else(|| anyhow!("Криптосейф не разблокирован"))?;

        if let Some(parent) = self.vault_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let payload = VaultPayload {
            entries: self.entries.clone(),
        };
        let mut plaintext = serde_json::to_vec(&payload)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(key));

        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &plaintext,
                    aad: VAULT_AAD,
                },
            )
            .map_err(|_| anyhow!("Ошибка шифрования криптосейфа"))?;
        plaintext.zeroize();

        let tmp_path = self.vault_path.with_extension("vault.tmp");
        {
            let mut f = File::create(&tmp_path)
                .with_context(|| format!("Не удалось создать {}", tmp_path.display()))?;
            f.write_all(VAULT_MAGIC)?;
            f.write_all(&self.salt)?;
            f.write_all(&nonce_bytes)?;
            f.write_all(&ciphertext)?;
            f.sync_all()?;
        }

        if self.vault_path.exists() {
            let bak_path = self.vault_path.with_extension("vault.bak");
            let _ = fs::copy(&self.vault_path, &bak_path);
        }

        let mut last_err = None;
        for attempt in 0..3 {
            match fs::rename(&tmp_path, &self.vault_path) {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 2 {
                        std::thread::sleep(Duration::from_millis(40));
                    }
                }
            }
        }
        if let Some(e) = last_err {
            return Err(e)
                .with_context(|| format!("Не удалось заменить {}", self.vault_path.display()));
        }
        Ok(())
    }
}

impl Drop for CryptoVault {
    fn drop(&mut self) {
        self.lock();
    }
}

fn build_autofill_js(username: &str, password: &str) -> Result<String> {
    let user_json = serde_json::to_string(username)?;
    let pass_json = serde_json::to_string(password)?;

    Ok(format!(
        r#"(function(){{
  var u = {user_json};
  var p = {pass_json};
  var passInputs = document.querySelectorAll('input[type="password"]');
  if (!passInputs.length) return;
  var pEl = passInputs[0];
  var form = pEl.form || document;
  var userEl = form.querySelector('input[type="email"], input[type="text"], input[name*="user" i], input[name*="login" i], input[name*="mail" i]');
  function setVal(el, val) {{
    if (!el) return;
    var setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
    setter.call(el, val);
    el.dispatchEvent(new Event('input', {{ bubbles: true }}));
    el.dispatchEvent(new Event('change', {{ bubbles: true }}));
  }}
  setVal(userEl, u);
  setVal(pEl, p);
}})();"#
    ))
}

fn derive_key_argon2id(password: &str, salt: &[u8; SALT_LEN]) -> Result<[u8; KEY_LEN]> {
    // 64 MB (65536 KiB), 3 итерации, parallelism = 1
    let params = Params::new(65_536, 3, 1, Some(KEY_LEN))
        .map_err(|e| anyhow!("Неверные параметры Argon2id: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow!("Ошибка Argon2id KDF: {e}"))?;
    Ok(key)
}

pub fn normalize_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = Url::parse(&with_scheme).context("Некорректный URL для origin")?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("В URL отсутствует домен"))?
        .to_ascii_lowercase();
    let scheme = parsed.scheme().to_ascii_lowercase();
    match parsed.port() {
        Some(p) => Ok(format!("{scheme}://{host}:{p}")),
        None => Ok(format!("{scheme}://{host}")),
    }
}

pub fn generate_password(length: usize, include_symbols: bool) -> Result<String> {
    let len = length.clamp(8, 64);
    let charset: &[u8] = if include_symbols {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+[]{}"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    };

    let n = charset.len();
    let max_valid = (256 / n) * n; // Rejection sampling для устранения modulo-bias
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 32];

    while out.len() < len {
        OsRng.fill_bytes(&mut buf);
        for &byte in &buf {
            if (byte as usize) < max_valid {
                out.push(charset[(byte as usize) % n] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }

    Ok(out)
}

pub fn generate_totp_now(secret_or_uri: &str) -> Result<(String, u64)> {
    generate_totp_at(secret_or_uri, unix_timestamp() as u64)
}

pub fn generate_totp_at(secret_or_uri: &str, unix_secs: u64) -> Result<(String, u64)> {
    let secret_b32 = extract_totp_secret(secret_or_uri)?;
    let key = decode_base32(&secret_b32)?;
    let step = 30_u64;
    let counter = unix_secs / step;
    let remaining = step - (unix_secs % step);

    let msg = counter.to_be_bytes();
    let mac = hmac_sha1(&key, &msg);
    let offset = (mac[19] & 0x0f) as usize;
    let code_int = (((mac[offset] as u32) & 0x7f) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32);
    let otp = code_int % 1_000_000;
    Ok((format!("{otp:06}"), remaining))
}

fn extract_totp_secret(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let parsed = Url::parse(trimmed).context("Некорректный otpauth:// URI")?;
        for (k, v) in parsed.query_pairs() {
            if k.eq_ignore_ascii_case("secret") {
                return Ok(v.into_owned());
            }
        }
        bail!("В otpauth:// URI не найден параметр secret");
    }
    Ok(trimmed.to_string())
}

fn decode_base32(input: &str) -> Result<Vec<u8>> {
    let clean: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if clean.is_empty() {
        bail!("Пустой Base32-секрет 2FA");
    }

    let mut out = Vec::new();
    let mut buffer = 0_u32;
    let mut bits_left = 0_u8;

    for ch in clean.chars() {
        let val: u32 = match ch {
            'A'..='Z' => (ch as u32) - ('A' as u32),
            '2'..='7' => 26 + ((ch as u32) - ('2' as u32)),
            _ => bail!("Недопустимый символ Base32: {ch}"),
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }

    Ok(out)
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha1_digest(key);
        k_block[..20].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36_u8; BLOCK_SIZE];
    let mut opad = [0x5c_u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner_input = Vec::with_capacity(BLOCK_SIZE + data.len());
    inner_input.extend_from_slice(&ipad);
    inner_input.extend_from_slice(data);
    let inner_hash = sha1_digest(&inner_input);

    let mut outer_input = Vec::with_capacity(BLOCK_SIZE + 20);
    outer_input.extend_from_slice(&opad);
    outer_input.extend_from_slice(&inner_hash);
    sha1_digest(&outer_input)
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0_u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

pub fn copy_secret_with_auto_clear(secret: String) -> Result<()> {
    let mut clipboard = arboard::Clipboard::new().context("Не удалось открыть буфер обмена")?;
    clipboard
        .set_text(secret.clone())
        .context("Не удалось скопировать пароль в буфер обмена")?;

    std::thread::spawn(move || {
        let mut tracked = secret;
        std::thread::sleep(Duration::from_secs(20));
        if let Ok(mut cb) = arboard::Clipboard::new() {
            if let Ok(current) = cb.get_text() {
                if current == tracked {
                    let _ = cb.clear();
                }
            }
        }
        tracked.zeroize();
    });

    Ok(())
}

fn to_public_entry(entry: &VaultEntry) -> PublicVaultEntry {
    let (totp_code, totp_remaining) = match &entry.totp_secret {
        Some(sec) => match generate_totp_now(sec) {
            Ok((code, rem)) => (Some(code), rem),
            Err(_) => (None, 0),
        },
        None => (None, 0),
    };
    PublicVaultEntry {
        id: entry.id.clone(),
        title: entry.title.clone(),
        origin: entry.origin.clone(),
        username: entry.username.clone(),
        has_totp: entry.totp_secret.is_some(),
        totp_code,
        totp_remaining,
    }
}

fn unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}


pub fn sha256_file(path: &Path) -> Result<String> {
    let data = fs::read(path)
        .with_context(|| format!("Не удалось прочитать файл для SHA-256: {}", path.display()))?;
    Ok(sha256_hex(&data))
}

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
        0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
        0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
        0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
        0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
        0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
        0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
        0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0_u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(hex, "{word:08x}");
    }
    hex
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvPasswordRow {
    pub title: String,
    pub url: String,
    pub username: String,
    pub password: String,
}

fn parse_csv_records(input: &str) -> Vec<Vec<String>> {
    let clean = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut records = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut chars = clean.chars().peekable();
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else {
            match ch {
                '"' if field.is_empty() => {
                    in_quotes = true;
                }
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    if row.iter().any(|c| !c.trim().is_empty()) {
                        records.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if row.iter().any(|c| !c.trim().is_empty()) {
                        records.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => field.push(ch),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if row.iter().any(|c| !c.trim().is_empty()) {
            records.push(row);
        }
    }
    records
}

pub fn parse_browser_passwords_csv(csv_text: &str) -> Result<Vec<CsvPasswordRow>> {
    let records = parse_csv_records(csv_text);
    if records.is_empty() {
        bail!("CSV-файл пуст");
    }

    let headers: Vec<String> = records[0]
        .iter()
        .map(|h| h.trim().trim_matches('"').to_ascii_lowercase())
        .collect();

    let find_col = |names: &[&str]| -> Option<usize> {
        headers.iter().position(|h| names.contains(&h.as_str()))
    };

    let idx_url = find_col(&["url", "origin", "hostname", "website", "site", "адрес"])
        .ok_or_else(|| anyhow!("В CSV не найден столбец url/origin/hostname"))?;
    let idx_pass = find_col(&["password", "pass", "пароль"])
        .ok_or_else(|| anyhow!("В CSV не найден столбец password"))?;
    let idx_user = find_col(&["username", "login", "user", "email", "логин"]);
    let idx_title = find_col(&["name", "title", "название"]);

    let mut out = Vec::new();
    for rec in records.into_iter().skip(1) {
        let url = rec.get(idx_url).map(|s| s.trim().to_string()).unwrap_or_default();
        let password = rec.get(idx_pass).cloned().unwrap_or_default();
        if url.is_empty() || password.is_empty() {
            continue;
        }
        let username = idx_user
            .and_then(|i| rec.get(i))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let title = idx_title
            .and_then(|i| rec.get(i))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        out.push(CsvPasswordRow {
            title,
            url,
            username,
            password,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_app_settings_persistence() -> Result<()> {
        let tmp_dir = std::env::temp_dir().join(format!("kontur_gx_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;
        let db_path = tmp_dir.join("storage.sqlite");

        {
            let storage = BrowserStorage::open(&db_path)?;
            assert_eq!(storage.get_setting("ui_settings")?, None);
            storage.set_setting(
                "ui_settings",
                r#"{"sidebar_position":"right","tab_layout":"vertical","tools":{"bookmarks":false,"ai_panel":true}}"#,
            )?;
        }

        {
            let storage2 = BrowserStorage::open(&db_path)?;
            let loaded = storage2.get_setting("ui_settings")?;
            assert!(loaded.as_deref().unwrap_or("").contains(r#""sidebar_position":"right""#));
            assert!(loaded.as_deref().unwrap_or("").contains(r#""bookmarks":false"#));
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
        Ok(())
    }

    #[test]
    fn test_crypto_vault_lifecycle_and_antiphishing() -> Result<()> {
        let tmp_dir = std::env::temp_dir().join(format!("kontur_gx_vault_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;
        let vault_path = tmp_dir.join("test.vault");

        {
            let mut v = CryptoVault::new(vault_path.clone());
            assert!(v.create_or_unlock("123").is_err());
            v.create_or_unlock("strong-master-pass")?;
            assert!(v.is_unlocked());
            assert!(v.remaining_lock_secs() > 290);

            let added = v.add_entry(
                "Госуслуги".to_string(),
                "https://www.gosuslugi.ru/login".to_string(),
                "ivan@mail.ru".to_string(),
                "Secret123!".to_string(),
                Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string()),
            )?;
            assert_eq!(added.origin, "https://www.gosuslugi.ru");
            assert!(added.has_totp);

            let js = v.autofill_entry_to_tab(&added.id, "https://www.gosuslugi.ru/profile")?;
            assert!(js.contains("Secret123!"));
            assert!(v
                .autofill_entry_to_tab(&added.id, "https://evil-gosuslugi.ru/")
                .is_err());

            let updated = v.update_entry(
                &added.id,
                "Госуслуги Обновл".to_string(),
                "https://www.gosuslugi.ru".to_string(),
                "ivan2@mail.ru".to_string(),
                String::new(),
                None,
            )?;
            assert_eq!(updated.username, "ivan2@mail.ru");
            assert!(!updated.has_totp);
            assert_eq!(v.get_password_for_copy(&added.id)?, "Secret123!");
            assert!(vault_path.with_extension("vault.bak").exists());
            v.lock();
            assert!(!v.is_unlocked());
            assert_eq!(v.remaining_lock_secs(), 0);
        }

        {
            let mut v_bad = CryptoVault::new(vault_path.clone());
            assert!(v_bad.create_or_unlock("wrong-password").is_err());

            let mut v2 = CryptoVault::new(vault_path.clone());
            v2.create_or_unlock("strong-master-pass")?;
            let entries = v2.list_public_entries()?;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].title, "Госуслуги Обновл");
            assert!(v2.delete_entry(&entries[0].id)?);
            assert!(v2.list_public_entries()?.is_empty());
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
        Ok(())
    }

    #[test]
    fn test_vault_auto_lock_setting() -> Result<()> {
        let tmp_dir = std::env::temp_dir().join(format!("kontur_gx_vault_lock_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;
        let mut v = CryptoVault::new(tmp_dir.join("auto.vault"));
        assert_eq!(v.auto_lock_secs(), 300);
        assert_eq!(v.set_auto_lock_secs(0), 0);
        assert_eq!(v.set_auto_lock_secs(59), 300);
        assert_eq!(v.set_auto_lock_secs(60), 60);
        assert_eq!(v.set_auto_lock_secs(86_400), 86_400);
        assert_eq!(v.set_auto_lock_secs(86_401), 300);

        v.create_or_unlock("strong-master-pass")?;
        v.set_auto_lock_secs(0);
        v.last_activity = Instant::now() - Duration::from_secs(10_000);
        assert_eq!(v.remaining_lock_secs(), 0);
        assert!(!v.check_auto_lock());
        assert!(v.is_unlocked());

        v.set_auto_lock_secs(60);
        assert_eq!(v.remaining_lock_secs(), 0);
        assert!(v.check_auto_lock());
        assert!(!v.is_unlocked());
        let _ = std::fs::remove_dir_all(&tmp_dir);
        Ok(())
    }

    #[test]
    fn test_totp_rfc6238_vectors() -> Result<()> {
        // RFC 6238 SHA-1 test seed "12345678901234567890" -> Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        // 8-digit vectors in RFC 6238 end in 287082, 081804, 005924 (last 6 digits for 6-digit TOTP)
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(generate_totp_at(secret, 59)?.0, "287082");
        assert_eq!(generate_totp_at(secret, 1_111_111_109)?.0, "081804");
        assert_eq!(generate_totp_at(secret, 1_234_567_890)?.0, "005924");

        let uri = format!("otpauth://totp/Kontur:test?secret={secret}&issuer=Kontur");
        assert_eq!(generate_totp_at(&uri, 59)?.0, "287082");
        Ok(())
    }

    #[test]
    fn test_password_generator_and_sha256() -> Result<()> {
        let pw_sym = generate_password(24, true)?;
        assert_eq!(pw_sym.len(), 24);
        let pw_alnum = generate_password(16, false)?;
        assert_eq!(pw_alnum.len(), 16);
        assert!(pw_alnum.chars().all(|c| c.is_ascii_alphanumeric()));

        let tmp_dir = std::env::temp_dir().join(format!("kontur_gx_sha_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;
        let empty_p = tmp_dir.join("empty.bin");
        let abc_p = tmp_dir.join("abc.bin");
        std::fs::write(&empty_p, b"")?;
        std::fs::write(&abc_p, b"abc")?;
        assert_eq!(
            sha256_file(&empty_p)?,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_file(&abc_p)?,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
        Ok(())
    }

    #[test]
    fn test_browser_storage_full_suite() -> Result<()> {
        let tmp_dir = std::env::temp_dir().join(format!("kontur_gx_db_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;
        let db_path = tmp_dir.join("storage.sqlite");

        let mut storage = BrowserStorage::open(&db_path)?;
        storage.record_visit("https://habr.com/ru/articles/1/", "Статья про Rust")?;
        let found = storage.search_history("Rust", 10)?;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].url, "https://habr.com/ru/articles/1/");

        storage.save_tabs(
            "work",
            &[SavedTabRecord {
                workspace_id: "work".to_string(),
                url: "https://ya.ru".to_string(),
                title: "Яндекс".to_string(),
                position: 0,
                is_pinned: true,
            }],
        )?;
        let loaded_tabs = storage.load_tabs("work")?;
        assert_eq!(loaded_tabs.len(), 1);
        assert!(loaded_tabs[0].is_pinned);

        storage.add_bookmark("https://vk.com", "ВКонтакте", "Соцсети", false)?;
        assert!(storage.is_bookmarked("https://vk.com"));
        let chromium_json = r#"{"roots":{"bookmark_bar":{"type":"folder","name":"Панель","children":[{"type":"url","name":"Ozon","url":"https://www.ozon.ru"}]}}}"#;
        assert_eq!(storage.import_chromium_bookmarks(chromium_json)?, 1);
        assert!(storage.is_bookmarked("https://www.ozon.ru"));

        storage.upsert_site_rule(&SiteRule {
            host: "example.com".to_string(),
            force_dark: Some(true),
            shield_enabled: Some(false),
            muted: None,
        })?;
        let disabled = storage.list_shield_disabled_hosts()?;
        assert!(disabled.contains("example.com"));

        storage.add_user_script("TestScript", "example.com", "window.__test=1;")?;
        let bundle = storage.enabled_scripts_bundle(Some("sub.example.com"));
        assert!(bundle.contains("window.__test=1;"));
        assert!(!storage.enabled_scripts_bundle(Some("other.ru")).contains("window.__test=1;"));

        storage.upsert_domain_note("example.com", "Заметка 1")?;
        assert_eq!(storage.get_domain_note("example.com")?, "Заметка 1");

        storage.clear_browser_data(true, true, true, true)?;
        assert!(storage.search_history("", 10)?.is_empty());
        assert!(storage.list_bookmarks()?.is_empty());

        let _ = std::fs::remove_dir_all(&tmp_dir);
        Ok(())
    }

    #[test]
    fn test_crypto_vault_backup_export_and_import() -> Result<()> {
        let tmp_dir =
            std::env::temp_dir().join(format!("kontur_gx_vault_bak_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;

        let src_vault_path = tmp_dir.join("src.vault");
        let export_dir = tmp_dir.join("exports");
        let dst_vault_path = tmp_dir.join("dst.vault");

        let mut v1 = CryptoVault::new(src_vault_path);
        assert!(v1.export_encrypted_backup(&export_dir).is_err());
        v1.create_or_unlock("backup-pass-123")?;
        v1.add_entry(
            "Яндекс".to_string(),
            "https://ya.ru".to_string(),
            "user@ya.ru".to_string(),
            "Pass456!".to_string(),
            None,
        )?;
        let exported = v1.export_encrypted_backup(&export_dir)?;
        assert!(exported.is_file());

        let bad_file = tmp_dir.join("garbage.vault");
        std::fs::write(&bad_file, b"NOT_A_VAULT_FILE")?;

        let mut v2 = CryptoVault::new(dst_vault_path);
        assert!(v2.import_encrypted_backup(&bad_file).is_err());
        v2.import_encrypted_backup(&exported)?;
        assert!(!v2.is_unlocked());
        v2.create_or_unlock("backup-pass-123")?;
        let entries = v2.list_public_entries()?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].title, "Яндекс");

        let _ = std::fs::remove_dir_all(&tmp_dir);
        Ok(())
    }

    #[test]
    fn test_vault_match_count_and_quick_autofill() -> Result<()> {
        let tmp_dir =
            std::env::temp_dir().join(format!("kontur_gx_vault_quick_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;

        let mut vault = CryptoVault::new(tmp_dir.join("quick.vault"));
        assert_eq!(vault.count_matching_origin("https://ya.ru/mail"), 0);
        assert!(vault.autofill_first_for_url("https://ya.ru/mail").is_err());

        vault.create_or_unlock("quick-pass-987")?;
        vault.add_entry(
            "Яндекс Почта".to_string(),
            "https://ya.ru".to_string(),
            "alice@ya.ru".to_string(),
            "Secret987!".to_string(),
            Some("JBSWY3DPEHPK3PXP".to_string()),
        )?;

        assert_eq!(vault.count_matching_origin("https://ya.ru/inbox?id=1"), 1);
        assert_eq!(vault.count_matching_origin("https://other.ru/"), 0);
        assert_eq!(vault.count_matching_origin("kontur://newtab"), 0);

        let (js, totp_opt, title) = vault.autofill_first_for_url("https://ya.ru/auth")?;
        assert!(js.contains("alice@ya.ru"));
        assert!(js.contains("Secret987!"));
        let totp = totp_opt.expect("6-digit TOTP expected");
        assert_eq!(totp.len(), 6);
        assert!(totp.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(title, "Яндекс Почта");

        assert!(vault.autofill_first_for_url("https://other.ru/login").is_err());

        vault.lock();
        assert_eq!(vault.count_matching_origin("https://ya.ru/mail"), 0);
        assert!(vault.autofill_first_for_url("https://ya.ru/mail").is_err());

        let _ = std::fs::remove_dir_all(&tmp_dir);
        Ok(())
    }

    #[test]
    fn test_downloads_and_theme_presets_persistence() -> Result<()> {
        let tmp_dir = std::env::temp_dir().join(format!(
            "kontur_gx_dl_preset_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;
        let db_path = tmp_dir.join("storage.sqlite");

        {
            let st = BrowserStorage::open(&db_path)?;
            st.add_download("file.zip", "https://example.com/file.zip", "C:\\dl\\file.zip", "Загрузка...", None)?;
            st.update_download_status("https://example.com/file.zip", "C:\\dl\\file.zip", "Завершено")?;
            st.update_download_sha256("C:\\dl\\file.zip", "abcd1234")?;

            let dls = st.list_downloads(10)?;
            assert_eq!(dls.len(), 1);
            assert_eq!(dls[0].status, "Завершено");
            assert_eq!(dls[0].sha256.as_deref(), Some("abcd1234"));

            st.save_theme_preset("Моя тёмная", r#"{"mode":"particles"}"#)?;
            let presets = st.list_theme_presets()?;
            assert_eq!(presets.len(), 1);
            assert_eq!(presets[0].name, "Моя тёмная");

            st.delete_theme_preset(presets[0].id)?;
            assert!(st.list_theme_presets()?.is_empty());

            st.delete_download_by_path("C:\\dl\\file.zip")?;
            assert!(st.list_downloads(10)?.is_empty());
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
        Ok(())
    }

    #[test]
    fn test_workspaces_and_tab_collections_crud() -> Result<()> {
        let tmp_dir = std::env::temp_dir().join(format!(
            "kontur_gx_ws_col_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;
        let db_path = tmp_dir.join("storage.sqlite");

        {
            let st = BrowserStorage::open(&db_path)?;
            let defaults = st.list_workspaces()?;
            assert_eq!(defaults.len(), 3);

            let created = st.create_workspace("dev_1", "Разработка", "code")?;
            assert_eq!(created.id, "dev_1");
            assert_eq!(created.name, "Разработка");

            st.rename_workspace("dev_1", "Код")?;
            let after_rename = st.list_workspaces()?;
            assert_eq!(
                after_rename.iter().find(|w| w.id == "dev_1").map(|w| w.name.as_str()),
                Some("Код")
            );

            st.save_tab_collection("Утро", r#"[{"title":"Яндекс","url":"https://ya.ru"}]"#)?;
            let cols = st.list_tab_collections()?;
            assert_eq!(cols.len(), 1);
            assert_eq!(cols[0].name, "Утро");

            st.delete_tab_collection(cols[0].id)?;
            assert!(st.list_tab_collections()?.is_empty());

            st.delete_workspace("dev_1")?;
            st.delete_workspace("gaming")?;
            st.delete_workspace("personal")?;
            assert!(st.delete_workspace("work").is_err());
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
        Ok(())
    }

    #[test]
    fn test_parse_and_import_browser_passwords_csv() -> Result<()> {
        let csv = "\u{feff}name,url,username,password,note\n\
\"VK, Main\",https://vk.com/login,user@example.com,\"pa\"\"ss,123\",\"ignored\"\n\
GitHub,https://github.com/session,octocat,secret_pw_2,\n\
VK Dup,https://vk.com/feed,USER@example.com,another_pw,\n\
EmptyPass,https://ya.ru,user,,\n";

        let parsed = parse_browser_passwords_csv(csv)?;
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].title, "VK, Main");
        assert_eq!(parsed[0].password, "pa\"ss,123");

        let tmp_dir = std::env::temp_dir().join(format!("kontur_gx_csv_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir)?;

        let mut vault = CryptoVault::new(tmp_dir.join("test.vault"));
        vault.create_or_unlock("StrongMaster123!")?;
        let (added, skipped) = vault.import_passwords_csv(csv)?;
        assert_eq!(added, 2);
        assert_eq!(skipped, 1);

        let list = vault.list_public_entries()?;
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].origin, "https://vk.com");
        assert_eq!(list[1].origin, "https://github.com");

        let _ = std::fs::remove_dir_all(&tmp_dir);
        Ok(())
    }
}
