#![forbid(unsafe_code)]
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

mod extensions;
mod favicons;
mod layout;
mod platform_win;
mod profile_io;
mod proxy;
mod security;
mod themes;
mod vault_storage;
mod weather;

use anyhow::{anyhow, Context, Result};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use single_instance::SingleInstance;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sysinfo::{ProcessesToUpdate, System};
use tao::dpi::{LogicalPosition, LogicalSize};
use tao::event::{Event, KeyEvent, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::keyboard::{Key, ModifiersState};
use tao::window::{Window, WindowBuilder};
use url::Url;
#[cfg(windows)]
use wry::WebViewBuilderExtWindows;
use wry::{NewWindowResponse, PageLoadEvent, Rect, WebContext, WebView, WebViewBuilder};
use zeroize::Zeroize;

use extensions::{
    builtin_store_catalog, delete_extension, install_from_local_path, install_from_store_id,
    list_installed_extensions, parse_store_extension_input, pick_extension_file_dialog,
    resolve_runtime_extension_id, set_extension_enabled, InstalledExtension,
};
use favicons::{favicon_url_for_page, fetch_and_cache_favicon, find_cached_favicon};
use layout::{
    close_tabs_to_right_ids, compute_layout_rects, is_internal_kontur_uri,
    is_internal_loading_exempt, normalize_display_url, reorder_tabs_in_vec,
    serve_kontur_protocol, UiSettings,
};
use platform_win::{
    capture_window_screenshot_bg, list_crash_reports, parse_cli_args, pick_passwords_csv_dialog,
    pick_profile_import_dialog, register_default_browser_hkcu, resolve_data_paths, setup_panic_hook,
    try_forward_to_running_instance,
};
use profile_io::{export_profile_bundle, import_profile_bundle};
use proxy::{start_local_proxy, ProxyState};
use security::{
    build_force_dark_and_privacy_script, check_mintsifry_cert_status, has_idn_phishing_label,
    resolve_ru_omnibox_with_engine, runet_side_panel_presets, AdBlocker, MintsifryCertStatus,
    SecurityPolicy, SharedAdBlocker, SidePanelPreset, UrlVerdict,
};
use themes::{
    export_theme_file, import_media_file, import_theme_file, pick_live_scene_file_dialog,
    pick_media_file_dialog, scene_display_name_from_path, CustomLiveScene, MediaAssetInfo,
    ThemeConfig,
};
use vault_storage::{
    copy_secret_with_auto_clear, generate_password, sha256_file, BookmarkEntry, BrowserStorage,
    CryptoVault, SavedTabRecord, SiteRule, WorkspaceRecord,
};

const UI_HTML: &str = include_str!("ui.html");
const NEWTAB_HTML: &str = include_str!("newtab.html");

const SIDE_PANEL_WIDTH_DEFAULT: f64 = 420.0;
const SIDE_PANEL_WIDTH_WIDE: f64 = 560.0;
const SIDE_PANEL_HEADER_H: f64 = 32.0;
const DEFAULT_UPDATE_MANIFEST_URL: &str = "https://n8gpt74-alt.github.io/Kontur/latest.json";
const UPDATE_MANIFEST_PUBKEY_HEX: &str =
    "adb571afe321c26bca4802ef59005b05075f336344794f42d526f47576886f20";
const UPDATE_MANIFEST_CANONICAL_PREFIX: &str = "kontur-update-v1";
const MOBILE_PANEL_UA: &str = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.135 Mobile Safari/537.36";

#[derive(Debug, Clone)]
enum UserEvent {
    Ipc(String),
    ContentIpc { tab_id: u64, uri: String, body: String },
    ExternalOpen(Option<String>),
    Tick2s,
    PageLoadStarted { tab_id: u64, url: String },
    PageNavigated { tab_id: u64, url: String },
    PageTitleChanged { tab_id: u64, title: String },
    NewWindowRequest { url: String },
    DownloadStarted { url: String, path: PathBuf },
    DownloadCompleted { url: String, path: Option<PathBuf>, success: bool },
    DownloadHashed { path: PathBuf, sha256: String },
    MintsifryChecked(MintsifryCertStatus),
    ScreenshotCaptured(Result<PathBuf, String>),
    ThemeMediaPicked(Result<Option<MediaAssetInfo>, String>),
    ExtensionInstallDone(Result<InstalledExtension, String>),
    FiltersRefreshed(usize),
    FaviconReady { host: String },
    ProfileImportPicked(Result<Option<PathBuf>, String>),
    LiveScenePicked(Result<Option<(String, MediaAssetInfo)>, String>),
    PasswordsCsvPicked(Result<Option<PathBuf>, String>),
    UpdateCheckDone(Result<serde_json::Value, String>),
    WeatherLoaded { tab_id: u64, result: Result<serde_json::Value, String> },
    WeatherSearchDone { tab_id: u64, result: Result<serde_json::Value, String> },
}

fn webview2_browser_args(proxy_port: u16) -> String {
    format!(
        "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection \
         --force-webrtc-ip-handling-policy=disable_non_proxied_udp \
         --disable-background-networking \
         --enable-gpu-rasterization \
         --enable-zero-copy \
         --no-first-run \
         --disable-component-update \
         --disable-domain-reliability \
         --proxy-server=http://127.0.0.1:{proxy_port} \
         --proxy-bypass-list=kontur.newtab;kontur.weather;localhost;127.0.0.1"
    )
}

fn show_toast(shell_wv: &WebView, msg: &str) {
    if let Ok(msg_json) = serde_json::to_string(msg) {
        let _ = shell_wv.evaluate_script(&format!(
            "window.__gxShowToast && window.__gxShowToast({msg_json});"
        ));
    }
}

#[derive(Debug, Clone, Serialize)]
struct DownloadRecord {
    filename: String,
    url: String,
    path: String,
    status: String,
    sha256: Option<String>,
}

struct TabItem {
    id: u64,
    workspace_id: String,
    title: String,
    url: String,
    badge: String,
    loading: bool,
    sleeping: bool,
    pinned: bool,
    muted: bool,
    incognito: bool,
    zoom: f64,
    last_active: Instant,
    webview: Option<WebView>,
}

#[derive(Debug, Clone, Serialize)]
struct TabSnapshot {
    id: u64,
    title: String,
    url: String,
    badge: String,
    loading: bool,
    sleeping: bool,
    pinned: bool,
    muted: bool,
    incognito: bool,
    favicon_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct OmniboxSuggestion {
    kind: String,
    title: String,
    url: String,
    tab_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct UiStateSnapshot {
    tabs: Vec<TabSnapshot>,
    active_tab_id: Option<u64>,
    split_tab_id: Option<u64>,
    split_enabled: bool,
    workspace_id: String,
    tab_layout: String,
    active_panel_id: Option<String>,
    stream_mode: bool,
    adblock_enabled: bool,
    https_only_upgrade: bool,
    blocked_count: u64,
    active_bookmarked: bool,
    bookmarks_bar_visible: bool,
    search_engine: String,
    zoom_percent: u32,
    active_host: String,
    vault_unlocked: bool,
    vault_match_count: usize,
    bookmarks_bar_items: Vec<BookmarkEntry>,
    panels: Vec<SidePanelPreset>,
    ui_settings: UiSettings,
    active_site_force_dark: bool,
    active_site_shield: bool,
    theme: ThemeConfig,
    workspaces: Vec<WorkspaceRecord>,
    side_panel_width: u32,
    side_panel_wide: bool,
    side_panel_zoom: u32,
    app_version: String,
    update_manifest_url: String,
    needs_onboarding: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum IpcCommand {
    UiReady,
    WindowDrag,
    WindowMinimize,
    WindowMaximize,
    WindowClose,
    NewTab,
    OpenWeather,
    NewIncognitoTab,
    SetZoom { delta: f64, reset: bool },
    FindInPage { query: String, backwards: bool },
    PrintPage,
    ClearBrowserData {
        history: bool,
        bookmarks: bool,
        notes: bool,
        rules: bool,
        downloads: bool,
    },
    ExtensionsList,
    ExtensionAdd {
        name: String,
        match_pattern: String,
        code: String,
    },
    ExtensionToggle { id: i64 },
    ExtensionDelete { id: i64 },
    ExtensionsCatalog,
    ChromeExtensionsList,
    ExtensionInstallStore { input: String },
    ExtensionPickLocal,
    ExtensionInstallLocal { path: String },
    ExtensionSetEnabled { id: String, enabled: bool },
    ExtensionUninstall { id: String },
    ExtensionOpen { id: String, target: Option<String> },
    CloseTab { tab_id: u64 },
    SelectTab { tab_id: u64 },
    TogglePinTab { tab_id: u64 },
    ToggleMuteTab { tab_id: u64 },
    DuplicateTab { tab_id: u64 },
    ReloadTab { tab_id: u64 },
    SleepTab { tab_id: u64 },
    CloseOtherTabs { tab_id: u64 },
    CloseTabsToRight { tab_id: u64 },
    ReopenClosedTab,
    ReorderTab { tab_id: u64, target_tab_id: u64 },
    Navigate { url: String },
    OmniboxSuggest { query: String },
    NavBack,
    NavForward,
    NavReload,
    NavStop,
    SwitchWorkspace { workspace_id: String },
    SetTabLayout { layout: String },
    SetSearchEngine { engine: String },
    ToggleBookmarksBar,
    ToggleSidePanel { id: String },
    PanelToggleWidth,
    PanelToggleZoom,
    PanelReload,
    PanelOpenInTab,
    PanelClose,
    ToggleSplitView,
    OpenInSplitView { tab_id: u64 },
    SwapSplitTabs,
    SleepBackgroundTabs,
    ToggleStreamMode,
    OverlayChanged { open: bool },
    ShieldRefresh,
    ToggleAdblock,
    ToggleHttpsOnly,
    ShieldAllowHost { host: String },
    ShieldBlockHost { host: String },
    ShieldRefreshFilters,
    ToggleSiteForceDark,
    ToggleSiteShield,
    CheckMintsifry,
    SearchHistory { query: String },
    ToggleBookmark,
    AddReadLater,
    BookmarksList,
    RemoveBookmark { url: String },
    ImportBookmarks { path: Option<String> },
    DownloadsList,
    OpenDownloadFile {
        path: String,
        #[serde(default)]
        confirmed: Option<bool>,
    },
    OpenDownloadFolder { path: String },
    DeleteDownload { path: String },
    ToggleReaderMode,
    TogglePip,
    GetDomainNote,
    SaveDomainNote { note: String },
    CaptureScreenshot,
    VaultStatus,
    VaultUnlock { password: String },
    VaultLock,
    VaultSetAutoLock { secs: u64 },
    GeneratePassword { length: Option<usize>, symbols: Option<bool> },
    VaultAdd {
        title: String,
        origin: String,
        username: String,
        password: String,
        totp_secret: Option<String>,
    },
    VaultUpdate {
        id: String,
        title: String,
        origin: String,
        username: String,
        password: String,
        totp_secret: Option<String>,
    },
    VaultAutofill { id: String },
    VaultQuickAutofill,
    VaultCopyPassword { id: String },
    VaultDelete { id: String },
    VaultExportBackup,
    VaultImportBackup { path: String },
    ApplyTheme { theme: ThemeConfig, layout: Option<String> },
    ThemePickMedia,
    ThemeImportMediaPath { path: String },
    ThemeClearMedia,
    ThemePresetsList,
    ThemePresetSave { name: String, theme: ThemeConfig },
    ThemePresetDelete { id: i64 },
    ThemeExport { name: String, theme: ThemeConfig },
    ThemeImport { path: String },
    UpdateUiSettings { settings: UiSettings },
    WorkspaceCreate { name: String, icon: String },
    WorkspaceRename { id: String, name: String },
    WorkspaceDelete { id: String },
    CollectionsList,
    CollectionSaveCurrent { title: String },
    CollectionOpen { id: i64 },
    CollectionDelete { id: i64 },
    CrashReportsList,
    OpenCrashReportsFolder,
    RegisterDefaultBrowser,
    ProfileExport,
    ProfilePickImport,
    ProfileImport { path: String },
    LiveSceneAddFromPath { path: String },
    LiveScenePickAndAdd,
    ImportQuickBrowserData { bookmarks: bool, history: bool },
    VaultPickPasswordsCsv,
    VaultImportPasswordsCsv { path: String, master_password: Option<String> },
    CompleteOnboarding,
    CheckForUpdates { manifest_url: Option<String> },
}

struct AppState {
    next_tab_id: u64,
    workspace_id: String,
    tab_layout: String,
    search_engine: String,
    bookmarks_bar_visible: bool,
    split_enabled: bool,
    split_tab_id: Option<u64>,
    active_tab_by_ws: HashMap<String, u64>,
    tabs: Vec<TabItem>,
    closed_tabs_by_ws: HashMap<String, Vec<SavedTabRecord>>,
    active_panel_id: Option<String>,
    side_panels: HashMap<String, WebView>,
    side_panel_wide: bool,
    side_panel_zoom: f64,
    contexts: HashMap<String, WebContext>,
    incognito_context: WebContext,
    panel_context: WebContext,
    downloads: Vec<DownloadRecord>,
    update_expected_hashes: HashMap<String, String>,
    stream_mode: bool,
    overlay_open: bool,
    last_find_query: String,
    theme: ThemeConfig,
    ui_settings: UiSettings,
    policy: SecurityPolicy,
    adblocker: SharedAdBlocker,
    proxy_port: u16,
    shield_disabled_hosts: Arc<RwLock<HashSet<String>>>,
    active_page_host: Arc<RwLock<Option<String>>>,
    allowed_idn_hosts: HashSet<String>,
    last_blocked_count: u64,
    storage: BrowserStorage,
    vault: CryptoVault,
    profiles_dir: PathBuf,
    downloads_dir: PathBuf,
    crash_reports_dir: PathBuf,
    themes_media_dir: PathBuf,
    favicons_dir: PathBuf,
    favicon_inflight: HashSet<String>,
    extensions_dir: PathBuf,
    extensions_unpacked_dir: PathBuf,
    proxy: EventLoopProxy<UserEvent>,
}

impl AppState {
    fn active_tab_id(&self) -> Option<u64> {
        self.active_tab_by_ws.get(&self.workspace_id).copied()
    }

    fn set_active_tab_id(&mut self, id: u64) {
        self.active_tab_by_ws.insert(self.workspace_id.clone(), id);
    }

    fn workspace_tabs_indices(&self) -> Vec<usize> {
        self.tabs
            .iter()
            .enumerate()
            .filter(|(_, t)| t.workspace_id == self.workspace_id)
            .map(|(i, _)| i)
            .collect()
    }

    fn active_tab_index(&self) -> Option<usize> {
        let active_id = self.active_tab_id()?;
        self.tabs
            .iter()
            .position(|t| t.id == active_id && t.workspace_id == self.workspace_id)
    }

    fn active_host(&self) -> Option<String> {
        let idx = self.active_tab_index()?;
        Url::parse(&self.tabs[idx].url)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
    }

    fn sync_proxy_active_host(&self) {
        if let Ok(mut guard) = self.active_page_host.write() {
            *guard = self
                .active_host()
                .filter(|h| h != "kontur.newtab" && h != "kontur.weather");
        }
    }

    fn sort_workspace_tabs(&mut self) {
        let ws = self.workspace_id.clone();
        let mut pinned = Vec::new();
        let mut regular = Vec::new();
        let mut other = Vec::new();
        for tab in self.tabs.drain(..) {
            if tab.workspace_id == ws {
                if tab.pinned {
                    pinned.push(tab);
                } else {
                    regular.push(tab);
                }
            } else {
                other.push(tab);
            }
        }
        self.tabs.extend(pinned);
        self.tabs.extend(regular);
        self.tabs.extend(other);
    }

    fn apply_page_scripts_for_tab(&self, tab_id: u64) {
        let Some(tab) = self.tabs.iter().find(|t| t.id == tab_id) else {
            return;
        };
        if tab.url.starts_with("kontur://") || tab.url == "about:blank" {
            return;
        }
        let Some(wv) = &tab.webview else {
            return;
        };
        let host_opt = Url::parse(&tab.url)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()));
        let site_rule = host_opt
            .as_deref()
            .and_then(|h| self.storage.get_site_rule(h).ok().flatten());
        let force_dark = site_rule.as_ref().and_then(|r| r.force_dark).unwrap_or(false);
        let site_shield_on = site_rule
            .as_ref()
            .and_then(|r| r.shield_enabled)
            .unwrap_or(true);
        let muted = tab.muted || site_rule.as_ref().and_then(|r| r.muted).unwrap_or(false);
        let global_adblock_on = self.adblocker.read().map(|g| g.enabled).unwrap_or(true);

        let cosmetic_css = if site_shield_on && global_adblock_on {
            self.adblocker
                .read()
                .map(|g| g.cosmetic_css(host_opt.as_deref()))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let cosmetic_json =
            serde_json::to_string(&cosmetic_css).unwrap_or_else(|_| "\"\"".to_string());

        let bundle = self.storage.enabled_scripts_bundle(host_opt.as_deref());
        let enabled_ids: String = self
            .storage
            .list_user_scripts()
            .unwrap_or_default()
            .into_iter()
            .filter(|s| s.enabled)
            .map(|s| s.id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let sig = format!("{}|{enabled_ids}", tab.url);
        let sig_json = serde_json::to_string(&sig).unwrap_or_else(|_| "\"\"".to_string());
        let bundle_json = serde_json::to_string(&bundle).unwrap_or_else(|_| "\"\"".to_string());

        let js = format!(
            "window.__gxSetForceDark && window.__gxSetForceDark({force_dark});\
             window.__gxSetMuted && window.__gxSetMuted({muted});\
             window.__gxApplyCosmetic && window.__gxApplyCosmetic({cosmetic_json});\
             window.__gxRunUserScripts && window.__gxRunUserScripts({sig_json}, {bundle_json});"
        );
        let _ = wv.evaluate_script(&js);
    }

    fn ensure_tab_webview(&mut self, window: &Window, tab_id: u64) -> Result<()> {
        let idx = match self.tabs.iter().position(|t| t.id == tab_id) {
            Some(i) => i,
            None => return Ok(()),
        };
        if self.tabs[idx].webview.is_some() {
            self.tabs[idx].sleeping = false;
            self.tabs[idx].last_active = Instant::now();
            return Ok(());
        }

        let ws_id = self.tabs[idx].workspace_id.clone();
        let url_to_load = self.tabs[idx].url.clone();
        let incog = self.tabs[idx].incognito;
        let wv = self.build_content_webview(window, &ws_id, Some(tab_id), &url_to_load, incog)?;
        self.tabs[idx].webview = Some(wv);
        self.tabs[idx].sleeping = false;
        self.tabs[idx].last_active = Instant::now();
        Ok(())
    }

    fn build_content_webview(
        &mut self,
        window: &Window,
        workspace_id: &str,
        tab_id_opt: Option<u64>,
        initial_url: &str,
        incognito: bool,
    ) -> Result<WebView> {
        let ctx = if incognito {
            &mut self.incognito_context
        } else {
            if !self.contexts.contains_key(workspace_id) {
                let dir = self
                    .policy
                    .workspace_profile_dir(&self.profiles_dir, workspace_id)?;
                self.contexts
                    .insert(workspace_id.to_string(), WebContext::new(Some(dir)));
            }
            self.contexts
                .get_mut(workspace_id)
                .context("Контекст пространства не найден")?
        };

        let need_kontur = !ctx.is_custom_protocol_registered("kontur");
        let mut builder = WebViewBuilder::new_with_web_context(ctx);
        if need_kontur {
            let media_dir = self.themes_media_dir.clone();
            let favicons_dir = self.favicons_dir.clone();
            builder = builder.with_custom_protocol("kontur".into(), move |_id, req| {
                serve_kontur_protocol(req, &media_dir, &favicons_dir, NEWTAB_HTML)
            });
        }

        let host_opt = Url::parse(initial_url)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()));
        let site_rule = host_opt
            .as_deref()
            .and_then(|h| self.storage.get_site_rule(h).ok().flatten());
        let force_dark = site_rule.as_ref().and_then(|r| r.force_dark).unwrap_or(false);
        let shield_on = site_rule
            .as_ref()
            .and_then(|r| r.shield_enabled)
            .unwrap_or(true);
        let muted = site_rule.as_ref().and_then(|r| r.muted).unwrap_or(false);

        let init_script = build_force_dark_and_privacy_script(force_dark, shield_on, muted);
        let cosmetic_script = match self.adblocker.read() {
            Ok(guard) => {
                if shield_on {
                    guard.cosmetic_hide_script(host_opt.as_deref())
                } else {
                    String::new()
                }
            }
            Err(_) => String::new(),
        };
        let userscript_bundle = self.storage.enabled_scripts_bundle(host_opt.as_deref());

        let policy_nav = self.policy.clone();
        let policy_dl = self.policy.clone();
        let dl_dir = self.downloads_dir.clone();
        let proxy_dl_start = self.proxy.clone();
        let proxy_dl_done = self.proxy.clone();
        let proxy_load = self.proxy.clone();
        let proxy_title = self.proxy.clone();
        let proxy_new_win = self.proxy.clone();
        let proxy_content_ipc = self.proxy.clone();

        let builder = builder
            .with_bounds(Rect {
                position: LogicalPosition::new(54.0, 88.0).into(),
                size: LogicalSize::new(800.0, 600.0).into(),
            })
            .with_visible(false)
            .with_clipboard(true)
            .with_hotkeys_zoom(true)
            .with_incognito(incognito)
            .with_initialization_script(&init_script)
            .with_initialization_script(&cosmetic_script)
            .with_initialization_script(&userscript_bundle)
            .with_ipc_handler(move |req| {
                if let Some(tid) = tab_id_opt {
                    let _ = proxy_content_ipc.send_event(UserEvent::ContentIpc {
                        tab_id: tid,
                        uri: req.uri().to_string(),
                        body: req.body().to_string(),
                    });
                }
            })
            .with_navigation_handler(move |target_url| {
                policy_nav.is_navigation_allowed(&target_url)
            })
            .with_download_started_handler(move |dl_url, dest_path| {
                let filename = dest_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&dl_url);
                if !policy_dl.is_download_allowed(filename)
                    || !policy_dl.is_download_allowed(&dl_url)
                {
                    return false;
                }
                if let Some(name) = dest_path.file_name() {
                    *dest_path = dl_dir.join(name);
                }
                let _ = proxy_dl_start.send_event(UserEvent::DownloadStarted {
                    url: dl_url,
                    path: dest_path.clone(),
                });
                true
            })
            .with_download_completed_handler(move |dl_url, path_opt, success| {
                let _ = proxy_dl_done.send_event(UserEvent::DownloadCompleted {
                    url: dl_url,
                    path: path_opt,
                    success,
                });
            })
            .with_new_window_req_handler(move |target_url, _features| {
                let _ = proxy_new_win.send_event(UserEvent::NewWindowRequest { url: target_url });
                NewWindowResponse::Deny
            })
            .with_on_page_load_handler(move |event, loaded_url| {
                if let Some(tid) = tab_id_opt {
                    match event {
                        PageLoadEvent::Started => {
                            let _ = proxy_load.send_event(UserEvent::PageLoadStarted {
                                tab_id: tid,
                                url: loaded_url,
                            });
                        }
                        PageLoadEvent::Finished => {
                            let _ = proxy_load.send_event(UserEvent::PageNavigated {
                                tab_id: tid,
                                url: loaded_url,
                            });
                        }
                    }
                }
            })
            .with_document_title_changed_handler(move |title| {
                if let Some(tid) = tab_id_opt {
                    let _ = proxy_title.send_event(UserEvent::PageTitleChanged {
                        tab_id: tid,
                        title,
                    });
                }
            })
            .with_url(initial_url);

        #[cfg(windows)]
        let builder = builder.with_additional_browser_args(webview2_browser_args(self.proxy_port));

        #[cfg(windows)]
        let builder = if !incognito {
            builder
                .with_browser_extensions_enabled(true)
                .with_extensions_path(&self.extensions_unpacked_dir)
        } else {
            builder
        };

        builder
            .build_as_child(window)
            .context("Не удалось создать изолированный WebView вкладки")
    }

    fn active_panel_width(&self) -> f64 {
        if self.side_panel_wide {
            SIDE_PANEL_WIDTH_WIDE
        } else {
            SIDE_PANEL_WIDTH_DEFAULT
        }
    }

    fn build_panel_webview(&mut self, window: &Window, preset: &SidePanelPreset) -> Result<WebView> {
        let eff_bm_visible = self.effective_bookmarks_bar_visible();
        let tab_layout = self.tab_layout.clone();
        let panel_w = self.active_panel_width();
        let panel_zoom = self.side_panel_zoom;
        let need_kontur = !self.panel_context.is_custom_protocol_registered("kontur");
        let media_dir = self.themes_media_dir.clone();
        let favicons_dir = self.favicons_dir.clone();
        let policy_nav = self.policy.clone();
        let proxy_new_win = self.proxy.clone();

        let mut builder = WebViewBuilder::new_with_web_context(&mut self.panel_context);
        if need_kontur {
            builder = builder.with_custom_protocol("kontur".into(), move |_id, req| {
                serve_kontur_protocol(req, &media_dir, &favicons_dir, NEWTAB_HTML)
            });
        }

        let base_top = if tab_layout == "vertical" { 48.0 } else { 88.0 };
        let top_h = base_top + if eff_bm_visible { 28.0 } else { 0.0 };
        let sidebar_w = if tab_layout == "vertical" { 240.0 } else { 54.0 };
        let scale = window.scale_factor();
        let phys = window.inner_size();
        let win_h = (phys.height as f64 / scale).max(240.0);
        let content_h = (win_h - top_h - SIDE_PANEL_HEADER_H).max(80.0);

        let mut builder = builder
            .with_bounds(Rect {
                position: LogicalPosition::new(sidebar_w, top_h + SIDE_PANEL_HEADER_H).into(),
                size: LogicalSize::new(panel_w, content_h).into(),
            })
            .with_visible(true)
            .with_clipboard(true)
            .with_navigation_handler(move |url| policy_nav.is_navigation_allowed(&url))
            .with_new_window_req_handler(move |target_url, _features| {
                let _ = proxy_new_win.send_event(UserEvent::NewWindowRequest { url: target_url });
                NewWindowResponse::Deny
            })
            .with_url(preset.url);
        if !matches!(preset.id, "max" | "deepseek" | "qwen") {
            builder = builder.with_user_agent(MOBILE_PANEL_UA);
        }

        #[cfg(windows)]
        let builder = builder.with_additional_browser_args(webview2_browser_args(self.proxy_port));

        let wv = builder
            .build_as_child(window)
            .context("Не удалось создать WebView боковой панели")?;
        if (panel_zoom - 1.0).abs() > 0.01 {
            let _ = wv.zoom(panel_zoom);
        }
        Ok(wv)
    }

    fn create_tab(&mut self, window: &Window, raw_url: &str, activate: bool) -> Result<u64> {
        self.create_tab_full(window, raw_url, activate, false, false, None)
    }

    fn create_tab_with_mode(
        &mut self,
        window: &Window,
        raw_url: &str,
        activate: bool,
        incognito: bool,
    ) -> Result<u64> {
        self.create_tab_full(window, raw_url, activate, incognito, false, None)
    }

    fn create_tab_full(
        &mut self,
        window: &Window,
        raw_url: &str,
        activate: bool,
        incognito: bool,
        pinned: bool,
        title_override: Option<String>,
    ) -> Result<u64> {
        let resolved = resolve_ru_omnibox_with_engine(raw_url, &self.search_engine);
        let (final_url, badge) = self.evaluate_url_with_policy(&resolved);

        let id = self.next_tab_id;
        self.next_tab_id = self.next_tab_id.saturating_add(1);

        let title = match title_override {
            Some(t) if !t.trim().is_empty() => t,
            _ if final_url == "kontur://newtab" => {
                if incognito { "Инкогнито" } else { "Новая вкладка" }.to_string()
            }
            _ if final_url == "kontur://weather" => {
                "Weather Forecast — Central Jakarta".to_string()
            }
            _ => final_url.clone(),
        };

        let loading = !is_internal_loading_exempt(&final_url);
        let muted = Url::parse(&final_url)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
            .and_then(|h| self.storage.get_site_rule(&h).ok().flatten())
            .and_then(|r| r.muted)
            .unwrap_or(false);
        let wv = self.build_content_webview(
            window,
            &self.workspace_id.clone(),
            Some(id),
            &final_url,
            incognito,
        )?;
        self.tabs.push(TabItem {
            id,
            workspace_id: self.workspace_id.clone(),
            title,
            url: final_url.clone(),
            badge,
            loading,
            sleeping: false,
            pinned,
            muted,
            incognito,
            zoom: 1.0,
            last_active: Instant::now(),
            webview: Some(wv),
        });

        self.maybe_fetch_favicon_for_url(&final_url);
        self.sort_workspace_tabs();
        if activate {
            self.set_active_tab_id(id);
            self.sync_proxy_active_host();
        }
        Ok(id)
    }

    fn evaluate_url_with_policy(&self, url: &str) -> (String, String) {
        let normalized = normalize_display_url(url);
        match self.policy.inspect_url(&normalized) {
            UrlVerdict::Allowed { url, badge } => (normalize_display_url(&url), badge),
            UrlVerdict::Upgraded { url, .. } => (normalize_display_url(&url), "HTTPS+".to_string()),
            UrlVerdict::PhishingWarning { url, host, .. } => {
                if self.allowed_idn_hosts.contains(&host) {
                    (url, "IDN!".to_string())
                } else {
                    let warn_url = format!(
                        "kontur://newtab/idn-warning?host={}&url={}",
                        urlencoding::encode(&host),
                        urlencoding::encode(&url)
                    );
                    (warn_url, "IDN!".to_string())
                }
            }
            UrlVerdict::Blocked { .. } => ("kontur://newtab".to_string(), "BLOCKED".to_string()),
        }
    }

    fn effective_bookmarks_bar_visible(&self) -> bool {
        self.bookmarks_bar_visible
            && self
                .storage
                .list_bookmarks()
                .map(|items| items.iter().any(|b| !b.read_later))
                .unwrap_or(false)
    }

    fn layout_webviews(&mut self, window: &Window, shell_wv: &WebView) -> Result<()> {
        let scale = window.scale_factor();
        let phys = window.inner_size();
        let win_w = (phys.width as f64 / scale).max(320.0);
        let win_h = (phys.height as f64 / scale).max(240.0);

        shell_wv.set_bounds(Rect {
            position: LogicalPosition::new(0.0, 0.0).into(),
            size: LogicalSize::new(win_w, win_h).into(),
        })?;

        let active_panel = self.active_panel_id.clone();
        let has_active_panel = !self.overlay_open
            && active_panel
                .as_deref()
                .map(|pid| self.side_panels.contains_key(pid))
                .unwrap_or(false);

        let panel_w_pref = self.active_panel_width();
        let (panel_rect_opt, content_rect) = compute_layout_rects(
            win_w,
            win_h,
            &self.ui_settings.sidebar_position,
            &self.tab_layout,
            self.effective_bookmarks_bar_visible(),
            has_active_panel,
            panel_w_pref,
        );

        for (pid, pwv) in &self.side_panels {
            if !self.overlay_open && active_panel.as_deref() == Some(pid.as_str()) {
                if let Some(pr) = panel_rect_opt {
                    pwv.set_bounds(Rect {
                        position: LogicalPosition::new(pr.x, pr.y + SIDE_PANEL_HEADER_H).into(),
                        size: LogicalSize::new(pr.w, (pr.h - SIDE_PANEL_HEADER_H).max(80.0)).into(),
                    })?;
                    pwv.set_visible(true)?;
                }
            } else {
                pwv.set_visible(false)?;
            }
        }

        let content_x = content_rect.x;
        let content_y = content_rect.y;
        let content_w = content_rect.w;
        let content_h = content_rect.h;
        let active_id = self.active_tab_id();
        let split_id = if self.split_enabled {
            self.split_tab_id
        } else {
            None
        };

        let show_split = split_id.is_some()
            && split_id != active_id
            && active_id.is_some()
            && self
                .tabs
                .iter()
                .any(|t| Some(t.id) == split_id && t.workspace_id == self.workspace_id);

        if show_split {
            if let Some(sid) = split_id {
                let _ = self.ensure_tab_webview(window, sid);
            }
        }
        if let Some(aid) = active_id {
            let _ = self.ensure_tab_webview(window, aid);
        }

        for tab in &self.tabs {
            let Some(wv) = &tab.webview else {
                continue;
            };
            if self.overlay_open || tab.workspace_id != self.workspace_id {
                wv.set_visible(false)?;
                continue;
            }

            if Some(tab.id) == active_id {
                let w = if show_split { content_w * 0.5 } else { content_w };
                wv.set_bounds(Rect {
                    position: LogicalPosition::new(content_x, content_y).into(),
                    size: LogicalSize::new(w, content_h).into(),
                })?;
                wv.set_visible(true)?;
            } else if show_split && Some(tab.id) == split_id {
                let half = content_w * 0.5;
                wv.set_bounds(Rect {
                    position: LogicalPosition::new(content_x + half, content_y).into(),
                    size: LogicalSize::new(content_w - half, content_h).into(),
                })?;
                wv.set_visible(true)?;
            } else {
                wv.set_visible(false)?;
            }
        }

        Ok(())
    }

    fn load_custom_live_scenes(&self) -> Vec<CustomLiveScene> {
        self.storage
            .get_setting("custom_live_scenes")
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str::<Vec<CustomLiveScene>>(&raw).ok())
            .unwrap_or_default()
    }

    fn save_custom_live_scenes(&self, list: &[CustomLiveScene]) {
        if let Ok(raw) = serde_json::to_string(list) {
            let _ = self.storage.set_setting("custom_live_scenes", &raw);
        }
    }

    fn add_custom_live_scene(
        &mut self,
        display_name: String,
        info: MediaAssetInfo,
        shell_wv: &WebView,
    ) {
        let mut list = self.load_custom_live_scenes();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut id = format!("custom_{ts}");
        let mut suffix = 1u32;
        while list.iter().any(|s| s.id == id) {
            id = format!("custom_{ts}_{suffix}");
            suffix += 1;
        }
        let scene = CustomLiveScene {
            id: id.clone(),
            name: display_name,
            filename: info.filename,
            kind: info.kind,
        };
        let added_name = scene.name.clone();
        list.push(scene);
        self.save_custom_live_scenes(&list);
        self.push_newtab_data_to_tabs();
        if let Ok(id_json) = serde_json::to_string(&id) {
            let js =
                format!("window.__gxSelectLiveScene && window.__gxSelectLiveScene({id_json});");
            for tab in &self.tabs {
                if tab.url.starts_with("kontur://newtab") {
                    if let Some(wv) = &tab.webview {
                        let _ = wv.evaluate_script(&js);
                    }
                }
            }
        }
        show_toast(
            shell_wv,
            &format!("Сцена «{added_name}» добавлена на домашнюю страницу"),
        );
    }

    fn newtab_continue_payload(&self) -> serde_json::Value {
        let ws_list = self.storage.list_workspaces().unwrap_or_default();
        let mut by_ws = serde_json::Map::new();
        for ws_rec in &ws_list {
            let ws = ws_rec.id.as_str();
            let mut items: Vec<serde_json::Value> = self
                .tabs
                .iter()
                .filter(|t| t.workspace_id == ws && !t.incognito && !t.url.starts_with("kontur://"))
                .map(|t| serde_json::json!({ "title": t.title, "url": t.url }))
                .collect();
            if items.is_empty() {
                if let Ok(saved) = self.storage.load_tabs(ws) {
                    items = saved
                        .into_iter()
                        .filter(|r| !r.url.starts_with("kontur://"))
                        .map(|r| serde_json::json!({ "title": r.title, "url": r.url }))
                        .collect();
                }
            }
            by_ws.insert(ws.to_string(), serde_json::Value::Array(items));
        }
        let speed_dial: serde_json::Value = self
            .storage
            .get_setting("speed_dial_by_ws")
            .ok()
            .flatten()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_else(|| serde_json::json!({}));
        serde_json::json!({
            "activeWorkspace": self.workspace_id,
            "searchEngine": self.search_engine,
            "workspaces": by_ws,
            "workspacesMeta": ws_list,
            "speedDial": speed_dial,
            "customScenes": self.load_custom_live_scenes(),
        })
    }

    fn push_theme_to_newtabs(&self) {
        if let Ok(cfg_json) = serde_json::to_string(&self.theme) {
            let js = format!(
                "window.__gxApplyNewtabTheme && window.__gxApplyNewtabTheme({cfg_json});"
            );
            for tab in &self.tabs {
                if tab.url.starts_with("kontur://newtab") {
                    if let Some(wv) = &tab.webview {
                        let _ = wv.evaluate_script(&js);
                    }
                }
            }
        }
    }

    fn push_newtab_data_to_tabs(&self) {
        if let Ok(cont_json) = serde_json::to_string(&self.newtab_continue_payload()) {
            let js = format!("window.__gxSetNewtabData && window.__gxSetNewtabData({cont_json});");
            for tab in &self.tabs {
                if tab.url.starts_with("kontur://newtab") {
                    if let Some(wv) = &tab.webview {
                        let _ = wv.evaluate_script(&js);
                    }
                }
            }
        }
    }

    fn sync_ui(&self, shell_wv: &WebView) {
        let tabs: Vec<TabSnapshot> = self
            .tabs
            .iter()
            .filter(|t| t.workspace_id == self.workspace_id)
            .map(|t| TabSnapshot {
                id: t.id,
                title: t.title.clone(),
                url: t.url.clone(),
                badge: t.badge.clone(),
                loading: t.loading,
                sleeping: t.sleeping,
                pinned: t.pinned,
                muted: t.muted,
                incognito: t.incognito,
                favicon_url: favicon_url_for_page(&t.url, &self.favicons_dir),
            })
            .collect();

        let blocked_count = self
            .adblocker
            .read()
            .map(|g| g.blocked_count)
            .unwrap_or(0);
        let adblock_enabled = self
            .adblocker
            .read()
            .map(|g| g.enabled)
            .unwrap_or(true);

        let active_bookmarked = self
            .active_tab_index()
            .map(|i| self.storage.is_bookmarked(&self.tabs[i].url))
            .unwrap_or(false);
        let bookmarks_bar_items: Vec<BookmarkEntry> = self
            .storage
            .list_bookmarks()
            .unwrap_or_default()
            .into_iter()
            .filter(|b| !b.read_later)
            .take(12)
            .collect();

        let zoom_percent = self
            .active_tab_index()
            .map(|i| (self.tabs[i].zoom * 100.0).round() as u32)
            .unwrap_or(100);
        let active_host = self.active_host().unwrap_or_default();
        let site_rule = if active_host.is_empty() {
            None
        } else {
            self.storage.get_site_rule(&active_host).ok().flatten()
        };
        let active_site_force_dark = site_rule
            .as_ref()
            .and_then(|r| r.force_dark)
            .unwrap_or(false);
        let active_site_shield = site_rule
            .as_ref()
            .and_then(|r| r.shield_enabled)
            .unwrap_or(true);
        let vault_unlocked = self.vault.is_unlocked();
        let vault_match_count = self
            .active_tab_index()
            .map(|i| self.vault.count_matching_origin(&self.tabs[i].url))
            .unwrap_or(0);

        let update_manifest_url = self
            .storage
            .get_setting("update_manifest_url")
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_UPDATE_MANIFEST_URL.to_string());
        let needs_onboarding = self
            .storage
            .get_setting("onboarding_completed")
            .ok()
            .flatten()
            .is_none();

        let snap = UiStateSnapshot {
            tabs,
            active_tab_id: self.active_tab_id(),
            split_tab_id: self.split_tab_id,
            split_enabled: self.split_enabled,
            workspace_id: self.workspace_id.clone(),
            tab_layout: self.tab_layout.clone(),
            active_panel_id: self.active_panel_id.clone(),
            stream_mode: self.stream_mode,
            adblock_enabled,
            https_only_upgrade: self.policy.allow_http_upgrade,
            blocked_count,
            active_bookmarked,
            bookmarks_bar_visible: self.effective_bookmarks_bar_visible(),
            search_engine: self.search_engine.clone(),
            zoom_percent,
            active_host,
            vault_unlocked,
            vault_match_count,
            bookmarks_bar_items,
            panels: runet_side_panel_presets(),
            ui_settings: self.ui_settings.clone(),
            active_site_force_dark,
            active_site_shield,
            theme: self.theme.clone(),
            workspaces: self.storage.list_workspaces().unwrap_or_default(),
            side_panel_width: self.active_panel_width().round() as u32,
            side_panel_wide: self.side_panel_wide,
            side_panel_zoom: (self.side_panel_zoom * 100.0).round() as u32,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            update_manifest_url,
            needs_onboarding,
        };

        if let Ok(json) = serde_json::to_string(&snap) {
            let js = format!("window.__gxSyncState && window.__gxSyncState({json});");
            let _ = shell_wv.evaluate_script(&js);
        }
    }

    fn push_bookmarks(&self, shell_wv: &WebView, message: Option<&str>) {
        let items = self.storage.list_bookmarks().unwrap_or_default();
        let payload = serde_json::json!({ "items": items, "message": message });
        let _ = shell_wv.evaluate_script(&format!(
            "window.__gxSetBookmarks && window.__gxSetBookmarks({payload});"
        ));
    }

    fn push_extensions(&self, shell_wv: &WebView) {
        let list = self.storage.list_user_scripts().unwrap_or_default();
        if let Ok(json) = serde_json::to_string(&list) {
            let _ = shell_wv.evaluate_script(&format!(
                "window.__gxSetExtensions && window.__gxSetExtensions({json});"
            ));
        }
    }

    fn push_chrome_extensions(&self, shell_wv: &WebView) {
        let list = list_installed_extensions(&self.extensions_dir);
        if let Ok(json) = serde_json::to_string(&list) {
            let _ = shell_wv.evaluate_script(&format!(
                "window.__gxSetChromeExtensions && window.__gxSetChromeExtensions({json});"
            ));
        }
    }

    fn push_extensions_catalog(&self, shell_wv: &WebView) {
        let catalog = builtin_store_catalog();
        if let Ok(json) = serde_json::to_string(&catalog) {
            let _ = shell_wv.evaluate_script(&format!(
                "window.__gxSetExtensionsCatalog && window.__gxSetExtensionsCatalog({json});"
            ));
        }
    }

    fn push_shield_details(&self, shell_wv: &WebView) {
        let (blocked_count, rules_count, blocked_log) = match self.adblocker.read() {
            Ok(g) => (g.blocked_count, g.rules_count(), g.recent_blocked_log()),
            Err(_) => (0, 0, Vec::new()),
        };
        let payload = serde_json::json!({
            "blockedCount": blocked_count,
            "rulesCount": rules_count,
            "httpsOnly": self.policy.allow_http_upgrade,
            "blockedLog": blocked_log,
        });
        let _ = shell_wv.evaluate_script(&format!(
            "window.__gxSetShieldDetails && window.__gxSetShieldDetails({payload});"
        ));
    }

    fn push_theme_presets(&self, shell_wv: &WebView) {
        let list = self.storage.list_theme_presets().unwrap_or_default();
        if let Ok(json) = serde_json::to_string(&list) {
            let _ = shell_wv.evaluate_script(&format!(
                "window.__gxSetThemePresets && window.__gxSetThemePresets({json});"
            ));
        }
    }

    fn push_downloads(&self, shell_wv: &WebView) {
        if let Ok(json) = serde_json::to_string(&self.downloads) {
            let _ = shell_wv.evaluate_script(&format!(
                "window.__gxSetDownloads && window.__gxSetDownloads({json});"
            ));
        }
    }

    fn maybe_fetch_favicon_for_url(&mut self, url: &str) {
        if url.starts_with("kontur://") || url == "about:blank" {
            return;
        }
        let Ok(parsed) = Url::parse(url) else {
            return;
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            return;
        }
        let Some(host) = parsed.host_str().map(|s| s.to_ascii_lowercase()) else {
            return;
        };
        if find_cached_favicon(&host, &self.favicons_dir).is_some() {
            return;
        }
        if !self.favicon_inflight.insert(host.clone()) {
            return;
        }
        let fav_dir = self.favicons_dir.clone();
        let proxy_fav = self.proxy.clone();
        std::thread::spawn(move || {
            let _ = fetch_and_cache_favicon(&host, &fav_dir);
            let _ = proxy_fav.send_event(UserEvent::FaviconReady { host });
        });
    }

    fn push_collections(&self, shell_wv: &WebView) {
        let list = self.storage.list_tab_collections().unwrap_or_default();
        if let Ok(json) = serde_json::to_string(&list) {
            let _ = shell_wv.evaluate_script(&format!(
                "window.__gxSetCollections && window.__gxSetCollections({json});"
            ));
        }
    }

    fn push_crash_reports(&self, shell_wv: &WebView) {
        let list = list_crash_reports(&self.crash_reports_dir);
        if let Ok(json) = serde_json::to_string(&list) {
            let _ = shell_wv.evaluate_script(&format!(
                "window.__gxSetCrashReports && window.__gxSetCrashReports({json});"
            ));
        }
    }

    fn push_vault_state(&mut self, shell_wv: &WebView, message: Option<&str>) {
        let unlocked = self.vault.is_unlocked();
        let entries = if unlocked {
            self.vault.list_public_entries().unwrap_or_default()
        } else {
            Vec::new()
        };
        let remaining_lock_secs = self.vault.remaining_lock_secs();
        let payload = serde_json::json!({
            "exists": self.vault.exists(),
            "unlocked": unlocked,
            "entries": entries,
            "remainingLockSecs": remaining_lock_secs,
            "autoLockSecs": self.vault.auto_lock_secs(),
            "message": message,
        });
        let js = format!("window.__gxSetVaultState && window.__gxSetVaultState({payload});");
        let _ = shell_wv.evaluate_script(&js);
    }

    fn save_current_workspace_tabs(&mut self) {
        let ws = self.workspace_id.clone();
        self.save_workspace_tabs_for(&ws);
    }

    fn save_workspace_tabs_for(&mut self, ws: &str) {
        let records: Vec<SavedTabRecord> = self
            .tabs
            .iter()
            .filter(|t| t.workspace_id == ws && !t.incognito)
            .enumerate()
            .map(|(i, t)| SavedTabRecord {
                workspace_id: t.workspace_id.clone(),
                url: t.url.clone(),
                title: t.title.clone(),
                position: i as i64,
                is_pinned: t.pinned,
            })
            .collect();
        let _ = self.storage.save_tabs(ws, &records);
    }

    fn save_all_workspaces_tabs(&mut self) {
        let mut wss: Vec<String> = self
            .tabs
            .iter()
            .filter(|t| !t.incognito)
            .map(|t| t.workspace_id.clone())
            .collect();
        wss.sort();
        wss.dedup();
        for ws in wss {
            self.save_workspace_tabs_for(&ws);
        }
    }
}



fn start_instance_tcp_server(port_file: &Path, proxy: EventLoopProxy<UserEvent>) -> Result<()> {
    if let Some(parent) = port_file.parent() {
        fs::create_dir_all(parent)?;
    }
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    fs::write(port_file, port.to_string())?;

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() {
                let trimmed = line.trim();
                if let Some(url) = trimmed.strip_prefix("OPEN:") {
                    let _ = proxy.send_event(UserEvent::ExternalOpen(Some(url.to_string())));
                } else {
                    let _ = proxy.send_event(UserEvent::ExternalOpen(None));
                }
            }
        }
    });
    Ok(())
}

fn handle_ipc_command(
    raw: &str,
    state: &mut AppState,
    window: &Window,
    shell_wv: &WebView,
    control_flow: &mut ControlFlow,
) -> Result<()> {
    let cmd: IpcCommand = match serde_json::from_str(raw) {
        Ok(c) => c,
        Err(_) => return Ok(()),
    };

    match cmd {
        IpcCommand::UiReady => {
            state.sync_ui(shell_wv);
            state.push_downloads(shell_wv);
            state.push_theme_presets(shell_wv);
            state.push_extensions(shell_wv);
            state.push_chrome_extensions(shell_wv);
            state.layout_webviews(window, shell_wv)?;
            let needs_onb = state
                .storage
                .get_setting("onboarding_completed")
                .ok()
                .flatten()
                .is_none()
                && state
                    .storage
                    .list_bookmarks()
                    .map(|b| b.is_empty())
                    .unwrap_or(true)
                && !state.vault.exists();
            if needs_onb {
                let _ = shell_wv
                    .evaluate_script("window.__gxOpenOnboarding && window.__gxOpenOnboarding();");
            }
        }
        IpcCommand::WindowDrag => {
            let _ = window.drag_window();
        }
        IpcCommand::WindowMinimize => {
            window.set_minimized(true);
        }
        IpcCommand::WindowMaximize => {
            window.set_maximized(!window.is_maximized());
        }
        IpcCommand::WindowClose => {
            state.save_all_workspaces_tabs();
            *control_flow = ControlFlow::Exit;
        }
        IpcCommand::NewTab => {
            state.create_tab(window, "kontur://newtab", true)?;
            state.save_current_workspace_tabs();
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::OpenWeather => {
            state.overlay_open = false;
            let existing_id = state
                .tabs
                .iter()
                .find(|t| t.workspace_id == state.workspace_id && t.url == "kontur://weather")
                .map(|t| t.id);
            if let Some(tid) = existing_id {
                state.set_active_tab_id(tid);
                state.ensure_tab_webview(window, tid)?;
                state.sync_proxy_active_host();
            } else {
                state.create_tab(window, "kontur://weather", true)?;
            }
            state.save_current_workspace_tabs();
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::CloseTab { tab_id } => {
            let was_active = state.active_tab_id() == Some(tab_id);
            if let Some(closing) = state.tabs.iter().find(|t| t.id == tab_id) {
                if !closing.incognito && !closing.url.starts_with("kontur://") {
                    let stack = state
                        .closed_tabs_by_ws
                        .entry(closing.workspace_id.clone())
                        .or_default();
                    stack.push(SavedTabRecord {
                        workspace_id: closing.workspace_id.clone(),
                        url: closing.url.clone(),
                        title: closing.title.clone(),
                        position: 0,
                        is_pinned: closing.pinned,
                    });
                    if stack.len() > 20 {
                        stack.remove(0);
                    }
                }
            }
            state.tabs.retain(|t| t.id != tab_id);
            if state.split_tab_id == Some(tab_id) {
                state.split_tab_id = None;
                state.split_enabled = false;
            }
            let remaining = state.workspace_tabs_indices();
            if remaining.is_empty() {
                state.create_tab(window, "kontur://newtab", true)?;
            } else if was_active {
                let next_id = state.tabs[remaining[0]].id;
                state.set_active_tab_id(next_id);
                state.ensure_tab_webview(window, next_id)?;
            }
            state.sync_proxy_active_host();
            state.save_current_workspace_tabs();
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::SelectTab { tab_id } => {
            state.set_active_tab_id(tab_id);
            state.ensure_tab_webview(window, tab_id)?;
            state.sync_proxy_active_host();
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::TogglePinTab { tab_id } => {
            if let Some(tab) = state.tabs.iter_mut().find(|t| t.id == tab_id) {
                if !tab.incognito {
                    tab.pinned = !tab.pinned;
                }
            }
            state.sort_workspace_tabs();
            state.save_current_workspace_tabs();
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::ToggleMuteTab { tab_id } => {
            if let Some(idx) = state.tabs.iter().position(|t| t.id == tab_id) {
                let next = !state.tabs[idx].muted;
                state.tabs[idx].muted = next;
                let host_opt = Url::parse(&state.tabs[idx].url)
                    .ok()
                    .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
                    .filter(|h| h != "kontur.newtab" && h != "kontur.weather");
                if let Some(host) = host_opt {
                    let _ = state.storage.upsert_site_rule(&SiteRule {
                        host,
                        force_dark: None,
                        shield_enabled: None,
                        muted: Some(next),
                    });
                }
                if let Some(wv) = &state.tabs[idx].webview {
                    let _ = wv.evaluate_script(&format!(
                        "window.__gxSetMuted && window.__gxSetMuted({next});"
                    ));
                }
                state.sync_ui(shell_wv);
                show_toast(
                    shell_wv,
                    if next { "Звук вкладки выключен" } else { "Звук вкладки включён" },
                );
            }
        }
        IpcCommand::DuplicateTab { tab_id } => {
            if let Some((url, incog)) = state
                .tabs
                .iter()
                .find(|t| t.id == tab_id)
                .map(|t| (t.url.clone(), t.incognito))
            {
                state.create_tab_with_mode(window, &url, true, incog)?;
                state.save_current_workspace_tabs();
                state.sync_ui(shell_wv);
                state.layout_webviews(window, shell_wv)?;
            }
        }
        IpcCommand::ReloadTab { tab_id } => {
            state.ensure_tab_webview(window, tab_id)?;
            if let Some(tab) = state.tabs.iter_mut().find(|t| t.id == tab_id) {
                tab.loading = !is_internal_loading_exempt(&tab.url);
                if let Some(wv) = &tab.webview {
                    let _ = wv.evaluate_script("window.location.reload();");
                }
            }
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::SleepTab { tab_id } => {
            let active_id = state.active_tab_id();
            let split_id = if state.split_enabled {
                state.split_tab_id
            } else {
                None
            };
            if let Some(tab) = state.tabs.iter_mut().find(|t| t.id == tab_id) {
                if Some(tab.id) != active_id && Some(tab.id) != split_id && !tab.pinned {
                    tab.webview = None;
                    tab.sleeping = true;
                }
            }
            state.sync_ui(shell_wv);
        }
        IpcCommand::CloseOtherTabs { tab_id } => {
            if let Some(target_ws) = state
                .tabs
                .iter()
                .find(|t| t.id == tab_id)
                .map(|t| t.workspace_id.clone())
            {
                for closing in state.tabs.iter().filter(|t| {
                    t.workspace_id == target_ws && t.id != tab_id && !t.pinned && !t.incognito
                }) {
                    if !closing.url.starts_with("kontur://") {
                        let stack = state
                            .closed_tabs_by_ws
                            .entry(target_ws.clone())
                            .or_default();
                        stack.push(SavedTabRecord {
                            workspace_id: target_ws.clone(),
                            url: closing.url.clone(),
                            title: closing.title.clone(),
                            position: 0,
                            is_pinned: false,
                        });
                        if stack.len() > 20 {
                            stack.remove(0);
                        }
                    }
                }
                state.tabs.retain(|t| {
                    t.workspace_id != target_ws || t.id == tab_id || t.pinned
                });
                if let Some(sid) = state.split_tab_id {
                    if !state.tabs.iter().any(|t| t.id == sid) {
                        state.split_tab_id = None;
                        state.split_enabled = false;
                    }
                }
                state.set_active_tab_id(tab_id);
                state.ensure_tab_webview(window, tab_id)?;
                state.sync_proxy_active_host();
                state.save_current_workspace_tabs();
                state.sync_ui(shell_wv);
                state.layout_webviews(window, shell_wv)?;
            }
        }
        IpcCommand::CloseTabsToRight { tab_id } => {
            let target_ws = state.workspace_id.clone();
            let to_close_ids: HashSet<u64> = close_tabs_to_right_ids(
                &state.tabs,
                &target_ws,
                tab_id,
                |t| t.id,
                |t| &t.workspace_id,
                |t| t.pinned,
            )
            .into_iter()
            .collect();
            if !to_close_ids.is_empty() {
                for closing in state.tabs.iter().filter(|t| to_close_ids.contains(&t.id)) {
                    if !closing.incognito && !closing.url.starts_with("kontur://") {
                        let stack = state
                            .closed_tabs_by_ws
                            .entry(target_ws.clone())
                            .or_default();
                        stack.push(SavedTabRecord {
                            workspace_id: target_ws.clone(),
                            url: closing.url.clone(),
                            title: closing.title.clone(),
                            position: 0,
                            is_pinned: false,
                        });
                        if stack.len() > 20 {
                            stack.remove(0);
                        }
                    }
                }
                let active_was_closed = state
                    .active_tab_id()
                    .map(|aid| to_close_ids.contains(&aid))
                    .unwrap_or(false);
                state.tabs.retain(|t| !to_close_ids.contains(&t.id));
                if let Some(sid) = state.split_tab_id {
                    if to_close_ids.contains(&sid) {
                        state.split_tab_id = None;
                        state.split_enabled = false;
                    }
                }
                if active_was_closed {
                    state.set_active_tab_id(tab_id);
                    state.ensure_tab_webview(window, tab_id)?;
                }
                state.sync_proxy_active_host();
                state.save_current_workspace_tabs();
                state.sync_ui(shell_wv);
                state.layout_webviews(window, shell_wv)?;
                show_toast(shell_wv, &format!("Закрыто вкладок справа: {}", to_close_ids.len()));
            }
        }
        IpcCommand::ReopenClosedTab => {
            let ws = state.workspace_id.clone();
            if let Some(rec) = state
                .closed_tabs_by_ws
                .get_mut(&ws)
                .and_then(|s| s.pop())
            {
                state.create_tab_full(
                    window,
                    &rec.url,
                    true,
                    false,
                    rec.is_pinned,
                    Some(rec.title),
                )?;
                state.save_current_workspace_tabs();
                state.sync_ui(shell_wv);
                state.layout_webviews(window, shell_wv)?;
                show_toast(shell_wv, "Вкладка восстановлена");
            }
        }
        IpcCommand::ReorderTab {
            tab_id,
            target_tab_id,
        } => {
            let ws = state.workspace_id.clone();
            let moved = reorder_tabs_in_vec(
                &mut state.tabs,
                &ws,
                tab_id,
                target_tab_id,
                |t| t.id,
                |t| &t.workspace_id,
                |t| t.pinned,
            );
            if moved {
                state.save_current_workspace_tabs();
                state.sync_ui(shell_wv);
            }
        }
        IpcCommand::NewIncognitoTab => {
            state.overlay_open = false;
            state.create_tab_with_mode(window, "kontur://newtab", true, true)?;
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::SetZoom { delta, reset } => {
            if let Some(idx) = state.active_tab_index() {
                let next_zoom = if reset {
                    1.0
                } else {
                    (state.tabs[idx].zoom + delta).clamp(0.5, 2.5)
                };
                state.tabs[idx].zoom = next_zoom;
                if let Some(wv) = &state.tabs[idx].webview {
                    let _ = wv.zoom(next_zoom);
                }
                state.sync_ui(shell_wv);
            }
        }
        IpcCommand::FindInPage { query, backwards } => {
            state.last_find_query = query.clone();
            if let Some(idx) = state.active_tab_index() {
                if let Some(wv) = &state.tabs[idx].webview {
                    let q_json = serde_json::to_string(&query).unwrap_or_else(|_| "\"\"".to_string());
                    let back_flag = if backwards { "true" } else { "false" };
                    let js = format!("window.find({q_json}, false, {back_flag}, true, false, false, false);");
                    let _ = wv.evaluate_script(&js);
                }
            }
        }
        IpcCommand::PrintPage => {
            if let Some(idx) = state.active_tab_index() {
                if let Some(wv) = &state.tabs[idx].webview {
                    let _ = wv.print();
                }
            }
        }
        IpcCommand::ClearBrowserData {
            history,
            bookmarks,
            notes,
            rules,
            downloads,
        } => {
            let _ = state.storage.clear_browser_data(history, bookmarks, notes, rules);
            if downloads {
                let _ = state.storage.clear_downloads();
                state.downloads.clear();
                state.push_downloads(shell_wv);
            }
            state.sync_ui(shell_wv);
            state.push_bookmarks(shell_wv, None);
            state.layout_webviews(window, shell_wv)?;
            let _ = shell_wv.evaluate_script(
                "window.__gxSetClearStatus && window.__gxSetClearStatus('Выбранные данные очищены');",
            );
        }
        IpcCommand::ExtensionsList => {
            state.push_extensions(shell_wv);
            state.push_chrome_extensions(shell_wv);
            state.push_extensions_catalog(shell_wv);
        }
        IpcCommand::ExtensionAdd {
            name,
            match_pattern,
            code,
        } => {
            let _ = state.storage.add_user_script(&name, &match_pattern, &code);
            state.push_extensions(shell_wv);
        }
        IpcCommand::ExtensionToggle { id } => {
            let _ = state.storage.toggle_user_script(id);
            state.push_extensions(shell_wv);
        }
        IpcCommand::ExtensionDelete { id } => {
            let _ = state.storage.delete_user_script(id);
            state.push_extensions(shell_wv);
        }
        IpcCommand::ExtensionsCatalog => {
            state.push_extensions_catalog(shell_wv);
        }
        IpcCommand::ChromeExtensionsList => {
            state.push_chrome_extensions(shell_wv);
        }
        IpcCommand::ExtensionInstallStore { input } => {
            let Some((source, id)) = parse_store_extension_input(&input) else {
                show_toast(
                    shell_wv,
                    "Вставьте ссылку из Chrome Web Store / Edge Add-ons или 32-символьный ID",
                );
                return Ok(());
            };
            show_toast(shell_wv, "Скачивание и распаковка расширения...");
            let ext_root = state.extensions_dir.clone();
            let proxy_ext = state.proxy.clone();
            std::thread::spawn(move || {
                let res = install_from_store_id(&ext_root, source, &id).map_err(|e| e.to_string());
                let _ = proxy_ext.send_event(UserEvent::ExtensionInstallDone(res));
            });
        }
        IpcCommand::ExtensionPickLocal => {
            let ext_root = state.extensions_dir.clone();
            let proxy_ext = state.proxy.clone();
            std::thread::spawn(move || {
                let res = match pick_extension_file_dialog() {
                    Ok(Some(path)) => {
                        install_from_local_path(&ext_root, &path).map_err(|e| e.to_string())
                    }
                    Ok(None) => return,
                    Err(e) => Err(e.to_string()),
                };
                let _ = proxy_ext.send_event(UserEvent::ExtensionInstallDone(res));
            });
        }
        IpcCommand::ExtensionInstallLocal { path } => {
            let p = PathBuf::from(path.trim());
            let ext_root = state.extensions_dir.clone();
            let proxy_ext = state.proxy.clone();
            std::thread::spawn(move || {
                let res = install_from_local_path(&ext_root, &p).map_err(|e| e.to_string());
                let _ = proxy_ext.send_event(UserEvent::ExtensionInstallDone(res));
            });
        }
        IpcCommand::ExtensionSetEnabled { id, enabled } => {
            match set_extension_enabled(&state.extensions_dir, &id, enabled) {
                Ok(()) => {
                    state.push_chrome_extensions(shell_wv);
                    show_toast(
                        shell_wv,
                        if enabled {
                            "Расширение включено (применится к новым вкладкам / после перезапуска)"
                        } else {
                            "Расширение выключено (применится после перезапуска)"
                        },
                    );
                }
                Err(e) => show_toast(shell_wv, &format!("Ошибка: {e}")),
            }
        }
        IpcCommand::ExtensionUninstall { id } => {
            match delete_extension(&state.extensions_dir, &id) {
                Ok(()) => {
                    state.push_chrome_extensions(shell_wv);
                    show_toast(shell_wv, "Расширение удалено");
                }
                Err(e) => show_toast(shell_wv, &format!("Ошибка удаления: {e}")),
            }
        }
        IpcCommand::ExtensionOpen { id, target } => {
            let list = list_installed_extensions(&state.extensions_dir);
            let Some(ext) = list.into_iter().find(|e| e.id == id) else {
                show_toast(shell_wv, "Расширение не найдено");
                return Ok(());
            };
            if !ext.enabled {
                show_toast(shell_wv, "Расширение выключено — включите его в менеджере");
                return Ok(());
            }
            let page_opt = if target.as_deref() == Some("options") {
                ext.options_page.as_ref().or(ext.popup_page.as_ref())
            } else {
                ext.popup_page.as_ref().or(ext.options_page.as_ref())
            };
            let Some(page) = page_opt else {
                show_toast(
                    shell_wv,
                    &format!(
                        "«{}» работает автоматически в фоне на сайтах (окна настроек нет)",
                        ext.name
                    ),
                );
                return Ok(());
            };
            let profile_dir = state
                .policy
                .workspace_profile_dir(&state.profiles_dir, &state.workspace_id)?;
            let Some(runtime_id) = resolve_runtime_extension_id(&profile_dir, &ext) else {
                show_toast(
                    shell_wv,
                    "Откройте любую веб-вкладку (чтобы WebView2 подгрузил расширение) и повторите",
                );
                return Ok(());
            };
            let rel = page.trim_start_matches('/');
            let ext_url = format!("chrome-extension://{runtime_id}/{rel}");
            state.overlay_open = false;
            state.create_tab_full(window, &ext_url, true, false, false, Some(ext.name))?;
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::Navigate { url } => {
            state.overlay_open = false;
            let resolved = resolve_ru_omnibox_with_engine(&url, &state.search_engine);
            let (final_url, badge) = state.evaluate_url_with_policy(&resolved);
            if let Some(idx) = state.active_tab_index() {
                let tid = state.tabs[idx].id;
                state.ensure_tab_webview(window, tid)?;
                state.tabs[idx].url = final_url.clone();
                state.tabs[idx].badge = badge;
                state.tabs[idx].loading = !is_internal_loading_exempt(&final_url);
                state.sync_proxy_active_host();
                state.sync_ui(shell_wv);
                state.layout_webviews(window, shell_wv)?;
                if let Some(wv) = &state.tabs[idx].webview {
                    let _ = wv.set_visible(true);
                    wv.load_url(&final_url)?;
                    let _ = wv.focus();
                }
            } else {
                state.sync_ui(shell_wv);
                state.layout_webviews(window, shell_wv)?;
            }
        }
        IpcCommand::OmniboxSuggest { query } => {
            let q = query.trim();
            let ql = q.to_lowercase();
            let mut seen: HashSet<String> = HashSet::new();
            let mut suggestions: Vec<OmniboxSuggestion> = Vec::new();

            if !q.is_empty() {
                for tab in state
                    .tabs
                    .iter()
                    .filter(|t| t.workspace_id == state.workspace_id && !t.url.starts_with("kontur://"))
                {
                    let matches = tab.title.to_lowercase().contains(&ql)
                        || tab.url.to_lowercase().contains(&ql);
                    if matches && seen.insert(tab.url.to_ascii_lowercase()) {
                        suggestions.push(OmniboxSuggestion {
                            kind: "tab".to_string(),
                            title: tab.title.clone(),
                            url: tab.url.clone(),
                            tab_id: Some(tab.id),
                        });
                        if suggestions.len() >= 3 {
                            break;
                        }
                    }
                }

                let mut bm_count = 0usize;
                for bm in state.storage.list_bookmarks().unwrap_or_default() {
                    let matches = bm.title.to_lowercase().contains(&ql)
                        || bm.url.to_lowercase().contains(&ql);
                    if matches && seen.insert(bm.url.to_ascii_lowercase()) {
                        suggestions.push(OmniboxSuggestion {
                            kind: "bookmark".to_string(),
                            title: bm.title,
                            url: bm.url,
                            tab_id: None,
                        });
                        bm_count += 1;
                        if bm_count >= 4 || suggestions.len() >= 10 {
                            break;
                        }
                    }
                }
            }

            if suggestions.len() < 10 {
                for h in state.storage.search_history(q, 8).unwrap_or_default() {
                    if h.url.starts_with("kontur://") {
                        continue;
                    }
                    if seen.insert(h.url.to_ascii_lowercase()) {
                        suggestions.push(OmniboxSuggestion {
                            kind: "history".to_string(),
                            title: h.title,
                            url: h.url,
                            tab_id: None,
                        });
                        if suggestions.len() >= 10 {
                            break;
                        }
                    }
                }
            }

            if let Ok(json) = serde_json::to_string(&suggestions) {
                let _ = shell_wv.evaluate_script(&format!(
                    "window.__gxSetOmniboxSuggestions && window.__gxSetOmniboxSuggestions({json});"
                ));
            }
        }
        IpcCommand::NavBack => {
            if let Some(idx) = state.active_tab_index() {
                if let Some(wv) = &state.tabs[idx].webview {
                    let _ = wv.evaluate_script("window.history.back();");
                }
            }
        }
        IpcCommand::NavForward => {
            if let Some(idx) = state.active_tab_index() {
                if let Some(wv) = &state.tabs[idx].webview {
                    let _ = wv.evaluate_script("window.history.forward();");
                }
            }
        }
        IpcCommand::NavReload => {
            if let Some(idx) = state.active_tab_index() {
                state.tabs[idx].loading = !is_internal_loading_exempt(&state.tabs[idx].url);
                if let Some(wv) = &state.tabs[idx].webview {
                    let _ = wv.evaluate_script("window.location.reload();");
                }
                state.sync_ui(shell_wv);
            }
        }
        IpcCommand::NavStop => {
            if let Some(idx) = state.active_tab_index() {
                if let Some(wv) = &state.tabs[idx].webview {
                    let _ = wv.evaluate_script("window.stop();");
                }
                state.tabs[idx].loading = false;
                state.sync_ui(shell_wv);
            }
        }
        IpcCommand::SwitchWorkspace { workspace_id } => {
            let exists_in_db = state
                .storage
                .list_workspaces()
                .unwrap_or_default()
                .iter()
                .any(|w| w.id == workspace_id);
            if exists_in_db
                && state
                    .policy
                    .workspace_profile_dir(&state.profiles_dir, &workspace_id)
                    .is_ok()
            {
                state.save_current_workspace_tabs();
                state.workspace_id = workspace_id.clone();
                let _ = state.storage.set_setting("active_workspace", &workspace_id);
                state.split_enabled = false;
                state.split_tab_id = None;

                if state.workspace_tabs_indices().is_empty() {
                    let saved = state.storage.load_tabs(&workspace_id).unwrap_or_default();
                    if saved.is_empty() {
                        state.create_tab(window, "kontur://newtab", true)?;
                    } else {
                        for (i, rec) in saved.into_iter().enumerate() {
                            state.create_tab_full(
                                window,
                                &rec.url,
                                i == 0,
                                false,
                                rec.is_pinned,
                                Some(rec.title),
                            )?;
                        }
                    }
                } else if state.active_tab_id().is_none() {
                    if let Some(&first_idx) = state.workspace_tabs_indices().first() {
                        let first_id = state.tabs[first_idx].id;
                        state.set_active_tab_id(first_id);
                    }
                }
                if let Some(aid) = state.active_tab_id() {
                    state.ensure_tab_webview(window, aid)?;
                }
                state.sync_proxy_active_host();
                state.sync_ui(shell_wv);
                state.layout_webviews(window, shell_wv)?;
            }
        }
        IpcCommand::SetTabLayout { layout } => {
            let clean_layout = if layout == "vertical" {
                "vertical".to_string()
            } else {
                "top".to_string()
            };
            state.tab_layout = clean_layout.clone();
            state.ui_settings.tab_layout = clean_layout;
            if let Ok(raw) = serde_json::to_string(&state.ui_settings) {
                let _ = state.storage.set_setting("ui_settings", &raw);
            }
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::SetSearchEngine { engine } => {
            state.search_engine = match engine.as_str() {
                "google" | "wildberries" | "ozon" | "yandex" | "duckduckgo" => engine,
                _ => "google".to_string(),
            };
            let _ = state
                .storage
                .set_setting("search_engine", &state.search_engine);
            state.sync_ui(shell_wv);
            state.push_newtab_data_to_tabs();
        }
        IpcCommand::ToggleBookmarksBar => {
            state.bookmarks_bar_visible = !state.bookmarks_bar_visible;
            let _ = state.storage.set_setting(
                "bookmarks_bar_visible",
                if state.bookmarks_bar_visible { "true" } else { "false" },
            );
            if state.bookmarks_bar_visible && !state.effective_bookmarks_bar_visible() {
                show_toast(
                    shell_wv,
                    "Панель закладок появится автоматически после добавления первой закладки (★)",
                );
            }
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::ToggleSidePanel { id } => {
            if state.active_panel_id.as_deref() == Some(id.as_str()) {
                state.active_panel_id = None;
            } else {
                if !state.side_panels.contains_key(&id) {
                    if let Some(preset) = runet_side_panel_presets().into_iter().find(|p| p.id == id) {
                        let wv = state.build_panel_webview(window, &preset)?;
                        state.side_panels.insert(id.clone(), wv);
                    }
                }
                state.active_panel_id = Some(id);
            }
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::PanelToggleWidth => {
            state.side_panel_wide = !state.side_panel_wide;
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::PanelToggleZoom => {
            state.side_panel_zoom = if state.side_panel_zoom < 0.95 { 1.0 } else { 0.85 };
            let z = state.side_panel_zoom;
            for pwv in state.side_panels.values() {
                let _ = pwv.zoom(z);
            }
            state.sync_ui(shell_wv);
        }
        IpcCommand::PanelReload => {
            if let Some(pid) = state.active_panel_id.as_deref() {
                if let Some(pwv) = state.side_panels.get(pid) {
                    let _ = pwv.evaluate_script("window.location.reload();");
                }
            }
        }
        IpcCommand::PanelOpenInTab => {
            if let Some(pid) = state.active_panel_id.take() {
                if let Some(preset) = runet_side_panel_presets().into_iter().find(|p| p.id == pid) {
                    state.create_tab(window, preset.url, true)?;
                }
                state.sync_ui(shell_wv);
                state.layout_webviews(window, shell_wv)?;
            }
        }
        IpcCommand::PanelClose => {
            state.active_panel_id = None;
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::ToggleSplitView => {
            if state.split_enabled {
                state.split_enabled = false;
                state.split_tab_id = None;
            } else {
                let active = state.active_tab_id();
                let other = state
                    .tabs
                    .iter()
                    .find(|t| t.workspace_id == state.workspace_id && Some(t.id) != active)
                    .map(|t| t.id);
                let second_id = match other {
                    Some(id) => id,
                    None => state.create_tab(window, "kontur://newtab", false)?,
                };
                state.ensure_tab_webview(window, second_id)?;
                state.split_tab_id = Some(second_id);
                state.split_enabled = true;
            }
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::OpenInSplitView { tab_id } => {
            if let Some(active) = state.active_tab_id() {
                if active != tab_id {
                    state.ensure_tab_webview(window, tab_id)?;
                    state.split_tab_id = Some(tab_id);
                    state.split_enabled = true;
                    state.sync_ui(shell_wv);
                    state.layout_webviews(window, shell_wv)?;
                }
            }
        }
        IpcCommand::SwapSplitTabs => {
            if state.split_enabled {
                if let (Some(a), Some(b)) = (state.active_tab_id(), state.split_tab_id) {
                    state.set_active_tab_id(b);
                    state.split_tab_id = Some(a);
                    state.sync_proxy_active_host();
                    state.sync_ui(shell_wv);
                    state.layout_webviews(window, shell_wv)?;
                }
            }
        }
        IpcCommand::SleepBackgroundTabs => {
            let active_id = state.active_tab_id();
            let split_id = if state.split_enabled {
                state.split_tab_id
            } else {
                None
            };
            for tab in &mut state.tabs {
                if Some(tab.id) != active_id && Some(tab.id) != split_id && !tab.pinned {
                    tab.webview = None;
                    tab.sleeping = true;
                }
            }
            state.sync_ui(shell_wv);
        }
        IpcCommand::ToggleStreamMode => {
            state.stream_mode = !state.stream_mode;
            state.sync_ui(shell_wv);
        }
        IpcCommand::OverlayChanged { open } => {
            state.overlay_open = open;
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::ShieldRefresh => {
            state.sync_ui(shell_wv);
            state.push_shield_details(shell_wv);
        }
        IpcCommand::ToggleAdblock => {
            let next_enabled = if let Ok(mut guard) = state.adblocker.write() {
                guard.enabled = !guard.enabled;
                guard.enabled
            } else {
                true
            };
            let _ = state.storage.set_setting(
                "adblock_enabled",
                if next_enabled { "true" } else { "false" },
            );
            if let Some(aid) = state.active_tab_id() {
                state.apply_page_scripts_for_tab(aid);
            }
            state.sync_ui(shell_wv);
            state.push_shield_details(shell_wv);
        }
        IpcCommand::ToggleHttpsOnly => {
            state.policy.allow_http_upgrade = !state.policy.allow_http_upgrade;
            let _ = state.storage.set_setting(
                "https_only_upgrade",
                if state.policy.allow_http_upgrade { "true" } else { "false" },
            );
            state.sync_ui(shell_wv);
            state.push_shield_details(shell_wv);
        }
        IpcCommand::ShieldAllowHost { host } => {
            let res = if let Ok(mut guard) = state.adblocker.write() {
                guard.add_custom_exception(&host)
            } else {
                Ok(())
            };
            match res {
                Ok(()) => {
                    state.push_shield_details(shell_wv);
                    show_toast(shell_wv, &format!("Разрешено в Щите: {host}"));
                }
                Err(e) => show_toast(shell_wv, &format!("Ошибка: {e}")),
            }
        }
        IpcCommand::ShieldBlockHost { host } => {
            let res = if let Ok(mut guard) = state.adblocker.write() {
                guard.add_custom_block(&host)
            } else {
                Ok(())
            };
            match res {
                Ok(()) => {
                    state.push_shield_details(shell_wv);
                    show_toast(shell_wv, &format!("Добавлено в блок-лист: {host}"));
                }
                Err(e) => show_toast(shell_wv, &format!("Ошибка: {e}")),
            }
        }
        IpcCommand::ShieldRefreshFilters => {
            show_toast(shell_wv, "Обновление фильтров Щита...");
            let proxy_sh = state.proxy.clone();
            AdBlocker::spawn_background_refresh_with_options(
                Arc::clone(&state.adblocker),
                true,
                move |total| {
                    let _ = proxy_sh.send_event(UserEvent::FiltersRefreshed(total));
                },
            );
        }
        IpcCommand::ToggleSiteForceDark => {
            if let Some(host) = state.active_host() {
                let current = state
                    .storage
                    .get_site_rule(&host)
                    .ok()
                    .flatten()
                    .and_then(|r| r.force_dark)
                    .unwrap_or(false);
                let next = !current;
                let _ = state.storage.upsert_site_rule(&SiteRule {
                    host,
                    force_dark: Some(next),
                    shield_enabled: None,
                    muted: None,
                });
                if let Some(idx) = state.active_tab_index() {
                    if let Some(wv) = &state.tabs[idx].webview {
                        let _ = wv.evaluate_script(&format!(
                            "window.__gxSetForceDark && window.__gxSetForceDark({next});"
                        ));
                    }
                }
                state.sync_ui(shell_wv);
            }
        }
        IpcCommand::ToggleSiteShield => {
            if let Some(host) = state.active_host() {
                let current = state
                    .storage
                    .get_site_rule(&host)
                    .ok()
                    .flatten()
                    .and_then(|r| r.shield_enabled)
                    .unwrap_or(true);
                let next = !current;
                let _ = state.storage.upsert_site_rule(&SiteRule {
                    host: host.clone(),
                    force_dark: None,
                    shield_enabled: Some(next),
                    muted: None,
                });
                if let Ok(mut guard) = state.shield_disabled_hosts.write() {
                    if next {
                        guard.remove(&host);
                    } else {
                        guard.insert(host);
                    }
                }
                if let Some(aid) = state.active_tab_id() {
                    state.apply_page_scripts_for_tab(aid);
                }
                state.sync_ui(shell_wv);
            }
        }
        IpcCommand::CheckMintsifry => {
            let _ = shell_wv.evaluate_script(
                "window.__gxSetCertStatus && window.__gxSetCertStatus({\"trusted\":true,\"details\":\"Проверка корневого сертификата Минцифры...\"});",
            );
            let proxy_cert = state.proxy.clone();
            std::thread::spawn(move || {
                let status = check_mintsifry_cert_status();
                let _ = proxy_cert.send_event(UserEvent::MintsifryChecked(status));
            });
        }
        IpcCommand::SearchHistory { query } => {
            let items = state.storage.search_history(&query, 30).unwrap_or_default();
            if let Ok(json) = serde_json::to_string(&items) {
                let _ = shell_wv.evaluate_script(&format!(
                    "window.__gxSetHistory && window.__gxSetHistory({json});"
                ));
            }
        }
        IpcCommand::ToggleBookmark => {
            if let Some(idx) = state.active_tab_index() {
                let url = state.tabs[idx].url.clone();
                let title = state.tabs[idx].title.clone();
                if state.storage.is_bookmarked(&url) {
                    let _ = state.storage.remove_bookmark(&url);
                } else {
                    let _ = state.storage.add_bookmark(&url, &title, "Избранное", false);
                }
                state.sync_ui(shell_wv);
                state.push_bookmarks(shell_wv, None);
                state.layout_webviews(window, shell_wv)?;
            }
        }
        IpcCommand::AddReadLater => {
            if let Some(idx) = state.active_tab_index() {
                let url = state.tabs[idx].url.clone();
                let title = state.tabs[idx].title.clone();
                let _ = state.storage.add_bookmark(&url, &title, "Прочитать позже", true);
                state.sync_ui(shell_wv);
                state.push_bookmarks(shell_wv, Some("Добавлено в «Прочитать позже»"));
            }
        }
        IpcCommand::BookmarksList => {
            state.push_bookmarks(shell_wv, None);
        }
        IpcCommand::RemoveBookmark { url } => {
            let _ = state.storage.remove_bookmark(&url);
            state.sync_ui(shell_wv);
            state.push_bookmarks(shell_wv, None);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::ImportBookmarks { path } => {
            match state.storage.auto_import_browser_bookmarks(path.as_deref()) {
                Ok((count, sources)) => {
                    let msg = if sources.is_empty() {
                        "Файлы Bookmarks не найдены (укажите путь вручную)".to_string()
                    } else {
                        format!("Импортировано {count} закладок ({})", sources.join(", "))
                    };
                    state.sync_ui(shell_wv);
                    state.push_bookmarks(shell_wv, Some(&msg));
                    state.layout_webviews(window, shell_wv)?;
                }
                Err(e) => {
                    let msg = format!("Ошибка импорта: {e}");
                    state.push_bookmarks(shell_wv, Some(&msg));
                }
            }
        }
        IpcCommand::DownloadsList => {
            state.push_downloads(shell_wv);
        }
        IpcCommand::OpenDownloadFile { path, confirmed } => {
            #[cfg(windows)]
            {
                let p = PathBuf::from(&path);
                if !p.is_file() {
                    show_toast(shell_wv, "Файл больше не найден на диске");
                } else if is_risky_download_name(&path) && confirmed != Some(true) {
                    show_toast(
                        shell_wv,
                        "Потенциально опасный файл: подтвердите запуск в окне загрузок",
                    );
                } else {
                    let _ = std::process::Command::new("explorer").arg(&p).spawn();
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (path, confirmed);
            }
        }
        IpcCommand::OpenDownloadFolder { path } => {
            #[cfg(windows)]
            {
                let p = PathBuf::from(&path);
                if p.exists() {
                    let _ = std::process::Command::new("explorer")
                        .arg(format!("/select,{}", p.display()))
                        .spawn();
                } else {
                    let _ = std::process::Command::new("explorer")
                        .arg(&state.downloads_dir)
                        .spawn();
                }
            }
            #[cfg(not(windows))]
            {
                let _ = path;
            }
        }
        IpcCommand::DeleteDownload { path } => {
            let _ = state.storage.delete_download_by_path(&path);
            state.downloads.retain(|d| d.path != path);
            state.push_downloads(shell_wv);
        }
        IpcCommand::ToggleReaderMode => {
            if let Some(idx) = state.active_tab_index() {
                if let Some(wv) = &state.tabs[idx].webview {
                    let reader_js = r#"(function(){
                        var ex = document.getElementById('gx-reader-overlay');
                        if (ex) { ex.remove(); return; }
                        var prefs = { theme: 'dark', size: 19 };
                        try {
                            var saved = JSON.parse(localStorage.getItem('gx_reader_prefs') || '{}');
                            if (saved.theme) prefs.theme = saved.theme;
                            if (saved.size >= 14 && saved.size <= 32) prefs.size = saved.size;
                        } catch(_) {}
                        var themes = {
                            dark:  { bg: '#12141a', fg: '#e8e6e3', accent: '#6b9eff', bar: '#181b22', border: '#2a303c' },
                            sepia: { bg: '#f4ecd8', fg: '#3b2f20', accent: '#8b4513', bar: '#e8dcc2', border: '#cfbfa0' },
                            light: { bg: '#ffffff', fg: '#1d1f23', accent: '#1a6dff', bar: '#f1f3f5', border: '#d8dee6' }
                        };
                        var src = document.querySelector('article') || document.querySelector('main') || document.body;
                        var ov = document.createElement('div');
                        ov.id = 'gx-reader-overlay';
                        ov.style.cssText = 'position:fixed;inset:0;z-index:2147483647;overflow-y:auto;padding:72px 24px 56px;font-family:Georgia,serif;';
                        var bar = document.createElement('div');
                        bar.style.cssText = 'position:fixed;top:14px;right:24px;display:flex;gap:8px;align-items:center;padding:6px 10px;border-radius:10px;font-family:system-ui,sans-serif;font-size:13px;z-index:1;';
                        var box = document.createElement('div');
                        box.style.cssText = 'max-width:740px;margin:0 auto;line-height:1.75;';
                        var h = document.createElement('h1');
                        h.textContent = document.title;
                        h.style.cssText = 'font-size:30px;margin-bottom:24px;font-family:system-ui,sans-serif;';
                        function applyPrefs() {
                            var t = themes[prefs.theme] || themes.dark;
                            ov.style.background = t.bg;
                            ov.style.color = t.fg;
                            h.style.color = t.accent;
                            box.style.fontSize = prefs.size + 'px';
                            bar.style.background = t.bar;
                            bar.style.border = '1px solid ' + t.border;
                            Array.from(bar.querySelectorAll('button')).forEach(function(b){
                                b.style.background = t.bg;
                                b.style.color = t.fg;
                                b.style.border = '1px solid ' + t.border;
                            });
                            try { localStorage.setItem('gx_reader_prefs', JSON.stringify(prefs)); } catch(_) {}
                        }
                        function mkBtn(label, onClick) {
                            var b = document.createElement('button');
                            b.textContent = label;
                            b.style.cssText = 'padding:5px 10px;border-radius:6px;cursor:pointer;font:inherit;';
                            b.onclick = onClick;
                            return b;
                        }
                        bar.appendChild(mkBtn('Тёмная', function(){ prefs.theme='dark'; applyPrefs(); }));
                        bar.appendChild(mkBtn('Сепия', function(){ prefs.theme='sepia'; applyPrefs(); }));
                        bar.appendChild(mkBtn('Светлая', function(){ prefs.theme='light'; applyPrefs(); }));
                        bar.appendChild(mkBtn('A−', function(){ prefs.size=Math.max(14, prefs.size-2); applyPrefs(); }));
                        bar.appendChild(mkBtn('A+', function(){ prefs.size=Math.min(32, prefs.size+2); applyPrefs(); }));
                        bar.appendChild(mkBtn('Закрыть', function(){ ov.remove(); }));
                        var body = document.createElement('div');
                        if (src) {
                            var parsed = new DOMParser().parseFromString(src.innerHTML, 'text/html');
                            parsed.body.querySelectorAll('script,style,aside,nav,iframe,object,embed,form,noscript').forEach(function(el){ el.remove(); });
                            parsed.body.querySelectorAll('*').forEach(function(el){
                                Array.from(el.attributes).forEach(function(attr){
                                    var name = attr.name.toLowerCase();
                                    var val = (attr.value || '').trim().toLowerCase();
                                    if (name.startsWith('on') || ((name === 'href' || name === 'src') && val.startsWith('javascript:'))) {
                                        el.removeAttribute(attr.name);
                                    }
                                });
                            });
                            while (parsed.body.firstChild) {
                                body.appendChild(document.adoptNode(parsed.body.firstChild));
                            }
                        }
                        box.appendChild(h);
                        box.appendChild(body);
                        ov.appendChild(bar);
                        ov.appendChild(box);
                        applyPrefs();
                        document.body.appendChild(ov);
                    })();"#;
                    let _ = wv.evaluate_script(reader_js);
                }
            }
        }
        IpcCommand::TogglePip => {
            if let Some(idx) = state.active_tab_index() {
                if let Some(wv) = &state.tabs[idx].webview {
                    let pip_js = r#"(function(){
                        if (document.pictureInPictureElement) {
                            document.exitPictureInPicture().catch(function(){});
                            return;
                        }
                        var v = document.querySelector('video');
                        if (v && v.requestPictureInPicture) {
                            v.requestPictureInPicture().catch(function(){});
                        }
                    })();"#;
                    let _ = wv.evaluate_script(pip_js);
                }
            }
        }
        IpcCommand::GetDomainNote => {
            let host = state.active_host().unwrap_or_else(|| "kontur.newtab".to_string());
            let note = state.storage.get_domain_note(&host).unwrap_or_default();
            let payload = serde_json::json!({ "host": host, "note": note, "status": "Загружено" });
            let _ = shell_wv.evaluate_script(&format!(
                "window.__gxSetDomainNote && window.__gxSetDomainNote({payload});"
            ));
        }
        IpcCommand::SaveDomainNote { note } => {
            let host = state.active_host().unwrap_or_else(|| "kontur.newtab".to_string());
            let _ = state.storage.upsert_domain_note(&host, &note);
            let payload = serde_json::json!({ "host": host, "note": note, "status": "Сохранено в SQLite" });
            let _ = shell_wv.evaluate_script(&format!(
                "window.__gxSetDomainNote && window.__gxSetDomainNote({payload});"
            ));
        }
        IpcCommand::CaptureScreenshot => {
            let pos = window.outer_position().unwrap_or_default();
            let size = window.outer_size();
            let downloads_dir = state.downloads_dir.clone();
            let proxy_sc = state.proxy.clone();
            std::thread::spawn(move || {
                let res = capture_window_screenshot_bg(pos, size, &downloads_dir)
                    .map_err(|e| e.to_string());
                let _ = proxy_sc.send_event(UserEvent::ScreenshotCaptured(res));
            });
        }
        IpcCommand::VaultStatus => state.push_vault_state(shell_wv, None),
        IpcCommand::VaultUnlock { password } => match state.vault.create_or_unlock(&password) {
            Ok(()) => {
                state.push_vault_state(shell_wv, Some("Криптосейф открыт"));
                state.sync_ui(shell_wv);
            }
            Err(e) => state.push_vault_state(shell_wv, Some(&format!("Ошибка: {e}"))),
        },
        IpcCommand::VaultLock => {
            state.vault.lock();
            state.push_vault_state(shell_wv, Some("Криптосейф заблокирован"));
            state.sync_ui(shell_wv);
        }
        IpcCommand::VaultSetAutoLock { secs } => {
            let normalized = state.vault.set_auto_lock_secs(secs);
            let _ = state
                .storage
                .set_setting("vault_auto_lock_secs", &normalized.to_string());
            state.vault.touch();
            let message = if normalized == 0 {
                "Автоблокировка сейфа отключена".to_string()
            } else if normalized.is_multiple_of(60) {
                format!("Автоблокировка сейфа: {} мин", normalized / 60)
            } else {
                format!("Автоблокировка сейфа: {normalized} с")
            };
            state.push_vault_state(shell_wv, Some(&message));
        }
        IpcCommand::GeneratePassword { length, symbols } => {
            let pw = generate_password(length.unwrap_or(18), symbols.unwrap_or(true))?;
            if let Ok(json) = serde_json::to_string(&pw) {
                let _ = shell_wv.evaluate_script(&format!(
                    "window.__gxSetGeneratedPassword && window.__gxSetGeneratedPassword({json});"
                ));
            }
        }
        IpcCommand::VaultAdd {
            title,
            origin,
            username,
            password,
            totp_secret,
        } => match state
            .vault
            .add_entry(title, origin, username, password, totp_secret)
        {
            Ok(_) => {
                state.push_vault_state(shell_wv, Some("Запись сохранена"));
                state.sync_ui(shell_wv);
            }
            Err(e) => state.push_vault_state(shell_wv, Some(&format!("Ошибка сохранения: {e}"))),
        },
        IpcCommand::VaultUpdate {
            id,
            title,
            origin,
            username,
            password,
            totp_secret,
        } => match state
            .vault
            .update_entry(&id, title, origin, username, password, totp_secret)
        {
            Ok(_) => {
                state.push_vault_state(shell_wv, Some("Запись обновлена"));
                state.sync_ui(shell_wv);
            }
            Err(e) => state.push_vault_state(shell_wv, Some(&format!("Ошибка обновления: {e}"))),
        },
        IpcCommand::VaultAutofill { id } => {
            if let Some(idx) = state.active_tab_index() {
                let current_url = state.tabs[idx].url.clone();
                match state.vault.autofill_entry_to_tab(&id, &current_url) {
                    Ok(js) => {
                        if let Some(wv) = &state.tabs[idx].webview {
                            let _ = wv.evaluate_script(&js);
                        }
                        show_toast(shell_wv, "Данные автозаполнены");
                    }
                    Err(e) => {
                        state.push_vault_state(shell_wv, Some(&format!("Отклонено: {e}")));
                    }
                }
            }
        }
        IpcCommand::VaultQuickAutofill => {
            if !state.vault.is_unlocked() {
                let _ = shell_wv.focus();
                let _ = shell_wv.evaluate_script("window.__gxOpenVault && window.__gxOpenVault();");
                show_toast(shell_wv, "Откройте криптосейф для автозаполнения");
            } else if let Some(idx) = state.active_tab_index() {
                let current_url = state.tabs[idx].url.clone();
                match state.vault.autofill_first_for_url(&current_url) {
                    Ok((js, totp_opt, title)) => {
                        if let Some(wv) = &state.tabs[idx].webview {
                            let _ = wv.evaluate_script(&js);
                        }
                        if let Some(code) = totp_opt {
                            let _ = copy_secret_with_auto_clear(code);
                            show_toast(
                                shell_wv,
                                &format!("Автозаполнено: {title} · 2FA скопирован"),
                            );
                        } else {
                            show_toast(shell_wv, &format!("Автозаполнено: {title}"));
                        }
                    }
                    Err(e) => {
                        show_toast(shell_wv, &format!("{e}"));
                    }
                }
            }
        }
        IpcCommand::VaultCopyPassword { id } => match state.vault.get_password_for_copy(&id) {
            Ok(secret) => match copy_secret_with_auto_clear(secret) {
                Ok(()) => state.push_vault_state(shell_wv, Some("Пароль скопирован (очистится через 20с)")),
                Err(e) => state.push_vault_state(shell_wv, Some(&format!("Ошибка: {e}"))),
            },
            Err(e) => state.push_vault_state(shell_wv, Some(&format!("Ошибка: {e}"))),
        },
        IpcCommand::VaultDelete { id } => {
            let _ = state.vault.delete_entry(&id);
            state.push_vault_state(shell_wv, Some("Запись удалена"));
            state.sync_ui(shell_wv);
        }
        IpcCommand::VaultExportBackup => match state.vault.export_encrypted_backup(&state.downloads_dir) {
            Ok(path) => {
                let filename = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("kontur_gx_backup.vault")
                    .to_string();
                let sha = sha256_file(&path).ok();
                let path_str = path.to_string_lossy().to_string();
                let _ = state.storage.add_download(
                    &filename,
                    "kontur://vault-backup",
                    &path_str,
                    "Бэкап сейфа",
                    sha.as_deref(),
                );
                state.downloads.insert(
                    0,
                    DownloadRecord {
                        filename: filename.clone(),
                        url: "kontur://vault-backup".to_string(),
                        path: path_str,
                        status: "Бэкап сейфа".to_string(),
                        sha256: sha,
                    },
                );
                state.push_downloads(shell_wv);
                state.push_vault_state(shell_wv, Some(&format!("Бэкап сохранён: {filename}")));
                show_toast(shell_wv, &format!("Бэкап сейфа: {filename}"));
            }
            Err(e) => {
                state.push_vault_state(shell_wv, Some(&format!("Ошибка бэкапа: {e}")));
            }
        },
        IpcCommand::VaultImportBackup { path } => {
            match state.vault.import_encrypted_backup(Path::new(path.trim())) {
                Ok(()) => {
                    state.push_vault_state(
                        shell_wv,
                        Some("Бэкап импортирован. Введите мастер-пароль для открытия."),
                    );
                    state.sync_ui(shell_wv);
                }
                Err(e) => {
                    state.push_vault_state(shell_wv, Some(&format!("Ошибка импорта: {e}")));
                }
            }
        }
        IpcCommand::ApplyTheme { theme, layout } => {
            state.theme = theme.clone();
            if let Ok(raw_theme) = serde_json::to_string(&state.theme) {
                let _ = state.storage.set_setting("theme_config", &raw_theme);
            }
            if let Some(l) = layout {
                let clean_layout = if l == "vertical" {
                    "vertical".to_string()
                } else {
                    "top".to_string()
                };
                state.tab_layout = clean_layout.clone();
                state.ui_settings.tab_layout = clean_layout;
                if let Ok(raw) = serde_json::to_string(&state.ui_settings) {
                    let _ = state.storage.set_setting("ui_settings", &raw);
                }
            }
            state.push_theme_to_newtabs();
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::ThemePickMedia => {
            let media_dir = state.themes_media_dir.clone();
            let proxy_tm = state.proxy.clone();
            std::thread::spawn(move || {
                let res = pick_media_file_dialog(&media_dir).map_err(|e| e.to_string());
                let _ = proxy_tm.send_event(UserEvent::ThemeMediaPicked(res));
            });
        }
        IpcCommand::ThemeImportMediaPath { path } => {
            match import_media_file(Path::new(path.trim()), &state.themes_media_dir) {
                Ok(info) => {
                    state.theme.bg_media_file = Some(info.filename);
                    state.theme.bg_media_kind = Some(info.kind);
                    if let Ok(raw) = serde_json::to_string(&state.theme) {
                        let _ = state.storage.set_setting("theme_config", &raw);
                    }
                    state.push_theme_to_newtabs();
                    state.sync_ui(shell_wv);
                    show_toast(shell_wv, "Фон загружен и применён");
                }
                Err(e) => show_toast(shell_wv, &format!("Ошибка загрузки фона: {e}")),
            }
        }
        IpcCommand::ThemeClearMedia => {
            state.theme.bg_media_file = None;
            state.theme.bg_media_kind = None;
            state.theme.apply_bg_to_chrome = false;
            if let Ok(raw) = serde_json::to_string(&state.theme) {
                let _ = state.storage.set_setting("theme_config", &raw);
            }
            state.push_theme_to_newtabs();
            state.sync_ui(shell_wv);
            show_toast(shell_wv, "Фоновое медиа убрано");
        }
        IpcCommand::ThemePresetsList => {
            state.push_theme_presets(shell_wv);
        }
        IpcCommand::ThemePresetSave { name, theme } => {
            let clean_name = name.trim();
            if clean_name.is_empty() {
                show_toast(shell_wv, "Введите название пресета");
                return Ok(());
            }
            if let Ok(raw) = serde_json::to_string(&theme) {
                if state.storage.save_theme_preset(clean_name, &raw).is_ok() {
                    state.push_theme_presets(shell_wv);
                    show_toast(shell_wv, &format!("Пресет «{clean_name}» сохранён"));
                }
            }
        }
        IpcCommand::ThemePresetDelete { id } => {
            let _ = state.storage.delete_theme_preset(id);
            state.push_theme_presets(shell_wv);
            show_toast(shell_wv, "Пресет удалён");
        }
        IpcCommand::ThemeExport { name, theme } => {
            match export_theme_file(&name, &theme, &state.downloads_dir) {
                Ok(path) => {
                    let filename = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("theme.gxtheme.json")
                        .to_string();
                    let sha = sha256_file(&path).ok();
                    let path_str = path.to_string_lossy().to_string();
                    let _ = state.storage.add_download(
                        &filename,
                        "kontur://theme-export",
                        &path_str,
                        "Тема экспортирована",
                        sha.as_deref(),
                    );
                    state.downloads.insert(
                        0,
                        DownloadRecord {
                            filename: filename.clone(),
                            url: "kontur://theme-export".to_string(),
                            path: path_str,
                            status: "Тема экспортирована".to_string(),
                            sha256: sha,
                        },
                    );
                    state.push_downloads(shell_wv);
                    show_toast(shell_wv, &format!("Тема сохранена: {filename}"));
                }
                Err(e) => show_toast(shell_wv, &format!("Ошибка экспорта темы: {e}")),
            }
        }
        IpcCommand::ThemeImport { path } => {
            match import_theme_file(Path::new(path.trim())) {
                Ok((name, cfg)) => {
                    state.theme = cfg;
                    if let Ok(raw) = serde_json::to_string(&state.theme) {
                        let _ = state.storage.set_setting("theme_config", &raw);
                        let _ = state.storage.save_theme_preset(&name, &raw);
                    }
                    state.push_theme_to_newtabs();
                    state.push_theme_presets(shell_wv);
                    state.sync_ui(shell_wv);
                    show_toast(shell_wv, &format!("Импортирована тема: {name}"));
                }
                Err(e) => show_toast(shell_wv, &format!("Ошибка импорта темы: {e}")),
            }
        }
        IpcCommand::UpdateUiSettings { mut settings } => {
            settings.sidebar_position = if settings.sidebar_position == "right" {
                "right".to_string()
            } else {
                "left".to_string()
            };
            settings.tab_layout = if settings.tab_layout == "vertical" {
                "vertical".to_string()
            } else {
                "top".to_string()
            };
            if let Some(active_pid) = state.active_panel_id.as_deref() {
                let hidden = if matches!(active_pid, "alice" | "deepseek" | "qwen") {
                    !settings.tools.ai_panel
                } else {
                    !settings.tools.runet_panels
                };
                if hidden {
                    state.active_panel_id = None;
                }
            }
            state.tab_layout = settings.tab_layout.clone();
            state.ui_settings = settings;
            if let Ok(raw) = serde_json::to_string(&state.ui_settings) {
                let _ = state.storage.set_setting("ui_settings", &raw);
            }
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
        }
        IpcCommand::WorkspaceCreate { name, icon } => {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let existing = state.storage.list_workspaces().unwrap_or_default();
            let mut candidate = format!("ws_{ts}");
            let mut suffix = 1u32;
            while existing.iter().any(|w| w.id == candidate)
                || matches!(candidate.as_str(), "shell" | "panels" | "incognito_env")
            {
                candidate = format!("ws_{ts}_{suffix}");
                suffix += 1;
            }
            let icon_clean = if icon.trim().is_empty() {
                "📁"
            } else {
                icon.trim()
            };
            match state.storage.create_workspace(&candidate, &name, icon_clean) {
                Ok(created) => {
                    state.sync_ui(shell_wv);
                    state.push_newtab_data_to_tabs();
                    show_toast(shell_wv, &format!("Создано пространство «{}»", created.name));
                }
                Err(e) => show_toast(shell_wv, &format!("Ошибка: {e}")),
            }
        }
        IpcCommand::WorkspaceRename { id, name } => {
            match state.storage.rename_workspace(&id, &name) {
                Ok(()) => {
                    state.sync_ui(shell_wv);
                    state.push_newtab_data_to_tabs();
                    show_toast(shell_wv, "Пространство переименовано");
                }
                Err(e) => show_toast(shell_wv, &format!("Ошибка: {e}")),
            }
        }
        IpcCommand::WorkspaceDelete { id } => {
            let was_active = state.workspace_id == id;
            match state.storage.delete_workspace(&id) {
                Ok(()) => {
                    state.tabs.retain(|t| t.workspace_id != id);
                    state.active_tab_by_ws.remove(&id);
                    state.closed_tabs_by_ws.remove(&id);
                    if was_active {
                        let fallback_ws = state
                            .storage
                            .list_workspaces()
                            .unwrap_or_default()
                            .into_iter()
                            .next()
                            .map(|w| w.id)
                            .unwrap_or_else(|| "work".to_string());
                        state.workspace_id = fallback_ws.clone();
                        let _ = state.storage.set_setting("active_workspace", &fallback_ws);
                        state.split_enabled = false;
                        state.split_tab_id = None;
                        if state.workspace_tabs_indices().is_empty() {
                            let saved = state.storage.load_tabs(&fallback_ws).unwrap_or_default();
                            if saved.is_empty() {
                                state.create_tab(window, "kontur://newtab", true)?;
                            } else {
                                for (i, rec) in saved.into_iter().enumerate() {
                                    state.create_tab_full(
                                        window,
                                        &rec.url,
                                        i == 0,
                                        false,
                                        rec.is_pinned,
                                        Some(rec.title),
                                    )?;
                                }
                            }
                        }
                        if let Some(aid) = state.active_tab_id() {
                            state.ensure_tab_webview(window, aid)?;
                        }
                    }
                    state.sync_proxy_active_host();
                    state.sync_ui(shell_wv);
                    state.push_newtab_data_to_tabs();
                    state.layout_webviews(window, shell_wv)?;
                    show_toast(shell_wv, "Пространство удалено");
                }
                Err(e) => show_toast(shell_wv, &format!("Не удалось удалить: {e}")),
            }
        }
        IpcCommand::CollectionsList => {
            state.push_collections(shell_wv);
        }
        IpcCommand::CollectionSaveCurrent { title } => {
            let items: Vec<serde_json::Value> = state
                .tabs
                .iter()
                .filter(|t| {
                    t.workspace_id == state.workspace_id
                        && !t.incognito
                        && !t.url.starts_with("kontur://")
                })
                .map(|t| serde_json::json!({ "title": t.title, "url": t.url }))
                .collect();
            if items.is_empty() {
                show_toast(shell_wv, "Нет открытых сайтов для сохранения в коллекцию");
                return Ok(());
            }
            let clean_title = if title.trim().is_empty() {
                format!("Подборка ({})", items.len())
            } else {
                title.trim().to_string()
            };
            let tabs_json = serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_string());
            match state.storage.save_tab_collection(&clean_title, &tabs_json) {
                Ok(()) => {
                    state.push_collections(shell_wv);
                    show_toast(shell_wv, &format!("Коллекция «{clean_title}» сохранена"));
                }
                Err(e) => show_toast(shell_wv, &format!("Ошибка сохранения: {e}")),
            }
        }
        IpcCommand::CollectionOpen { id } => {
            let list = state.storage.list_tab_collections().unwrap_or_default();
            if let Some(col) = list.into_iter().find(|c| c.id == id) {
                if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&col.tabs_json) {
                    let mut opened = 0usize;
                    for (idx, item) in arr.iter().enumerate() {
                        if let Some(u) = item.get("url").and_then(|v| v.as_str()) {
                            let t = item
                                .get("title")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string());
                            let _ = state.create_tab_full(window, u, idx == 0, false, false, t);
                            opened += 1;
                        }
                    }
                    state.overlay_open = false;
                    state.save_current_workspace_tabs();
                    state.sync_ui(shell_wv);
                    state.layout_webviews(window, shell_wv)?;
                    show_toast(shell_wv, &format!("Открыто вкладок: {opened}"));
                }
            }
        }
        IpcCommand::CollectionDelete { id } => {
            let _ = state.storage.delete_tab_collection(id);
            state.push_collections(shell_wv);
            show_toast(shell_wv, "Коллекция удалена");
        }
        IpcCommand::CrashReportsList => {
            state.push_crash_reports(shell_wv);
        }
        IpcCommand::OpenCrashReportsFolder => {
            let _ = std::fs::create_dir_all(&state.crash_reports_dir);
            #[cfg(windows)]
            {
                let _ = std::process::Command::new("explorer")
                    .arg(&state.crash_reports_dir)
                    .spawn();
            }
        }
        IpcCommand::RegisterDefaultBrowser => {
            match register_default_browser_hkcu() {
                Ok(msg) => show_toast(shell_wv, &msg),
                Err(e) => show_toast(shell_wv, &format!("Ошибка регистрации: {e}")),
            }
        }
        IpcCommand::ProfileExport => {
            match export_profile_bundle(&state.storage, &state.downloads_dir) {
                Ok(path) => {
                    let filename = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("profile.gxprofile.json")
                        .to_string();
                    let sha = sha256_file(&path).ok();
                    let path_str = path.to_string_lossy().to_string();
                    let _ = state.storage.add_download(
                        &filename,
                        "kontur://profile-export",
                        &path_str,
                        "Профиль экспортирован",
                        sha.as_deref(),
                    );
                    state.downloads.insert(
                        0,
                        DownloadRecord {
                            filename: filename.clone(),
                            url: "kontur://profile-export".to_string(),
                            path: path_str,
                            status: "Профиль экспортирован".to_string(),
                            sha256: sha,
                        },
                    );
                    state.push_downloads(shell_wv);
                    show_toast(shell_wv, &format!("Профиль сохранён в Загрузки: {filename}"));
                }
                Err(e) => show_toast(shell_wv, &format!("Ошибка экспорта профиля: {e}")),
            }
        }
        IpcCommand::ProfilePickImport => {
            let proxy_pf = state.proxy.clone();
            std::thread::spawn(move || {
                let res = pick_profile_import_dialog().map_err(|e| e.to_string());
                let _ = proxy_pf.send_event(UserEvent::ProfileImportPicked(res));
            });
        }
        IpcCommand::ProfileImport { path } => {
            match import_profile_bundle(&state.storage, Path::new(path.trim())) {
                Ok(sum) => {
                    state.ui_settings = state
                        .storage
                        .get_setting("ui_settings")
                        .ok()
                        .flatten()
                        .and_then(|raw| serde_json::from_str(&raw).ok())
                        .unwrap_or_default();
                    state.tab_layout = if state.ui_settings.tab_layout == "vertical" {
                        "vertical".to_string()
                    } else {
                        "top".to_string()
                    };
                    if let Some(t) = state
                        .storage
                        .get_setting("theme_config")
                        .ok()
                        .flatten()
                        .and_then(|raw| serde_json::from_str(&raw).ok())
                    {
                        state.theme = t;
                    }
                    state.search_engine = state
                        .storage
                        .get_setting("search_engine")
                        .ok()
                        .flatten()
                        .filter(|s| matches!(s.as_str(), "yandex" | "google" | "wildberries" | "ozon" | "duckduckgo"))
                        .unwrap_or_else(|| "google".to_string());
                    state.bookmarks_bar_visible = state
                        .storage
                        .get_setting("bookmarks_bar_visible")
                        .ok()
                        .flatten()
                        .map(|v| v != "false")
                        .unwrap_or(true);
                    state.policy.allow_http_upgrade = state
                        .storage
                        .get_setting("https_only_upgrade")
                        .ok()
                        .flatten()
                        .map(|v| v != "false")
                        .unwrap_or(true);
                    if let Ok(mut guard) = state.adblocker.write() {
                        guard.enabled = state
                            .storage
                            .get_setting("adblock_enabled")
                            .ok()
                            .flatten()
                            .map(|v| v != "false")
                            .unwrap_or(true);
                    }
                    if let Ok(mut guard) = state.shield_disabled_hosts.write() {
                        *guard = state
                            .storage
                            .list_shield_disabled_hosts()
                            .unwrap_or_default();
                    }
                    state.push_theme_to_newtabs();
                    state.push_newtab_data_to_tabs();
                    state.push_bookmarks(shell_wv, None);
                    state.push_theme_presets(shell_wv);
                    state.push_collections(shell_wv);
                    state.push_extensions(shell_wv);
                    state.sync_ui(shell_wv);
                    state.layout_webviews(window, shell_wv)?;
                    show_toast(
                        shell_wv,
                        &format!(
                            "Импортировано: закл. {}, правил {}, пресетов {}, коллекций {}",
                            sum.bookmarks, sum.site_rules, sum.presets, sum.collections
                        ),
                    );
                }
                Err(e) => show_toast(shell_wv, &format!("Ошибка импорта профиля: {e}")),
            }
        }
        IpcCommand::LiveSceneAddFromPath { path } => {
            let p = Path::new(path.trim());
            match import_media_file(p, &state.themes_media_dir) {
                Ok(info) => {
                    let name = scene_display_name_from_path(p);
                    state.add_custom_live_scene(name, info, shell_wv);
                }
                Err(e) => show_toast(shell_wv, &format!("Не удалось добавить фон: {e}")),
            }
        }
        IpcCommand::LiveScenePickAndAdd => {
            let media_dir = state.themes_media_dir.clone();
            let proxy_ls = state.proxy.clone();
            std::thread::spawn(move || {
                let res = pick_live_scene_file_dialog(&media_dir).map_err(|e| e.to_string());
                let _ = proxy_ls.send_event(UserEvent::LiveScenePicked(res));
            });
        }
        IpcCommand::ImportQuickBrowserData { bookmarks, history } => {
            let mut parts = Vec::new();
            let mut total_bm = 0_usize;
            if bookmarks {
                if let Ok((n, srcs)) = state.storage.auto_import_browser_bookmarks(None) {
                    total_bm = n;
                    if n > 0 {
                        parts.push(format!("Закладки: +{n} ({})", srcs.join(", ")));
                    } else {
                        parts.push("Закладки: новых не найдено".to_string());
                    }
                }
            }
            if history {
                if let Ok((n, srcs)) = state.storage.auto_import_browser_history() {
                    if n > 0 {
                        parts.push(format!("История: +{n} ({})", srcs.join(", ")));
                    } else {
                        parts.push("История: записей не найдено".to_string());
                    }
                }
            }
            let summary = if parts.is_empty() {
                "Выберите хотя бы один пункт для переноса".to_string()
            } else {
                parts.join(" · ")
            };
            if total_bm > 0 {
                state.bookmarks_bar_visible = true;
                let _ = state.storage.set_setting("bookmarks_bar_visible", "true");
            }
            state.push_bookmarks(shell_wv, None);
            state.sync_ui(shell_wv);
            state.layout_webviews(window, shell_wv)?;
            if let Ok(msg_json) = serde_json::to_string(&summary) {
                let _ = shell_wv.evaluate_script(&format!(
                    "window.__gxSetImportStatus && window.__gxSetImportStatus({msg_json});"
                ));
            }
            show_toast(shell_wv, &summary);
        }
        IpcCommand::VaultPickPasswordsCsv => {
            let proxy_csv = state.proxy.clone();
            std::thread::spawn(move || {
                let res = pick_passwords_csv_dialog().map_err(|e| e.to_string());
                let _ = proxy_csv.send_event(UserEvent::PasswordsCsvPicked(res));
            });
        }
        IpcCommand::VaultImportPasswordsCsv {
            path,
            master_password,
        } => {
            let trimmed = path.trim();
            if trimmed.is_empty() {
                let msg = "Укажите или выберите файл passwords.csv";
                if let Ok(j) = serde_json::to_string(msg) {
                    let _ = shell_wv.evaluate_script(&format!(
                        "window.__gxSetImportStatus && window.__gxSetImportStatus({j});"
                    ));
                }
                return Ok(());
            }
            if !state.vault.is_unlocked() {
                let mp = master_password.unwrap_or_default();
                if mp.chars().count() < 6 {
                    let msg = "Сначала введите мастер-пароль Криптосейфа (минимум 6 символов) для шифрования импортируемых паролей";
                    if let Ok(j) = serde_json::to_string(msg) {
                        let _ = shell_wv.evaluate_script(&format!(
                            "window.__gxSetImportStatus && window.__gxSetImportStatus({j});"
                        ));
                    }
                    return Ok(());
                }
                if let Err(e) = state.vault.create_or_unlock(&mp) {
                    let msg = format!("Не удалось открыть Криптосейф: {e}");
                    if let Ok(j) = serde_json::to_string(&msg) {
                        let _ = shell_wv.evaluate_script(&format!(
                            "window.__gxSetImportStatus && window.__gxSetImportStatus({j});"
                        ));
                    }
                    return Ok(());
                }
            }
            let p = Path::new(trimmed);
            let Ok(meta) = fs::metadata(p) else {
                let msg = format!("Файл не найден: {trimmed}");
                if let Ok(j) = serde_json::to_string(&msg) {
                    let _ = shell_wv.evaluate_script(&format!(
                        "window.__gxSetImportStatus && window.__gxSetImportStatus({j});"
                    ));
                }
                return Ok(());
            };
            if meta.len() > 10 * 1024 * 1024 {
                let msg = "CSV-файл превышает лимит 10 МБ";
                if let Ok(j) = serde_json::to_string(msg) {
                    let _ = shell_wv.evaluate_script(&format!(
                        "window.__gxSetImportStatus && window.__gxSetImportStatus({j});"
                    ));
                }
                return Ok(());
            }
            match fs::read_to_string(p).map_err(|e| anyhow::anyhow!("{e}")).and_then(|txt| state.vault.import_passwords_csv(&txt)) {
                Ok((added, skipped)) => {
                    let msg = format!(
                        "Импорт паролей завершён: добавлено {added}, пропущено дублей/пустых {skipped}. Нажмите Ctrl+Shift+L на любом сайте для автозаполнения."
                    );
                    state.push_vault_state(shell_wv, Some(&msg));
                    state.sync_ui(shell_wv);
                    if let Ok(j) = serde_json::to_string(&msg) {
                        let _ = shell_wv.evaluate_script(&format!(
                            "window.__gxSetImportStatus && window.__gxSetImportStatus({j});"
                        ));
                    }
                    show_toast(shell_wv, &format!("В Криптосейф добавлено паролей: {added}"));
                }
                Err(e) => {
                    let msg = format!("Ошибка импорта CSV: {e}");
                    if let Ok(j) = serde_json::to_string(&msg) {
                        let _ = shell_wv.evaluate_script(&format!(
                            "window.__gxSetImportStatus && window.__gxSetImportStatus({j});"
                        ));
                    }
                }
            }
        }
        IpcCommand::CompleteOnboarding => {
            let _ = state.storage.set_setting("onboarding_completed", "1");
            state.sync_ui(shell_wv);
        }
        IpcCommand::CheckForUpdates { manifest_url } => {
            let trimmed = manifest_url.unwrap_or_default().trim().to_string();
            let clean = if trimmed.is_empty() {
                DEFAULT_UPDATE_MANIFEST_URL.to_string()
            } else {
                trimmed
            };
            let _ = state.storage.set_setting("update_manifest_url", &clean);
            if !clean.to_ascii_lowercase().starts_with("https://") {
                let payload = serde_json::json!({
                    "currentVersion": env!("CARGO_PKG_VERSION"),
                    "hasUpdate": false,
                    "message": "URL манифеста обновлений должен начинаться с https://"
                });
                let _ = shell_wv.evaluate_script(&format!(
                    "window.__gxSetUpdateStatus && window.__gxSetUpdateStatus({payload});"
                ));
                return Ok(());
            }
            let proxy_upd = state.proxy.clone();
            std::thread::spawn(move || {
                let res = check_update_manifest(&clean).map_err(|e| e.to_string());
                let _ = proxy_upd.send_event(UserEvent::UpdateCheckDone(res));
            });
        }
    }

    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum ContentIpcCommand {
    NewtabSwitchWorkspace { workspace_id: String },
    NewtabNavigate { url: String },
    NewtabSaveTiles { workspace_id: String, tiles_json: String },
    NewtabLiveSceneChanged { scene: String },
    NewtabPrefetchFavicons { urls: Vec<String> },
    NewtabPickCustomScene,
    NewtabRenameCustomScene { id: String, name: String },
    NewtabDeleteCustomScene { id: String },
    IdnBack,
    IdnProceed { host: String, url: String },
    WeatherRequest {
        lat: Option<f64>,
        lon: Option<f64>,
        city: Option<String>,
        country: Option<String>,
        force_geo: Option<bool>,
    },
    WeatherSearch { query: String },
    WeatherSaveCities { cities_json: String },
}

fn handle_content_ipc(
    tab_id: u64,
    uri: &str,
    body: &str,
    state: &mut AppState,
    window: &Window,
    shell_wv: &WebView,
) -> Result<()> {
    if !is_internal_kontur_uri(uri) {
        return Ok(());
    }
    let Ok(cmd) = serde_json::from_str::<ContentIpcCommand>(body) else {
        return Ok(());
    };

    match cmd {
        ContentIpcCommand::NewtabSwitchWorkspace { workspace_id } => {
            let msg = serde_json::json!({
                "cmd": "switch_workspace",
                "workspace_id": workspace_id
            })
            .to_string();
            let mut dummy_cf = ControlFlow::Wait;
            handle_ipc_command(&msg, state, window, shell_wv, &mut dummy_cf)?;
        }
        ContentIpcCommand::NewtabNavigate { url } => {
            let msg = serde_json::json!({
                "cmd": "navigate",
                "url": url
            })
            .to_string();
            let mut dummy_cf = ControlFlow::Wait;
            handle_ipc_command(&msg, state, window, shell_wv, &mut dummy_cf)?;
        }
        ContentIpcCommand::NewtabSaveTiles {
            workspace_id,
            tiles_json,
        } => {
            let valid_ws = state
                .storage
                .list_workspaces()
                .unwrap_or_default()
                .iter()
                .any(|w| w.id == workspace_id);
            if valid_ws {
                if let Ok(parsed_tiles) = serde_json::from_str::<serde_json::Value>(&tiles_json) {
                    if parsed_tiles.is_array() {
                        let mut map: serde_json::Map<String, serde_json::Value> = state
                            .storage
                            .get_setting("speed_dial_by_ws")
                            .ok()
                            .flatten()
                            .and_then(|raw| serde_json::from_str(&raw).ok())
                            .unwrap_or_default();
                        map.insert(workspace_id, parsed_tiles);
                        if let Ok(saved_raw) = serde_json::to_string(&serde_json::Value::Object(map)) {
                            let _ = state.storage.set_setting("speed_dial_by_ws", &saved_raw);
                        }
                        state.push_newtab_data_to_tabs();
                    }
                }
            }
        }
        ContentIpcCommand::IdnBack => {
            if let Some(idx) = state.tabs.iter().position(|t| t.id == tab_id) {
                state.tabs[idx].url = "kontur://newtab".to_string();
                state.tabs[idx].badge = "KONTUR".to_string();
                if let Some(wv) = &state.tabs[idx].webview {
                    let _ = wv.load_url("kontur://newtab");
                }
                state.sync_proxy_active_host();
                state.sync_ui(shell_wv);
            }
        }
        ContentIpcCommand::IdnProceed { host, url } => {
            let clean_host = host.trim().to_ascii_lowercase();
            if !clean_host.is_empty() {
                state.allowed_idn_hosts.insert(clean_host);
            }
            let (final_url, badge) = state.evaluate_url_with_policy(&url);
            if let Some(idx) = state.tabs.iter().position(|t| t.id == tab_id) {
                state.tabs[idx].url = final_url.clone();
                state.tabs[idx].badge = badge;
                if let Some(wv) = &state.tabs[idx].webview {
                    let _ = wv.load_url(&final_url);
                }
                state.sync_proxy_active_host();
                state.sync_ui(shell_wv);
            }
        }
        ContentIpcCommand::NewtabLiveSceneChanged { scene } => {
            let (acc, glow) = match scene.as_str() {
                "mage" => (Some("#f97316"), Some("#7c2d12")),
                "lions" => (Some("#f59e0b"), Some("#78350f")),
                "cyber" => (Some("#38bdf8"), Some("#0c4a6e")),
                "shadow" => (Some("#a855f7"), Some("#3b0764")),
                _ => (None, None),
            };
            let acc_json = serde_json::to_string(&acc).unwrap_or_else(|_| "null".to_string());
            let glow_json = serde_json::to_string(&glow).unwrap_or_else(|_| "null".to_string());
            let _ = shell_wv.evaluate_script(&format!(
                "window.__gxSetSceneAccent && window.__gxSetSceneAccent({acc_json}, {glow_json});"
            ));
        }
        ContentIpcCommand::NewtabPrefetchFavicons { urls } => {
            for u in urls.iter().take(18) {
                state.maybe_fetch_favicon_for_url(u);
            }
        }
        ContentIpcCommand::NewtabPickCustomScene => {
            let media_dir = state.themes_media_dir.clone();
            let proxy_ls = state.proxy.clone();
            std::thread::spawn(move || {
                let res = pick_live_scene_file_dialog(&media_dir).map_err(|e| e.to_string());
                let _ = proxy_ls.send_event(UserEvent::LiveScenePicked(res));
            });
        }
        ContentIpcCommand::NewtabRenameCustomScene { id, name } => {
            let clean: String = name
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(24)
                .collect();
            if !clean.is_empty() {
                let mut list = state.load_custom_live_scenes();
                if let Some(s) = list.iter_mut().find(|s| s.id == id) {
                    s.name = clean.clone();
                    state.save_custom_live_scenes(&list);
                    state.push_newtab_data_to_tabs();
                    show_toast(shell_wv, &format!("Сцена переименована: «{clean}»"));
                }
            }
        }
        ContentIpcCommand::NewtabDeleteCustomScene { id } => {
            let mut list = state.load_custom_live_scenes();
            if let Some(pos) = list.iter().position(|s| s.id == id) {
                let removed = list.remove(pos);
                state.save_custom_live_scenes(&list);
                let used_by_theme = state.theme.bg_media_file.as_deref()
                    == Some(removed.filename.as_str());
                let used_by_other = list.iter().any(|s| s.filename == removed.filename);
                if !used_by_theme && !used_by_other {
                    if let Some(fname) = Path::new(&removed.filename).file_name() {
                        let _ = fs::remove_file(state.themes_media_dir.join(fname));
                    }
                }
                state.push_newtab_data_to_tabs();
                show_toast(shell_wv, "Сцена удалена");
            }
        }
        ContentIpcCommand::WeatherRequest {
            lat,
            lon,
            city,
            country,
            force_geo,
        } => {
            let saved_cities: Vec<weather::WeatherCity> = state
                .storage
                .get_setting("weather_saved_cities")
                .ok()
                .flatten()
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default();

            let is_force_geo = force_geo.unwrap_or(false);
            let (override_city, source_hint) = if let (Some(la), Some(lo)) = (lat, lon) {
                let c = weather::WeatherCity {
                    name: city.unwrap_or_default().trim().to_string(),
                    country: country.unwrap_or_default().trim().to_string(),
                    lat: la,
                    lon: lo,
                };
                if is_force_geo {
                    let _ = state.storage.set_setting("weather_primary_city", "");
                    (Some(c), "gps")
                } else {
                    if !c.name.is_empty() {
                        if let Ok(raw) = serde_json::to_string(&c) {
                            let _ = state.storage.set_setting("weather_primary_city", &raw);
                        }
                    }
                    (Some(c), "manual")
                }
            } else if is_force_geo {
                let _ = state.storage.set_setting("weather_primary_city", "");
                (None, "auto")
            } else {
                let stored: Option<weather::WeatherCity> = state
                    .storage
                    .get_setting("weather_primary_city")
                    .ok()
                    .flatten()
                    .filter(|s| !s.trim().is_empty())
                    .and_then(|raw| serde_json::from_str(&raw).ok());
                let hint = if stored.is_some() { "saved" } else { "auto" };
                (stored, hint)
            };

            let proxy_w = state.proxy.clone();
            let src_hint = source_hint.to_string();
            std::thread::spawn(move || {
                let res = weather::fetch_weather_bundle(override_city, &saved_cities, &src_hint)
                    .and_then(|b| serde_json::to_value(b).map_err(|e| anyhow::anyhow!("{e}")))
                    .map_err(|e| e.to_string());
                let _ = proxy_w.send_event(UserEvent::WeatherLoaded { tab_id, result: res });
            });
        }
        ContentIpcCommand::WeatherSearch { query } => {
            let proxy_w = state.proxy.clone();
            std::thread::spawn(move || {
                let res = weather::search_cities(&query)
                    .and_then(|list| serde_json::to_value(list).map_err(|e| anyhow::anyhow!("{e}")))
                    .map_err(|e| e.to_string());
                let _ = proxy_w.send_event(UserEvent::WeatherSearchDone { tab_id, result: res });
            });
        }
        ContentIpcCommand::WeatherSaveCities { cities_json } => {
            if let Ok(mut list) = serde_json::from_str::<Vec<weather::WeatherCity>>(&cities_json) {
                list.truncate(6);
                if let Ok(raw) = serde_json::to_string(&list) {
                    let _ = state.storage.set_setting("weather_saved_cities", &raw);
                }
            }
        }
    }
    Ok(())
}

fn handle_hotkey(
    event: &KeyEvent,
    mods: ModifiersState,
    state: &mut AppState,
    window: &Window,
    shell_wv: &WebView,
) -> Result<()> {
    if event.state != tao::event::ElementState::Pressed {
        return Ok(());
    }

    if mods.control_key() && !mods.alt_key() {
        match &event.logical_key {
            Key::Character(c) if c.eq_ignore_ascii_case("k") => {
                let _ = shell_wv.focus();
                let _ = shell_wv.evaluate_script("window.__gxOpenPalette && window.__gxOpenPalette();");
            }
            Key::Character(c) if c.eq_ignore_ascii_case("t") && mods.shift_key() => {
                let msg = serde_json::json!({ "cmd": "reopen_closed_tab" }).to_string();
                let mut dummy_cf = ControlFlow::Wait;
                handle_ipc_command(&msg, state, window, shell_wv, &mut dummy_cf)?;
            }
            Key::Character(c) if c.eq_ignore_ascii_case("t") => {
                state.create_tab(window, "kontur://newtab", true)?;
                state.save_current_workspace_tabs();
                state.sync_ui(shell_wv);
                state.layout_webviews(window, shell_wv)?;
            }
            Key::Character(c) if c.eq_ignore_ascii_case("w") => {
                if let Some(aid) = state.active_tab_id() {
                    let msg = serde_json::json!({ "cmd": "close_tab", "tab_id": aid }).to_string();
                    let mut dummy_cf = ControlFlow::Wait;
                    handle_ipc_command(&msg, state, window, shell_wv, &mut dummy_cf)?;
                }
            }
            Key::Character(c) if c.eq_ignore_ascii_case("l") && mods.shift_key() => {
                let msg = serde_json::json!({ "cmd": "vault_quick_autofill" }).to_string();
                let mut dummy_cf = ControlFlow::Wait;
                handle_ipc_command(&msg, state, window, shell_wv, &mut dummy_cf)?;
            }
            Key::Character(c) if c.eq_ignore_ascii_case("l") => {
                let _ = shell_wv.focus();
                let _ = shell_wv.evaluate_script(
                    "var o=document.getElementById('omnibox');if(o){o.focus();o.select();}",
                );
            }
            Key::Character(c) if c.eq_ignore_ascii_case("f") => {
                let _ = shell_wv.focus();
                let _ = shell_wv.evaluate_script("window.__gxOpenFind && window.__gxOpenFind();");
            }
            Key::Character(c) if c.eq_ignore_ascii_case("d") && !mods.shift_key() => {
                let msg = serde_json::json!({ "cmd": "toggle_bookmark" }).to_string();
                let mut dummy_cf = ControlFlow::Wait;
                handle_ipc_command(&msg, state, window, shell_wv, &mut dummy_cf)?;
            }
            Key::Character(c) if c.eq_ignore_ascii_case("h") && !mods.shift_key() => {
                let _ = shell_wv.focus();
                let _ = shell_wv.evaluate_script(
                    "window.__gxOpenHistory && window.__gxOpenHistory();",
                );
            }
            Key::Character(c) if c.eq_ignore_ascii_case("j") && !mods.shift_key() => {
                let _ = shell_wv.focus();
                let _ = shell_wv.evaluate_script(
                    "window.__gxOpenDownloads && window.__gxOpenDownloads();",
                );
            }
            Key::Character(c) if c.eq_ignore_ascii_case("r") && !mods.shift_key() => {
                let msg = serde_json::json!({ "cmd": "nav_reload" }).to_string();
                let mut dummy_cf = ControlFlow::Wait;
                handle_ipc_command(&msg, state, window, shell_wv, &mut dummy_cf)?;
            }
            Key::Character(c) if c.eq_ignore_ascii_case("p") => {
                if let Some(idx) = state.active_tab_index() {
                    if let Some(wv) = &state.tabs[idx].webview {
                        let _ = wv.print();
                    }
                }
            }
            Key::Character(c) if c.eq_ignore_ascii_case("n") && mods.shift_key() => {
                let msg = serde_json::json!({ "cmd": "new_incognito_tab" }).to_string();
                let mut dummy_cf = ControlFlow::Wait;
                handle_ipc_command(&msg, state, window, shell_wv, &mut dummy_cf)?;
            }
            Key::Delete if mods.shift_key() => {
                let _ = shell_wv.focus();
                let _ = shell_wv.evaluate_script("window.__gxOpenClearData && window.__gxOpenClearData();");
            }
            Key::Character(c) if *c == "=" || *c == "+" => {
                let msg = serde_json::json!({ "cmd": "set_zoom", "delta": 0.1, "reset": false }).to_string();
                let mut dummy_cf = ControlFlow::Wait;
                handle_ipc_command(&msg, state, window, shell_wv, &mut dummy_cf)?;
            }
            Key::Character(c) if *c == "-" => {
                let msg = serde_json::json!({ "cmd": "set_zoom", "delta": -0.1, "reset": false }).to_string();
                let mut dummy_cf = ControlFlow::Wait;
                handle_ipc_command(&msg, state, window, shell_wv, &mut dummy_cf)?;
            }
            Key::Character(c) if *c == "0" => {
                let msg = serde_json::json!({ "cmd": "set_zoom", "delta": 0.0, "reset": true }).to_string();
                let mut dummy_cf = ControlFlow::Wait;
                handle_ipc_command(&msg, state, window, shell_wv, &mut dummy_cf)?;
            }
            Key::Tab => {
                let indices = state.workspace_tabs_indices();
                if indices.len() > 1 {
                    if let Some(cur) = state.active_tab_index() {
                        if let Some(pos) = indices.iter().position(|&i| i == cur) {
                            let next_pos = if mods.shift_key() {
                                (pos + indices.len() - 1) % indices.len()
                            } else {
                                (pos + 1) % indices.len()
                            };
                            let next_idx = indices[next_pos];
                            let next_id = state.tabs[next_idx].id;
                            state.set_active_tab_id(next_id);
                            state.ensure_tab_webview(window, next_id)?;
                            state.sync_proxy_active_host();
                            state.sync_ui(shell_wv);
                            state.layout_webviews(window, shell_wv)?;
                        }
                    }
                }
            }
            Key::Character(c) if matches!(*c, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9") => {
                let digit: &str = c;
                let indices = state.workspace_tabs_indices();
                if !indices.is_empty() {
                    let target_pos = if digit == "9" {
                        indices.len() - 1
                    } else {
                        let n = digit.parse::<usize>().unwrap_or(1).saturating_sub(1);
                        n.min(indices.len() - 1)
                    };
                    let target_id = state.tabs[indices[target_pos]].id;
                    state.set_active_tab_id(target_id);
                    state.ensure_tab_webview(window, target_id)?;
                    state.sync_proxy_active_host();
                    state.sync_ui(shell_wv);
                    state.layout_webviews(window, shell_wv)?;
                }
            }
            _ => {}
        }
    } else if matches!(event.logical_key, Key::F3) {
        if state.last_find_query.trim().is_empty() {
            let _ = shell_wv.focus();
            let _ = shell_wv.evaluate_script("window.__gxOpenFind && window.__gxOpenFind();");
        } else if let Some(idx) = state.active_tab_index() {
            if let Some(wv) = &state.tabs[idx].webview {
                let q_json = serde_json::to_string(&state.last_find_query)
                    .unwrap_or_else(|_| "\"\"".to_string());
                let back_flag = if mods.shift_key() { "true" } else { "false" };
                let js = format!(
                    "window.find({q_json}, false, {back_flag}, true, false, false, false);"
                );
                let _ = wv.evaluate_script(&js);
            }
        }
    } else if matches!(event.logical_key, Key::F5) {
        if let Some(idx) = state.active_tab_index() {
            state.tabs[idx].loading = !is_internal_loading_exempt(&state.tabs[idx].url);
            if let Some(wv) = &state.tabs[idx].webview {
                let _ = wv.evaluate_script("window.location.reload();");
            }
            state.sync_ui(shell_wv);
        }
    }

    Ok(())
}

fn main() -> Result<()> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.iter().any(|a| {
        a == "--generate-update-key"
            || a.starts_with("--generate-update-key=")
            || a == "--sign-update-manifest"
            || a.starts_with("--sign-update-manifest=")
    }) {
        return run_update_key_cli(&raw_args);
    }
    let cli = parse_cli_args(raw_args);
    let paths = resolve_data_paths(cli.data_dir)?;
    setup_panic_hook(paths.crash_reports_dir.clone());

    let port_file = paths.profiles_dir.join("instance.port");
    let arg_url = cli.initial_url;
    let instance = SingleInstance::new("kontur-gx-browser-instance")
        .context("Ошибка инициализации SingleInstance")?;
    if !instance.is_single() {
        let _ = try_forward_to_running_instance(&port_file, arg_url.as_deref());
        return Ok(());
    }

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    start_instance_tcp_server(&port_file, proxy.clone())?;

    let tick_proxy = proxy.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(2));
        if tick_proxy.send_event(UserEvent::Tick2s).is_err() {
            break;
        }
    });

    let window = WindowBuilder::new()
        .with_title("Контур GX")
        .with_decorations(false)
        .with_inner_size(LogicalSize::new(1360.0, 860.0))
        .with_min_inner_size(LogicalSize::new(900.0, 600.0))
        .build(&event_loop)
        .context("Не удалось создать главное окно")?;

    let mut policy = SecurityPolicy::new();
    let shell_dir = policy.workspace_profile_dir(&paths.profiles_dir, "shell")?;
    let mut shell_context = WebContext::new(Some(shell_dir));

    let ipc_proxy = proxy.clone();
    let shell_media_dir = paths.themes_media_dir.clone();
    let shell_favicons_dir = paths.favicons_dir.clone();
    let shell_wv = WebViewBuilder::new_with_web_context(&mut shell_context)
        .with_bounds(Rect {
            position: LogicalPosition::new(0.0, 0.0).into(),
            size: LogicalSize::new(1360.0, 860.0).into(),
        })
        .with_custom_protocol("kontur".into(), move |_id, req| {
            serve_kontur_protocol(req, &shell_media_dir, &shell_favicons_dir, NEWTAB_HTML)
        })
        .with_html(UI_HTML)
        .with_ipc_handler(move |req| {
            let _ = ipc_proxy.send_event(UserEvent::Ipc(req.body().to_string()));
        })
        .build_as_child(&window)
        .context("Не удалось создать оболочку UI WebView")?;

    let storage = BrowserStorage::open(&paths.profiles_dir.join("kontur_gx.db"))?;
    let mut vault = CryptoVault::new(paths.profiles_dir.join("kontur_gx.vault"));
    if let Some(secs) = storage
        .get_setting("vault_auto_lock_secs")
        .ok()
        .flatten()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
    {
        vault.set_auto_lock_secs(secs);
    }
    policy.allow_http_upgrade = storage
        .get_setting("https_only_upgrade")
        .ok()
        .flatten()
        .map(|v| v != "false")
        .unwrap_or(true);

    let mut blocker = AdBlocker::new(paths.filters_dir.clone());
    blocker.enabled = storage
        .get_setting("adblock_enabled")
        .ok()
        .flatten()
        .map(|v| v != "false")
        .unwrap_or(true);
    let adblocker = Arc::new(RwLock::new(blocker));
    AdBlocker::spawn_background_refresh(Arc::clone(&adblocker));

    let shield_disabled_hosts = Arc::new(RwLock::new(
        storage.list_shield_disabled_hosts().unwrap_or_default(),
    ));
    let active_page_host = Arc::new(RwLock::new(None));
    let proxy_handle = start_local_proxy(ProxyState {
        adblocker: Arc::clone(&adblocker),
        shield_disabled_hosts: Arc::clone(&shield_disabled_hosts),
        active_page_host: Arc::clone(&active_page_host),
    })?;

    let panel_dir = policy.workspace_profile_dir(&paths.profiles_dir, "panels")?;
    let panel_context = WebContext::new(Some(panel_dir));
    let incognito_dir = policy.workspace_profile_dir(&paths.profiles_dir, "incognito_env")?;
    let incognito_context = WebContext::new(Some(incognito_dir));

    let loaded_ui_settings: UiSettings = storage
        .get_setting("ui_settings")
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let initial_tab_layout = if loaded_ui_settings.tab_layout == "vertical" {
        "vertical".to_string()
    } else {
        "top".to_string()
    };
    let loaded_theme: ThemeConfig = storage
        .get_setting("theme_config")
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    let loaded_search_engine = storage
        .get_setting("search_engine")
        .ok()
        .flatten()
        .filter(|s| matches!(s.as_str(), "yandex" | "google" | "wildberries" | "ozon" | "duckduckgo"))
        .unwrap_or_else(|| "google".to_string());
    let loaded_bm_visible = storage
        .get_setting("bookmarks_bar_visible")
        .ok()
        .flatten()
        .map(|v| v != "false")
        .unwrap_or(true);
    let available_ws = storage.list_workspaces().unwrap_or_default();
    let loaded_workspace = storage
        .get_setting("active_workspace")
        .ok()
        .flatten()
        .filter(|w| available_ws.iter().any(|rec| &rec.id == w))
        .or_else(|| available_ws.first().map(|rec| rec.id.clone()))
        .unwrap_or_else(|| "work".to_string());

    let initial_downloads: Vec<DownloadRecord> = storage
        .list_downloads(60)
        .unwrap_or_default()
        .into_iter()
        .map(|d| DownloadRecord {
            filename: d.filename,
            url: d.url,
            path: d.path,
            status: d.status,
            sha256: d.sha256,
        })
        .collect();

    let mut state = AppState {
        next_tab_id: 1,
        workspace_id: loaded_workspace.clone(),
        tab_layout: initial_tab_layout,
        search_engine: loaded_search_engine,
        bookmarks_bar_visible: loaded_bm_visible,
        split_enabled: false,
        split_tab_id: None,
        active_tab_by_ws: HashMap::new(),
        tabs: Vec::new(),
        closed_tabs_by_ws: HashMap::new(),
        active_panel_id: None,
        side_panels: HashMap::new(),
        side_panel_wide: false,
        side_panel_zoom: 1.0,
        contexts: HashMap::new(),
        incognito_context,
        panel_context,
        downloads: initial_downloads,
        update_expected_hashes: HashMap::new(),
        stream_mode: false,
        overlay_open: false,
        last_find_query: String::new(),
        theme: loaded_theme,
        ui_settings: loaded_ui_settings,
        policy,
        adblocker,
        proxy_port: proxy_handle.port,
        shield_disabled_hosts,
        active_page_host,
        allowed_idn_hosts: HashSet::new(),
        last_blocked_count: 0,
        storage,
        vault,
        profiles_dir: paths.profiles_dir,
        downloads_dir: paths.downloads_dir,
        crash_reports_dir: paths.crash_reports_dir,
        themes_media_dir: paths.themes_media_dir,
        favicons_dir: paths.favicons_dir,
        favicon_inflight: HashSet::new(),
        extensions_dir: paths.extensions_dir,
        extensions_unpacked_dir: paths.extensions_unpacked_dir,
        proxy,
    };

    if let Some(initial) = arg_url {
        state.create_tab(&window, &initial, true)?;
    } else {
        let saved = state.storage.load_tabs(&loaded_workspace).unwrap_or_default();
        if saved.is_empty() {
            state.create_tab(&window, "kontur://newtab", true)?;
        } else {
            for (i, rec) in saved.into_iter().enumerate() {
                state.create_tab_full(
                    &window,
                    &rec.url,
                    i == 0,
                    false,
                    rec.is_pinned,
                    Some(rec.title),
                )?;
            }
        }
    }

    state.sync_proxy_active_host();
    state.layout_webviews(&window, &shell_wv)?;

    let sys = Arc::new(Mutex::new(System::new()));
    let current_pid = sysinfo::get_current_pid().ok();
    let mut modifiers = ModifiersState::empty();

    event_loop.run(move |event, _, control_flow| {
        let _keep_shell_ctx = &shell_context;
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                state.save_all_workspaces_tabs();
                *control_flow = ControlFlow::Exit;
            }
            Event::WindowEvent {
                event: WindowEvent::Resized(_),
                ..
            } => {
                let _ = state.layout_webviews(&window, &shell_wv);
            }
            Event::WindowEvent {
                event: WindowEvent::ModifiersChanged(m),
                ..
            } => {
                modifiers = m;
            }
            Event::WindowEvent {
                event: WindowEvent::KeyboardInput { event: key_ev, .. },
                ..
            } => {
                let _ = handle_hotkey(&key_ev, modifiers, &mut state, &window, &shell_wv);
            }
            Event::UserEvent(UserEvent::Ipc(raw)) => {
                let _ = handle_ipc_command(&raw, &mut state, &window, &shell_wv, control_flow);
            }
            Event::UserEvent(UserEvent::ContentIpc { tab_id, uri, body }) => {
                let _ = handle_content_ipc(tab_id, &uri, &body, &mut state, &window, &shell_wv);
            }
            Event::UserEvent(UserEvent::ExternalOpen(url_opt)) => {
                window.set_minimized(false);
                window.set_focus();
                if let Some(u) = url_opt {
                    let _ = state.create_tab(&window, &u, true);
                    state.sync_ui(&shell_wv);
                    let _ = state.layout_webviews(&window, &shell_wv);
                }
            }
            Event::UserEvent(UserEvent::NewWindowRequest { url }) => {
                let _ = state.create_tab(&window, &url, true);
                state.sync_ui(&shell_wv);
                let _ = state.layout_webviews(&window, &shell_wv);
            }
            Event::UserEvent(UserEvent::PageLoadStarted { tab_id, url }) => {
                if let Some(tab) = state.tabs.iter_mut().find(|t| t.id == tab_id) {
                    if !is_internal_loading_exempt(&url) {
                        tab.loading = true;
                        state.sync_ui(&shell_wv);
                    }
                }
            }
            Event::UserEvent(UserEvent::PageNavigated { tab_id, url }) => {
                let clean_url = normalize_display_url(&url);
                if !clean_url.starts_with("kontur://") {
                    if let Ok(parsed) = Url::parse(&clean_url) {
                        if let Some(host) = parsed.host_str().map(|h| h.to_ascii_lowercase()) {
                            if has_idn_phishing_label(&host)
                                && !state.allowed_idn_hosts.contains(&host)
                            {
                                let warn_url = format!(
                                    "kontur://newtab/idn-warning?host={}&url={}",
                                    urlencoding::encode(&host),
                                    urlencoding::encode(&clean_url)
                                );
                                if let Some(tab) = state.tabs.iter_mut().find(|t| t.id == tab_id) {
                                    tab.url = warn_url.clone();
                                    tab.badge = "IDN!".to_string();
                                    tab.loading = false;
                                    if let Some(wv) = &tab.webview {
                                        let _ = wv.load_url(&warn_url);
                                    }
                                }
                                state.sync_proxy_active_host();
                                state.sync_ui(&shell_wv);
                                return;
                            }
                        }
                    }
                }

                let (_, badge) = state.evaluate_url_with_policy(&clean_url);
                let host_muted = Url::parse(&clean_url)
                    .ok()
                    .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
                    .and_then(|h| state.storage.get_site_rule(&h).ok().flatten())
                    .and_then(|r| r.muted)
                    .unwrap_or(false);
                let newtab_payload = if clean_url == "kontur://newtab" {
                    Some((
                        serde_json::to_string(&state.theme).ok(),
                        serde_json::to_string(&state.newtab_continue_payload()).ok(),
                    ))
                } else {
                    None
                };
                if let Some(tab) = state.tabs.iter_mut().find(|t| t.id == tab_id) {
                    tab.url = clean_url.clone();
                    tab.badge = badge;
                    tab.loading = false;
                    if host_muted {
                        tab.muted = true;
                    }
                    if !tab.incognito && !clean_url.starts_with("kontur://") {
                        let _ = state.storage.record_visit(&clean_url, &tab.title);
                    }
                    if let Some((cfg_json, cont_json)) = newtab_payload {
                        if let Some(wv) = &tab.webview {
                            if let Some(cfg) = cfg_json {
                                let _ = wv.evaluate_script(&format!(
                                    "window.__gxApplyNewtabTheme && window.__gxApplyNewtabTheme({cfg});"
                                ));
                            }
                            if let Some(cont) = cont_json {
                                let _ = wv.evaluate_script(&format!(
                                    "window.__gxSetNewtabData && window.__gxSetNewtabData({cont});"
                                ));
                            }
                        }
                    }
                }
                state.maybe_fetch_favicon_for_url(&clean_url);
                state.apply_page_scripts_for_tab(tab_id);
                state.sync_proxy_active_host();
                state.sync_ui(&shell_wv);
            }
            Event::UserEvent(UserEvent::PageTitleChanged { tab_id, title }) => {
                if let Some(tab) = state.tabs.iter_mut().find(|t| t.id == tab_id) {
                    if !title.trim().is_empty() {
                        tab.title = title.clone();
                        if !tab.incognito && !tab.url.starts_with("kontur://") {
                            let _ = state.storage.record_visit(&tab.url, &title);
                        }
                    }
                }
                state.sync_ui(&shell_wv);
            }
            Event::UserEvent(UserEvent::DownloadStarted { url, path }) => {
                let filename = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file")
                    .to_string();
                let path_str = path.to_string_lossy().to_string();
                let _ = state.storage.add_download(
                    &filename,
                    &url,
                    &path_str,
                    "Загрузка...",
                    None,
                );
                state.downloads.insert(
                    0,
                    DownloadRecord {
                        filename,
                        url,
                        path: path_str,
                        status: "Загрузка...".to_string(),
                        sha256: None,
                    },
                );
                state.push_downloads(&shell_wv);
            }
            Event::UserEvent(UserEvent::DownloadCompleted { url, path, success }) => {
                let path_str = path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                let status_str = if success { "Завершено" } else { "Ошибка" };
                let _ = state
                    .storage
                    .update_download_status(&url, &path_str, status_str);
                if let Some(rec) = state
                    .downloads
                    .iter_mut()
                    .find(|d| d.url == url || (!path_str.is_empty() && d.path == path_str))
                {
                    rec.status = status_str.to_string();
                }
                if success {
                    if let Some(p) = path {
                        let hash_proxy = state.proxy.clone();
                        std::thread::spawn(move || {
                            if let Ok(sha) = sha256_file(&p) {
                                let _ = hash_proxy.send_event(UserEvent::DownloadHashed {
                                    path: p,
                                    sha256: sha,
                                });
                            }
                        });
                    }
                }
                state.push_downloads(&shell_wv);
            }
            Event::UserEvent(UserEvent::DownloadHashed { path, sha256 }) => {
                let path_str = path.to_string_lossy().to_string();
                let _ = state.storage.update_download_sha256(&path_str, &sha256);
                let file_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let expected = state.update_expected_hashes.get(&file_name).cloned();
                let mut verify_ok: Option<bool> = None;
                if let Some(idx) = state.downloads.iter().position(|d| d.path == path_str) {
                    state.downloads[idx].sha256 = Some(sha256.clone());
                    if let Some(expected) = expected {
                        let matches = expected.eq_ignore_ascii_case(&sha256);
                        let status = if matches {
                            "Скачано · SHA-256 обновления подтверждён"
                        } else {
                            "SHA-256 не совпадает — не запускайте!"
                        };
                        state.downloads[idx].status = status.to_string();
                        let rec_url = state.downloads[idx].url.clone();
                        let _ = state.storage.update_download_status(&rec_url, &path_str, status);
                        verify_ok = Some(matches);
                    }
                } else if let Some(expected) = expected {
                    verify_ok = Some(expected.eq_ignore_ascii_case(&sha256));
                }
                state.push_downloads(&shell_wv);
                match verify_ok {
                    Some(true) => show_toast(
                        &shell_wv,
                        "SHA-256 обновления подтверждён: файл совпадает с манифестом.",
                    ),
                    Some(false) => show_toast(
                        &shell_wv,
                        "ВНИМАНИЕ: SHA-256 обновления не совпадает с манифестом — не запускайте этот файл!",
                    ),
                    None => {}
                }
            }
            Event::UserEvent(UserEvent::MintsifryChecked(status)) => {
                if let Ok(json) = serde_json::to_string(&status) {
                    let _ = shell_wv.evaluate_script(&format!(
                        "window.__gxSetCertStatus && window.__gxSetCertStatus({json});"
                    ));
                }
            }
            Event::UserEvent(UserEvent::ScreenshotCaptured(res)) => {
                match res {
                    Ok(path) => {
                        let filename = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("screenshot.png")
                            .to_string();
                        let sha = sha256_file(&path).ok();
                        let path_str = path.to_string_lossy().to_string();
                        let _ = state.storage.add_download(
                            &filename,
                            "kontur://screenshot",
                            &path_str,
                            "Скриншот сохранён",
                            sha.as_deref(),
                        );
                        state.downloads.insert(
                            0,
                            DownloadRecord {
                                filename,
                                url: "kontur://screenshot".to_string(),
                                path: path_str,
                                status: "Скриншот сохранён".to_string(),
                                sha256: sha,
                            },
                        );
                        state.push_downloads(&shell_wv);
                        show_toast(&shell_wv, &format!("Скриншот сохранён: {}", state.downloads[0].filename));
                    }
                    Err(err) => {
                        state.downloads.insert(
                            0,
                            DownloadRecord {
                                filename: "screenshot_error.log".to_string(),
                                url: "kontur://screenshot".to_string(),
                                path: String::new(),
                                status: format!("Ошибка скриншота: {err}"),
                                sha256: None,
                            },
                        );
                        state.push_downloads(&shell_wv);
                        show_toast(&shell_wv, &format!("Ошибка скриншота: {err}"));
                    }
                }
            }
            Event::UserEvent(UserEvent::ThemeMediaPicked(res)) => {
                match res {
                    Ok(Some(info)) => {
                        state.theme.bg_media_file = Some(info.filename);
                        state.theme.bg_media_kind = Some(info.kind);
                        if let Ok(raw) = serde_json::to_string(&state.theme) {
                            let _ = state.storage.set_setting("theme_config", &raw);
                        }
                        state.push_theme_to_newtabs();
                        state.sync_ui(&shell_wv);
                        show_toast(&shell_wv, "Фон выбран и применён");
                    }
                    Ok(None) => {}
                    Err(err) => {
                        show_toast(&shell_wv, &format!("Ошибка выбора фона: {err}"));
                    }
                }
            }
            Event::UserEvent(UserEvent::ExtensionInstallDone(res)) => {
                match res {
                    Ok(ext) => {
                        state.push_chrome_extensions(&shell_wv);
                        show_toast(
                            &shell_wv,
                            &format!(
                                "Установлено: {} (применится к новым вкладкам / после перезапуска)",
                                ext.name
                            ),
                        );
                    }
                    Err(err) => {
                        show_toast(&shell_wv, &format!("Ошибка установки: {err}"));
                    }
                }
            }
            Event::UserEvent(UserEvent::FiltersRefreshed(total)) => {
                state.push_shield_details(&shell_wv);
                show_toast(&shell_wv, &format!("Фильтры Щита обновлены ({total} правил)"));
            }
            Event::UserEvent(UserEvent::FaviconReady { host }) => {
                state.favicon_inflight.remove(&host);
                state.sync_ui(&shell_wv);
                state.push_newtab_data_to_tabs();
                for tab in &state.tabs {
                    if tab.url.starts_with("kontur://newtab") {
                        if let Some(wv) = &tab.webview {
                            let _ = wv.evaluate_script(
                                "window.__gxRefreshFavicons && window.__gxRefreshFavicons();",
                            );
                        }
                    }
                }
            }
            Event::UserEvent(UserEvent::ProfileImportPicked(res)) => match res {
                Ok(Some(path)) => {
                    let msg = serde_json::json!({
                        "cmd": "profile_import",
                        "path": path.to_string_lossy().to_string(),
                    })
                    .to_string();
                    let mut dummy_cf = ControlFlow::Wait;
                    let _ = handle_ipc_command(&msg, &mut state, &window, &shell_wv, &mut dummy_cf);
                }
                Ok(None) => {}
                Err(err) => show_toast(&shell_wv, &format!("Ошибка выбора файла профиля: {err}")),
            },
            Event::UserEvent(UserEvent::LiveScenePicked(res)) => match res {
                Ok(Some((name, info))) => {
                    state.add_custom_live_scene(name, info, &shell_wv);
                }
                Ok(None) => {}
                Err(err) => show_toast(&shell_wv, &format!("Ошибка добавления сцены: {err}")),
            },
            Event::UserEvent(UserEvent::PasswordsCsvPicked(res)) => match res {
                Ok(Some(path)) => {
                    if let Ok(j) = serde_json::to_string(&path.to_string_lossy().to_string()) {
                        let _ = shell_wv.evaluate_script(&format!(
                            "window.__gxOnPickedImportCsv && window.__gxOnPickedImportCsv({j});"
                        ));
                    }
                }
                Ok(None) => {}
                Err(err) => show_toast(&shell_wv, &format!("Ошибка выбора CSV: {err}")),
            },
            Event::UserEvent(UserEvent::UpdateCheckDone(res)) => match res {
                Ok(payload) => {
                    state.update_expected_hashes.clear();
                    if payload
                        .get("hasUpdate")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        if let (Some(sha), Some(name)) = (
                            payload.get("sha256").and_then(|v| v.as_str()),
                            payload.get("downloadName").and_then(|v| v.as_str()),
                        ) {
                            state
                                .update_expected_hashes
                                .insert(name.to_ascii_lowercase(), sha.to_string());
                        }
                    }
                    let _ = shell_wv.evaluate_script(&format!(
                        "window.__gxSetUpdateStatus && window.__gxSetUpdateStatus({payload});"
                    ));
                }
                Err(err) => {
                    let payload = serde_json::json!({
                        "currentVersion": env!("CARGO_PKG_VERSION"),
                        "hasUpdate": false,
                        "message": format!("Не удалось проверить обновления: {err}")
                    });
                    let _ = shell_wv.evaluate_script(&format!(
                        "window.__gxSetUpdateStatus && window.__gxSetUpdateStatus({payload});"
                    ));
                }
            },
            Event::UserEvent(UserEvent::WeatherLoaded { tab_id, result }) => {
                let title_update = match &result {
                    Ok(val) => {
                        let city = val.get("city").and_then(|v| v.as_str()).unwrap_or("");
                        let temp = val.get("currentTemp").and_then(|v| v.as_i64());
                        match (city.is_empty(), temp) {
                            (false, Some(t)) => Some(format!("Погода — {city} ({t}°C)")),
                            _ => None,
                        }
                    }
                    Err(_) => None,
                };
                if let Some(tab) = state
                    .tabs
                    .iter_mut()
                    .find(|t| t.id == tab_id && t.url.starts_with("kontur://weather"))
                {
                    if let Some(new_title) = title_update {
                        tab.title = new_title;
                    }
                    if let Some(wv) = &tab.webview {
                        match result {
                            Ok(val) => {
                                let _ = wv.evaluate_script(&format!(
                                    "window.__gxSetWeatherData && window.__gxSetWeatherData({val});"
                                ));
                            }
                            Err(err) => {
                                let err_payload = serde_json::json!({ "error": err });
                                let _ = wv.evaluate_script(&format!(
                                    "window.__gxSetWeatherError && window.__gxSetWeatherError({err_payload});"
                                ));
                            }
                        }
                    }
                }
                state.sync_ui(&shell_wv);
            }
            Event::UserEvent(UserEvent::WeatherSearchDone { tab_id, result }) => {
                if let Some(tab) = state
                    .tabs
                    .iter()
                    .find(|t| t.id == tab_id && t.url.starts_with("kontur://weather"))
                {
                    if let Some(wv) = &tab.webview {
                        let payload = match result {
                            Ok(val) => val,
                            Err(_) => serde_json::json!([]),
                        };
                        let _ = wv.evaluate_script(&format!(
                            "window.__gxSetWeatherSearchResults && window.__gxSetWeatherSearchResults({payload});"
                        ));
                    }
                }
            }
            Event::UserEvent(UserEvent::Tick2s) => {
                if state.vault.check_auto_lock() {
                    state.push_vault_state(&shell_wv, Some("Сейф автоматически заблокирован"));
                    state.sync_ui(&shell_wv);
                } else if state.vault.is_unlocked() {
                    let payload = serde_json::json!({
                        "remainingLockSecs": state.vault.remaining_lock_secs(),
                        "autoLockSecs": state.vault.auto_lock_secs(),
                        "entries": state.vault.list_public_entries_passive(),
                    });
                    let _ = shell_wv.evaluate_script(&format!(
                        "window.__gxUpdateVaultTick && window.__gxUpdateVaultTick({payload});"
                    ));
                }
                if let Ok(guard) = state.adblocker.read() {
                    if guard.blocked_count != state.last_blocked_count {
                        state.last_blocked_count = guard.blocked_count;
                        let count = guard.blocked_count;
                        drop(guard);
                        let _ = shell_wv.evaluate_script(&format!(
                            "window.__gxUpdateBlockedCount && window.__gxUpdateBlockedCount({count});"
                        ));
                        state.push_shield_details(&shell_wv);
                    }
                }
                let active_id = state.active_tab_id();
                let split_id = if state.split_enabled {
                    state.split_tab_id
                } else {
                    None
                };
                let mut auto_slept = false;
                for tab in &mut state.tabs {
                    if Some(tab.id) != active_id
                        && Some(tab.id) != split_id
                        && !tab.pinned
                        && !tab.sleeping
                        && tab.webview.is_some()
                        && tab.last_active.elapsed() >= Duration::from_secs(300)
                    {
                        tab.webview = None;
                        tab.sleeping = true;
                        auto_slept = true;
                    }
                }
                if auto_slept {
                    state.sync_ui(&shell_wv);
                }
                if let (Some(pid), Ok(mut sys_guard)) = (current_pid, sys.lock()) {
                    sys_guard.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
                    if let Some(proc_info) = sys_guard.process(pid) {
                        let cpu = proc_info.cpu_usage();
                        let ram_mb = proc_info.memory() as f64 / (1024.0 * 1024.0);
                        let payload = serde_json::json!({ "cpu": cpu, "ram_mb": ram_mb });
                        let _ = shell_wv.evaluate_script(&format!(
                            "window.__gxUpdateTelemetry && window.__gxUpdateTelemetry({payload});"
                        ));
                    }
                }
            }
            _ => {}
        }
    });
}

fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let mut parts = clean.split(['.', '-', '+']);
    let maj = parts.next()?.parse::<u64>().ok()?;
    let min = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let pat = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((maj, min, pat))
}

fn is_newer_version(latest: &str, current: &str) -> bool {
    match (parse_semver_tuple(latest), parse_semver_tuple(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

const RISKY_DOWNLOAD_EXTENSIONS: &[&str] = &[
    "exe", "msi", "msp", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse",
    "wsf", "wsh", "hta", "lnk", "reg", "cpl", "jar", "gadget", "msc",
];

fn is_risky_download_name(name: &str) -> bool {
    let trimmed = name.trim().trim_end_matches(['.', ' ']);
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let base = base.trim_end_matches(['.', ' ']);
    let Some((_, ext)) = base.rsplit_once('.') else {
        return false;
    };
    let ext = ext.to_ascii_lowercase();
    RISKY_DOWNLOAD_EXTENSIONS.iter().any(|risky| *risky == ext)
}

fn normalize_sha256_hex(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim().to_ascii_lowercase();
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(s)
    } else {
        None
    }
}

fn https_url_or_empty(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.to_ascii_lowercase().starts_with("https://") {
        trimmed.to_string()
    } else {
        String::new()
    }
}

fn download_file_name_from_url(url: &str) -> Option<String> {
    let without_fragment = url.split('#').next().unwrap_or(url);
    let without_query = without_fragment.split('?').next().unwrap_or(without_fragment);
    let name = without_query.trim_end_matches('/').rsplit('/').next()?.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_exact(raw: &str, out_len: usize) -> Option<Vec<u8>> {
    let s = raw.trim();
    if s.len() != out_len * 2 {
        return None;
    }
    let bytes = s.as_bytes();
    if !bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let nibble = |b: u8| -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => b - b'A' + 10,
        }
    };
    let mut out = Vec::with_capacity(out_len);
    for i in (0..bytes.len()).step_by(2) {
        out.push((nibble(bytes[i]) << 4) | nibble(bytes[i + 1]));
    }
    Some(out)
}

struct UpdateManifestFields {
    version: String,
    download_url: String,
    sha256: String,
    portable_url: String,
    portable_sha256: String,
    notes: String,
}

fn update_manifest_fields(json: &serde_json::Value) -> UpdateManifestFields {
    let text = |key: &str| {
        json.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let download_url = if json.get("downloadUrl").is_some() {
        text("downloadUrl")
    } else {
        text("url")
    };
    UpdateManifestFields {
        version: text("version"),
        download_url,
        sha256: text("sha256").to_ascii_lowercase(),
        portable_url: text("portableUrl"),
        portable_sha256: text("portableSha256").to_ascii_lowercase(),
        notes: text("notes"),
    }
}

fn update_manifest_canonical_payload(fields: &UpdateManifestFields) -> String {
    format!(
        "{UPDATE_MANIFEST_CANONICAL_PREFIX}\nversion={}\ndownloadUrl={}\nsha256={}\nportableUrl={}\nportableSha256={}\nnotes={}",
        fields.version,
        fields.download_url,
        fields.sha256,
        fields.portable_url,
        fields.portable_sha256,
        fields.notes
    )
}

fn verify_update_manifest_signature(payload: &str, signature_hex: &str, pubkey_hex: &str) -> bool {
    let Some(sig) = hex_decode_exact(signature_hex, 64) else {
        return false;
    };
    let Some(pk) = hex_decode_exact(pubkey_hex, 32) else {
        return false;
    };
    UnparsedPublicKey::new(&ED25519, pk.as_slice())
        .verify(payload.as_bytes(), &sig)
        .is_ok()
}

fn sign_update_manifest_value(json: &mut serde_json::Value, seed: &[u8; 32]) -> Result<()> {
    let fields = update_manifest_fields(json);
    let payload = update_manifest_canonical_payload(&fields);
    let keypair = Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| anyhow!("Некорректный seed ключа Ed25519"))?;
    let signature = keypair.sign(payload.as_bytes());
    let obj = json
        .as_object_mut()
        .ok_or_else(|| anyhow!("Манифест обновлений должен быть JSON-объектом"))?;
    obj.insert(
        "signature".to_string(),
        serde_json::Value::String(hex_encode(signature.as_ref())),
    );
    Ok(())
}

fn parse_update_manifest(json: &serde_json::Value, current: &str) -> Result<serde_json::Value> {
    parse_update_manifest_with_key(json, current, Some(UPDATE_MANIFEST_PUBKEY_HEX))
}

fn parse_update_manifest_with_key(
    json: &serde_json::Value,
    current: &str,
    pubkey_hex: Option<&str>,
) -> Result<serde_json::Value> {
    let fields = update_manifest_fields(json);
    let latest = fields.version.clone();
    if latest.is_empty() {
        anyhow::bail!("В манифесте не указано поле version");
    }
    let has_update = is_newer_version(&latest, current);
    let mut download_url = https_url_or_empty(&fields.download_url);
    let mut sha256 = if download_url.is_empty() {
        None
    } else {
        normalize_sha256_hex(Some(fields.sha256.as_str()))
    };
    let mut download_name = if has_update && !download_url.is_empty() {
        download_file_name_from_url(&download_url)
    } else {
        None
    };

    let signature_present = json
        .get("signature")
        .and_then(|v| v.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let signature_valid = match pubkey_hex.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pk) => {
            let signature_hex = json
                .get("signature")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            verify_update_manifest_signature(
                &update_manifest_canonical_payload(&fields),
                signature_hex,
                pk,
            )
        }
        None => true,
    };
    if !signature_valid {
        download_url.clear();
        sha256 = None;
        download_name = None;
    }

    let notes = if signature_valid {
        fields.notes.clone()
    } else {
        String::new()
    };
    let message = if has_update {
        if !signature_valid {
            format!(
                "Доступна новая версия Контур GX v{latest} (у вас v{current}), но манифест обновлений не прошёл проверку подписи Ed25519 — загрузка заблокирована."
            )
        } else if download_url.is_empty() {
            format!(
                "Доступна новая версия Контур GX v{latest} (у вас v{current}), но в манифесте нет HTTPS-ссылки на загрузку."
            )
        } else {
            format!("Доступна новая версия Контур GX v{latest} (у вас v{current}).")
        }
    } else if !signature_valid {
        format!(
            "У вас установлена последняя версия Контур GX v{current}, но манифест обновлений не прошёл проверку подписи Ed25519."
        )
    } else {
        format!("У вас установлена последняя версия Контур GX v{current}.")
    };
    Ok(serde_json::json!({
        "currentVersion": current,
        "latestVersion": latest,
        "hasUpdate": has_update,
        "downloadUrl": download_url,
        "downloadName": download_name,
        "sha256": sha256,
        "notes": notes,
        "signatureValid": signature_valid,
        "signaturePresent": signature_present,
        "message": message
    }))
}

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == flag {
            return iter
                .next()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
        }
        if let Some(rest) = arg.strip_prefix(&prefix) {
            let rest = rest.trim();
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }
    None
}

fn generate_update_key_file(path: &Path) -> Result<()> {
    if path.exists() {
        anyhow::bail!(
            "Файл ключа уже существует: {} (не перезаписываю)",
            path.display()
        );
    }
    let mut pub_path_os = path.as_os_str().to_os_string();
    pub_path_os.push(".pub");
    let pub_path = PathBuf::from(pub_path_os);
    if pub_path.exists() {
        anyhow::bail!(
            "Файл публичного ключа уже существует: {}",
            pub_path.display()
        );
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let rng = SystemRandom::new();
    let mut seed = [0u8; 32];
    rng.fill(&mut seed)
        .map_err(|_| anyhow!("Не удалось получить случайные байты для ключа"))?;
    let keypair = Ed25519KeyPair::from_seed_unchecked(&seed)
        .map_err(|_| anyhow!("Не удалось создать ключ Ed25519"))?;
    let mut pub_hex = hex_encode(keypair.public_key().as_ref());
    let mut seed_hex = hex_encode(&seed);
    fs::write(path, format!("{seed_hex}\n"))?;
    fs::write(&pub_path, format!("{pub_hex}\n"))?;
    seed.zeroize();
    seed_hex.zeroize();
    pub_hex.zeroize();
    Ok(())
}

fn sign_update_manifest_file(manifest_path: &Path, key_path: &Path) -> Result<()> {
    let mut raw_key = fs::read_to_string(key_path)
        .with_context(|| format!("Не удалось прочитать ключ {}", key_path.display()))?;
    let parsed_seed = hex_decode_exact(raw_key.trim_start_matches('\u{feff}'), 32);
    raw_key.zeroize();
    let mut seed_vec =
        parsed_seed.ok_or_else(|| anyhow!("Ключ Ed25519 должен быть 64 hex-символами (seed)"))?;
    let mut seed: [u8; 32] = seed_vec
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("Некорректная длина ключа Ed25519"))?;
    seed_vec.zeroize();
    let raw_manifest = fs::read_to_string(manifest_path)
        .with_context(|| format!("Не удалось прочитать манифест {}", manifest_path.display()))?;
    let mut json: serde_json::Value =
        serde_json::from_str(raw_manifest.trim_start_matches('\u{feff}'))
            .with_context(|| format!("Некорректный JSON в {}", manifest_path.display()))?;
    let sign_result = sign_update_manifest_value(&mut json, &seed);
    seed.zeroize();
    sign_result?;
    let output = serde_json::to_string_pretty(&json)? + "\n";
    fs::write(manifest_path, output)?;
    Ok(())
}

fn run_update_key_cli(args: &[String]) -> Result<()> {
    if args
        .iter()
        .any(|a| a == "--generate-update-key" || a.starts_with("--generate-update-key="))
    {
        let path = parse_flag_value(args, "--generate-update-key")
            .ok_or_else(|| anyhow!("Укажите путь: --generate-update-key <path>"))?;
        return generate_update_key_file(Path::new(&path));
    }
    if args
        .iter()
        .any(|a| a == "--sign-update-manifest" || a.starts_with("--sign-update-manifest="))
    {
        let manifest = parse_flag_value(args, "--sign-update-manifest")
            .ok_or_else(|| anyhow!("Укажите путь: --sign-update-manifest <json>"))?;
        let key_file = parse_flag_value(args, "--key-file")
            .ok_or_else(|| anyhow!("Укажите файл ключа: --key-file <path>"))?;
        return sign_update_manifest_file(Path::new(&manifest), Path::new(&key_file));
    }
    anyhow::bail!("Неизвестная служебная команда")
}

fn check_update_manifest(manifest_url: &str) -> Result<serde_json::Value> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(6))
        .timeout_read(Duration::from_secs(8))
        .redirects(3)
        .build();
    let resp = agent
        .get(manifest_url)
        .set("User-Agent", concat!("KonturGX/", env!("CARGO_PKG_VERSION")))
        .call()?;
    let mut raw = Vec::new();
    resp.into_reader().take(65_536).read_to_end(&mut raw)?;
    let json: serde_json::Value = serde_json::from_slice(&raw)?;
    parse_update_manifest(&json, env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipc_command_deserialization_contracts() {
        let cmd1: IpcCommand =
            serde_json::from_str(r#"{"cmd":"close_tabs_to_right","tab_id":42}"#).unwrap();
        assert!(matches!(cmd1, IpcCommand::CloseTabsToRight { tab_id: 42 }));

        let cmd2: IpcCommand =
            serde_json::from_str(r#"{"cmd":"workspace_create","name":"Учёба","icon":"📚"}"#)
                .unwrap();
        assert!(matches!(cmd2, IpcCommand::WorkspaceCreate { .. }));

        let cmd3: IpcCommand =
            serde_json::from_str(r#"{"cmd":"workspace_rename","id":"work","name":"Офис"}"#)
                .unwrap();
        assert!(matches!(cmd3, IpcCommand::WorkspaceRename { .. }));

        let cmd4: IpcCommand =
            serde_json::from_str(r#"{"cmd":"workspace_delete","id":"ws_1"}"#).unwrap();
        assert!(matches!(cmd4, IpcCommand::WorkspaceDelete { .. }));

        let cmd5: IpcCommand =
            serde_json::from_str(r#"{"cmd":"collection_save_current","title":"Сет"}"#).unwrap();
        assert!(matches!(cmd5, IpcCommand::CollectionSaveCurrent { .. }));

        let cmd6: IpcCommand =
            serde_json::from_str(r#"{"cmd":"collection_open","id":7}"#).unwrap();
        assert!(matches!(cmd6, IpcCommand::CollectionOpen { id: 7 }));

        let cmd7: IpcCommand =
            serde_json::from_str(r#"{"cmd":"register_default_browser"}"#).unwrap();
        assert!(matches!(cmd7, IpcCommand::RegisterDefaultBrowser));

        let cmd8: IpcCommand =
            serde_json::from_str(r#"{"cmd":"profile_export"}"#).unwrap();
        assert!(matches!(cmd8, IpcCommand::ProfileExport));

        let cmd9: IpcCommand =
            serde_json::from_str(r#"{"cmd":"profile_import","path":"C:\\p.gxprofile.json"}"#)
                .unwrap();
        assert!(matches!(cmd9, IpcCommand::ProfileImport { .. }));

        let c1: ContentIpcCommand =
            serde_json::from_str(r#"{"cmd":"newtab_live_scene_changed","scene":"mage"}"#).unwrap();
        assert!(matches!(c1, ContentIpcCommand::NewtabLiveSceneChanged { .. }));

        let c2: ContentIpcCommand = serde_json::from_str(
            r#"{"cmd":"newtab_prefetch_favicons","urls":["https://ya.ru","https://vk.com"]}"#,
        )
        .unwrap();
        assert!(matches!(c2, ContentIpcCommand::NewtabPrefetchFavicons { .. }));

        let cmd_ls: IpcCommand =
            serde_json::from_str(r#"{"cmd":"live_scene_add_from_path","path":"C:\\v.mp4"}"#)
                .unwrap();
        assert!(matches!(cmd_ls, IpcCommand::LiveSceneAddFromPath { .. }));

        let c3: ContentIpcCommand =
            serde_json::from_str(r#"{"cmd":"newtab_pick_custom_scene"}"#).unwrap();
        assert!(matches!(c3, ContentIpcCommand::NewtabPickCustomScene));

        let c4: ContentIpcCommand =
            serde_json::from_str(r#"{"cmd":"newtab_rename_custom_scene","id":"custom_1","name":"Ночь"}"#)
                .unwrap();
        assert!(matches!(c4, ContentIpcCommand::NewtabRenameCustomScene { .. }));

        let c5: ContentIpcCommand =
            serde_json::from_str(r#"{"cmd":"newtab_delete_custom_scene","id":"custom_1"}"#).unwrap();
        assert!(matches!(c5, ContentIpcCommand::NewtabDeleteCustomScene { .. }));

        let cmd_panel: IpcCommand =
            serde_json::from_str(r#"{"cmd":"panel_toggle_width"}"#).unwrap();
        assert!(matches!(cmd_panel, IpcCommand::PanelToggleWidth));

        let cmd_ext_open: IpcCommand =
            serde_json::from_str(r#"{"cmd":"extension_open","id":"abc","target":"popup"}"#)
                .unwrap();
        assert!(matches!(cmd_ext_open, IpcCommand::ExtensionOpen { .. }));

        let cmd_imp: IpcCommand = serde_json::from_str(
            r#"{"cmd":"import_quick_browser_data","bookmarks":true,"history":true}"#,
        )
        .unwrap();
        assert!(matches!(cmd_imp, IpcCommand::ImportQuickBrowserData { .. }));

        let cmd_wr: ContentIpcCommand = serde_json::from_str(
            r#"{"cmd":"weather_request","force_geo":true}"#,
        )
        .unwrap();
        assert!(matches!(cmd_wr, ContentIpcCommand::WeatherRequest { force_geo: Some(true), .. }));

        let cmd_ws: ContentIpcCommand = serde_json::from_str(
            r#"{"cmd":"weather_search","query":"Москва"}"#,
        )
        .unwrap();
        assert!(matches!(cmd_ws, ContentIpcCommand::WeatherSearch { .. }));

        let cmd_wsave: ContentIpcCommand = serde_json::from_str(
            r#"{"cmd":"weather_save_cities","cities_json":"[]"}"#,
        )
        .unwrap();
        assert!(matches!(cmd_wsave, ContentIpcCommand::WeatherSaveCities { .. }));

        assert!(is_newer_version("1.0.1", "1.0.0"));
        assert!(is_newer_version("v1.2.0", "1.1.9"));
        assert!(!is_newer_version("1.0.0", "1.0.0"));
    }

    #[test]
    fn test_parse_update_manifest_sha256_and_url_policy() {
        let manifest = serde_json::json!({
            "version": "9.9.9",
            "downloadUrl": "https://example.org/releases/kontur-gx-setup-9.9.9.exe",
            "sha256": "A".repeat(64),
            "notes": "test"
        });
        let payload = parse_update_manifest_with_key(&manifest, "1.0.2", None).unwrap();
        let expected_hash = "a".repeat(64);
        assert_eq!(payload["hasUpdate"], true);
        assert_eq!(payload["sha256"].as_str(), Some(expected_hash.as_str()));
        assert_eq!(payload["downloadName"].as_str(), Some("kontur-gx-setup-9.9.9.exe"));
        assert_eq!(
            payload["downloadUrl"].as_str(),
            Some("https://example.org/releases/kontur-gx-setup-9.9.9.exe")
        );
        assert_eq!(payload["signatureValid"], true);

        let bad_hash = serde_json::json!({
            "version": "9.9.9",
            "downloadUrl": "https://example.org/kontur.exe",
            "sha256": "not-a-hash"
        });
        let payload = parse_update_manifest_with_key(&bad_hash, "1.0.2", None).unwrap();
        assert_eq!(payload["hasUpdate"], true);
        assert!(payload["sha256"].is_null());

        let http_url = serde_json::json!({
            "version": "9.9.9",
            "downloadUrl": "http://example.org/kontur.exe",
            "sha256": "b".repeat(64)
        });
        let payload = parse_update_manifest_with_key(&http_url, "1.0.2", None).unwrap();
        assert_eq!(payload["downloadUrl"].as_str(), Some(""));
        assert!(payload["sha256"].is_null());
        assert!(payload["downloadName"].is_null());
        assert!(payload["message"].as_str().unwrap().contains("HTTPS"));

        let same_version = serde_json::json!({
            "version": "1.0.2",
            "downloadUrl": "https://example.org/old.exe",
            "sha256": "c".repeat(64)
        });
        let payload = parse_update_manifest_with_key(&same_version, "1.0.2", None).unwrap();
        assert_eq!(payload["hasUpdate"], false);
        assert!(payload["downloadName"].is_null());

        let missing_version = serde_json::json!({ "downloadUrl": "https://example.org/x.exe" });
        assert!(parse_update_manifest_with_key(&missing_version, "1.0.2", None).is_err());

        assert_eq!(normalize_sha256_hex(Some("  ABC  ")), None);
        assert_eq!(
            download_file_name_from_url("https://x.test/a/b.exe?token=1#frag").as_deref(),
            Some("b.exe")
        );
    }

    #[test]
    fn test_update_manifest_ed25519_signature() {
        let seed = [7u8; 32];
        let keypair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let pubkey_hex = hex_encode(keypair.public_key().as_ref());

        let mut manifest = serde_json::json!({
            "version": "9.9.9",
            "downloadUrl": "https://example.org/releases/kontur-gx-setup-9.9.9.exe",
            "sha256": "A".repeat(64),
            "portableUrl": "https://example.org/releases/kontur-gx-portable.zip",
            "portableSha256": "B".repeat(64),
            "notes": "test"
        });

        let missing = parse_update_manifest_with_key(&manifest, "1.0.2", Some(&pubkey_hex)).unwrap();
        assert_eq!(missing["signatureValid"], false);
        assert_eq!(missing["signaturePresent"], false);
        assert_eq!(missing["downloadUrl"].as_str(), Some(""));
        assert!(missing["sha256"].is_null());
        assert!(missing["downloadName"].is_null());
        assert!(missing["message"].as_str().unwrap().contains("подписи"));

        sign_update_manifest_value(&mut manifest, &seed).unwrap();
        let valid = parse_update_manifest_with_key(&manifest, "1.0.2", Some(&pubkey_hex)).unwrap();
        assert_eq!(valid["signatureValid"], true);
        assert_eq!(valid["signaturePresent"], true);
        assert_eq!(
            valid["downloadUrl"].as_str(),
            Some("https://example.org/releases/kontur-gx-setup-9.9.9.exe")
        );
        assert_eq!(valid["sha256"].as_str(), Some("a".repeat(64).as_str()));

        let mut tampered = manifest.clone();
        tampered["sha256"] = serde_json::Value::String("C".repeat(64));
        let bad = parse_update_manifest_with_key(&tampered, "1.0.2", Some(&pubkey_hex)).unwrap();
        assert_eq!(bad["signatureValid"], false);
        assert_eq!(bad["downloadUrl"].as_str(), Some(""));
        assert!(bad["sha256"].is_null());

        let mut tampered_notes = manifest.clone();
        tampered_notes["notes"] = serde_json::Value::String("evil".to_string());
        let bad_notes =
            parse_update_manifest_with_key(&tampered_notes, "1.0.2", Some(&pubkey_hex)).unwrap();
        assert_eq!(bad_notes["signatureValid"], false);

        let mut bad_sig = manifest.clone();
        bad_sig["signature"] = serde_json::Value::String("zz".to_string());
        let bad_sig_payload =
            parse_update_manifest_with_key(&bad_sig, "1.0.2", Some(&pubkey_hex)).unwrap();
        assert_eq!(bad_sig_payload["signatureValid"], false);

        let wrong_key = hex_encode(
            Ed25519KeyPair::from_seed_unchecked(&[9u8; 32])
                .unwrap()
                .public_key()
                .as_ref(),
        );
        let wrong = parse_update_manifest_with_key(&manifest, "1.0.2", Some(&wrong_key)).unwrap();
        assert_eq!(wrong["signatureValid"], false);
        assert_eq!(wrong["downloadUrl"].as_str(), Some(""));
    }

    #[test]
    fn test_embedded_update_pubkey_and_repo_manifest() {
        assert_eq!(
            UPDATE_MANIFEST_PUBKEY_HEX.len(),
            64,
            "встройте публичный ключ Ed25519 (64 hex-символа)"
        );
        assert!(UPDATE_MANIFEST_PUBKEY_HEX.bytes().all(|b| b.is_ascii_hexdigit()));
        let repo_manifest: serde_json::Value =
            serde_json::from_str(include_str!("../latest.json")).unwrap();
        let payload = parse_update_manifest(&repo_manifest, "1.0.2").unwrap();
        assert_eq!(payload["signatureValid"], true);
        assert_eq!(payload["signaturePresent"], true);
    }

    #[test]
    fn test_risky_download_names() {
        for name in [
            "setup.exe",
            "C:\\Users\\x\\Downloads\\SETUP.EXE",
            "installer.msi",
            "script.ps1",
            "run.bat",
            "invoice.pdf.exe",
            "weird.exe.",
            "file.js",
        ] {
            assert!(is_risky_download_name(name), "должен быть опасным: {name}");
        }
        for name in ["report.pdf", "archive.zip", "photo.png", "noext", "exe", "file.exe.txt"] {
            assert!(!is_risky_download_name(name), "не должен быть опасным: {name}");
        }
    }
}
