#![forbid(unsafe_code)]

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

pub type SharedAdBlocker = Arc<RwLock<AdBlocker>>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum UrlVerdict {
    Allowed {
        url: String,
        badge: String,
    },
    Upgraded {
        url: String,
        original: String,
    },
    PhishingWarning {
        url: String,
        host: String,
        reason: String,
    },
    Blocked {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SidePanelPreset {
    pub id: &'static str,
    pub title: &'static str,
    pub short: &'static str,
    pub url: &'static str,
    pub accent: &'static str,
}

pub fn runet_side_panel_presets() -> Vec<SidePanelPreset> {
    vec![
        SidePanelPreset {
            id: "telegram",
            title: "Telegram",
            short: "TG",
            url: "https://web.telegram.org/k/",
            accent: "#29B6F6",
        },
        SidePanelPreset {
            id: "max",
            title: "MAX Мессенджер",
            short: "MX",
            url: "https://web.max.ru/",
            accent: "#7B61FF",
        },
        SidePanelPreset {
            id: "vk",
            title: "ВКонтакте",
            short: "ВК",
            url: "https://vk.com/",
            accent: "#0077FF",
        },
        SidePanelPreset {
            id: "yamusic",
            title: "Яндекс Музыка",
            short: "ЯМ",
            url: "https://music.yandex.ru/",
            accent: "#FFCC00",
        },
        SidePanelPreset {
            id: "kinopoisk",
            title: "Кинопоиск",
            short: "КП",
            url: "https://www.kinopoisk.ru/",
            accent: "#FF5500",
        },
        SidePanelPreset {
            id: "deepseek",
            title: "DeepSeek AI",
            short: "DS",
            url: "https://chat.deepseek.com/",
            accent: "#4D6BFE",
        },
        SidePanelPreset {
            id: "qwen",
            title: "Qwen AI",
            short: "QW",
            url: "https://chat.qwen.ai/",
            accent: "#615CED",
        },
        SidePanelPreset {
            id: "alice",
            title: "Нейро / Алиса",
            short: "ИИ",
            url: "https://ya.ru/",
            accent: "#9D4EDD",
        },
        SidePanelPreset {
            id: "gosuslugi",
            title: "Госуслуги",
            short: "ГУ",
            url: "https://www.gosuslugi.ru/",
            accent: "#0D4CD3",
        },
    ]
}

#[derive(Debug, Clone, Default)]
pub struct SecurityPolicy {
    pub allow_http_upgrade: bool,
}

impl SecurityPolicy {
    pub fn new() -> Self {
        Self {
            allow_http_upgrade: true,
        }
    }

    pub fn inspect_url(&self, raw: &str) -> UrlVerdict {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return UrlVerdict::Blocked {
                reason: "Пустой URL".to_string(),
            };
        }

        if trimmed.eq_ignore_ascii_case("about:blank") {
            return UrlVerdict::Allowed {
                url: "about:blank".to_string(),
                badge: "LOCAL".to_string(),
            };
        }

        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("javascript:")
            || lower.starts_with("data:")
            || lower.starts_with("vbscript:")
            || lower.starts_with("file:")
            || lower.starts_with("blob:")
            || lower.starts_with("ftp:")
        {
            return UrlVerdict::Blocked {
                reason: format!("Опасная схема URL заблокирована политикой: {trimmed}"),
            };
        }

        if lower.starts_with("kontur://") {
            return UrlVerdict::Allowed {
                url: trimmed.to_string(),
                badge: "KONTUR".to_string(),
            };
        }
        if let Some(rest) = lower.strip_prefix("chrome-extension://") {
            let ext_host = rest.split('/').next().unwrap_or("");
            if ext_host.len() == 32 && ext_host.chars().all(|c| matches!(c, 'a'..='p')) {
                return UrlVerdict::Allowed {
                    url: trimmed.to_string(),
                    badge: "EXT".to_string(),
                };
            }
            return UrlVerdict::Blocked {
                reason: "Некорректный ID расширения chrome-extension://".to_string(),
            };
        }
        if lower.starts_with("http://kontur.newtab") || lower.starts_with("https://kontur.newtab")
        {
            let prefix_len = if lower.starts_with("https://") {
                "https://kontur.newtab".len()
            } else {
                "http://kontur.newtab".len()
            };
            let rest = &trimmed[prefix_len..];
            if rest.is_empty() || rest.starts_with('/') || rest.starts_with('?') {
                let suffix = if rest == "/" { "" } else { rest };
                return UrlVerdict::Allowed {
                    url: format!("kontur://newtab{suffix}"),
                    badge: "KONTUR".to_string(),
                };
            }
        }
        if lower.starts_with("http://kontur.weather") || lower.starts_with("https://kontur.weather")
        {
            let prefix_len = if lower.starts_with("https://") {
                "https://kontur.weather".len()
            } else {
                "http://kontur.weather".len()
            };
            let rest = &trimmed[prefix_len..];
            if rest.is_empty() || rest.starts_with('/') || rest.starts_with('?') {
                let suffix = if rest == "/" { "" } else { rest };
                return UrlVerdict::Allowed {
                    url: format!("kontur://weather{suffix}"),
                    badge: "KONTUR".to_string(),
                };
            }
        }

        let mut upgraded_from: Option<String> = None;
        let mut is_plain_http = false;
        let candidate = if lower.starts_with("http://") {
            if self.allow_http_upgrade {
                let upgraded = format!("https://{}", &trimmed[7..]);
                upgraded_from = Some(trimmed.to_string());
                upgraded
            } else {
                is_plain_http = true;
                trimmed.to_string()
            }
        } else if lower.starts_with("https://") {
            trimmed.to_string()
        } else {
            return UrlVerdict::Blocked {
                reason: "Схема не входит в белый список (разрешены https://, kontur://, about:blank)".to_string(),
            };
        };

        let parsed = match Url::parse(&candidate) {
            Ok(u) => u,
            Err(e) => {
                return UrlVerdict::Blocked {
                    reason: format!("Некорректный URL: {e}"),
                };
            }
        };

        let host = match parsed.host_str() {
            Some(h) if !h.is_empty() => h.to_ascii_lowercase(),
            _ => {
                return UrlVerdict::Blocked {
                    reason: "Отсутствует доменное имя".to_string(),
                };
            }
        };

        if is_local_or_private_host(&host) {
            return UrlVerdict::Blocked {
                reason: format!("Доступ к локальной/внутренней сети заблокирован: {host}"),
            };
        }

        if has_idn_phishing_label(&host) {
            return UrlVerdict::PhishingWarning {
                url: parsed.to_string(),
                host,
                reason: "Обнаружен Punycode (xn--) — возможен IDN-фишинг (подмена домена)".to_string(),
            };
        }

        if let Some(orig) = upgraded_from {
            UrlVerdict::Upgraded {
                url: parsed.to_string(),
                original: orig,
            }
        } else {
            UrlVerdict::Allowed {
                url: parsed.to_string(),
                badge: if is_plain_http { "HTTP" } else { "HTTPS" }.to_string(),
            }
        }
    }

    pub fn is_navigation_allowed(&self, raw: &str) -> bool {
        matches!(
            self.inspect_url(raw),
            UrlVerdict::Allowed { .. }
                | UrlVerdict::Upgraded { .. }
                | UrlVerdict::PhishingWarning { .. }
        )
    }

    pub fn is_download_allowed(&self, filename_or_url: &str) -> bool {
        let clean = filename_or_url
            .split('?')
            .next()
            .unwrap_or(filename_or_url)
            .split('#')
            .next()
            .unwrap_or(filename_or_url)
            .trim()
            .to_ascii_lowercase();

        if clean.is_empty() {
            return false;
        }

        let blocked_exts = [
            ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
            ".wsh", ".scr", ".pif", ".com", ".hta", ".lnk", ".reg", ".dll", ".sys", ".drv",
            ".cpl", ".msp", ".mst", ".iso", ".img", ".vhd", ".vhdx", ".jar", ".sh",
        ];

        for ext in blocked_exts {
            if clean.ends_with(ext) {
                return false;
            }
        }

        // Проверка на двойное расширение вида invoice.pdf.exe или doc.scr
        let parts: Vec<&str> = clean.split('.').collect();
        if parts.len() >= 3 {
            if let Some(last) = parts.last() {
                let dotted = format!(".{last}");
                if blocked_exts.contains(&dotted.as_str()) {
                    return false;
                }
            }
        }

        true
    }

    pub fn workspace_profile_dir(&self, base_dir: &Path, workspace_id: &str) -> Result<PathBuf> {
        let trimmed = workspace_id.trim();
        if trimmed.is_empty()
            || trimmed.len() > 48
            || trimmed.contains("..")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains(':')
            || trimmed.contains('\0')
        {
            bail!("Недопустимый идентификатор пространства (возможен Path Traversal)");
        }

        let sanitized: String = trimmed
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();

        if sanitized.is_empty() || sanitized != trimmed {
            bail!("Идентификатор пространства содержит запрещённые символы");
        }

        let candidate = base_dir.join(format!("ws_{sanitized}"));
        for comp in candidate.components() {
            if matches!(comp, Component::ParentDir) {
                bail!("Обнаружен переход '..' в пути профиля");
            }
        }

        fs::create_dir_all(&candidate)
            .with_context(|| format!("Не удалось создать директорию профиля {}", candidate.display()))?;

        Ok(candidate)
    }
}

pub fn has_idn_phishing_label(host: &str) -> bool {
    host.split('.')
        .any(|label| label.to_ascii_lowercase().starts_with("xn--"))
}

pub fn is_local_or_private_host(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    if h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".lan")
        || h == "0.0.0.0"
    {
        return true;
    }

    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_private_ip(ip);
    }

    false
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => is_private_v6(v6),
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.octets()[0] == 100 && (ip.octets()[1] & 0b1100_0000) == 64
}

fn is_private_v6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
}

fn ru_char_to_en(c: char) -> char {
    match c {
        'й' => 'q', 'ц' => 'w', 'у' => 'e', 'к' => 'r', 'е' => 't', 'н' => 'y',
        'г' => 'u', 'ш' => 'i', 'щ' => 'o', 'з' => 'p', 'х' => '[', 'ъ' => ']',
        'ф' => 'a', 'ы' => 's', 'в' => 'd', 'а' => 'f', 'п' => 'g', 'р' => 'h',
        'о' => 'j', 'л' => 'k', 'д' => 'l', 'ж' => ';', 'э' => '\'',
        'я' => 'z', 'ч' => 'x', 'с' => 'c', 'м' => 'v', 'и' => 'b', 'т' => 'n',
        'ь' => 'm', 'б' => ',', 'ю' => '.', 'ё' => '`',
        'Й' => 'Q', 'Ц' => 'W', 'У' => 'E', 'К' => 'R', 'Е' => 'T', 'Н' => 'Y',
        'Г' => 'U', 'Ш' => 'I', 'Щ' => 'O', 'З' => 'P', 'Х' => '{', 'Ъ' => '}',
        'Ф' => 'A', 'Ы' => 'S', 'В' => 'D', 'А' => 'F', 'П' => 'G', 'Р' => 'H',
        'О' => 'J', 'Л' => 'K', 'Д' => 'L', 'Ж' => ':', 'Э' => '"',
        'Я' => 'Z', 'Ч' => 'X', 'С' => 'C', 'М' => 'V', 'И' => 'B', 'Т' => 'N',
        'Ь' => 'M', 'Б' => '<', 'Ю' => '>', 'Ё' => '~',
        _ => c,
    }
}

fn has_cyrillic(s: &str) -> bool {
    s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
}

fn is_valid_ascii_domain_like(s: &str) -> bool {
    let host = s.split('/').next().unwrap_or("");
    let host = host.split(':').next().unwrap_or("");
    if host.is_empty() || !host.contains('.') {
        return false;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() < 2 {
        return false;
    }
    let Some(tld) = parts.last() else {
        return false;
    };
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

#[allow(dead_code)]
pub fn resolve_ru_omnibox(input: &str) -> String {
    resolve_ru_omnibox_with_engine(input, "yandex")
}

pub fn resolve_ru_omnibox_with_engine(input: &str, default_engine: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return "kontur://newtab".to_string();
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("kontur://")
        || lower.starts_with("chrome-extension://")
        || lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower == "about:blank"
    {
        return trimmed.to_string();
    }

    // Поисковые bangs Рунета
    if let Some(rest) = trimmed.strip_prefix("!y ") {
        return format!(
            "https://yandex.ru/search/?text={}",
            urlencoding::encode(rest.trim())
        );
    }
    if let Some(rest) = trimmed.strip_prefix("!g ") {
        return format!(
            "https://www.google.com/search?q={}",
            urlencoding::encode(rest.trim())
        );
    }
    if let Some(rest) = trimmed.strip_prefix("!wb ") {
        return format!(
            "https://www.wildberries.ru/catalog/0/search.aspx?search={}",
            urlencoding::encode(rest.trim())
        );
    }
    if let Some(rest) = trimmed.strip_prefix("!oz ") {
        return format!(
            "https://www.ozon.ru/search/?text={}",
            urlencoding::encode(rest.trim())
        );
    }
    if let Some(rest) = trimmed.strip_prefix("!d ") {
        return format!(
            "https://duckduckgo.com/?q={}",
            urlencoding::encode(rest.trim())
        );
    }

    // Если строка без пробелов содержит кириллицу и '.' или '/', пробуем исправить раскладку (ЙЦУКЕН -> QWERTY)
    // Исключаем настоящие IDN-домены .рф
    let is_rf_domain = trimmed.to_lowercase().ends_with(".рф")
        || trimmed.to_lowercase().contains(".рф/");
    if !trimmed.contains(' ')
        && has_cyrillic(trimmed)
        && !is_rf_domain
        && (trimmed.contains('.') || trimmed.contains('/'))
    {
        let converted: String = trimmed.chars().map(ru_char_to_en).collect();
        if !converted.contains('.') && converted.contains('/') {
            let mut parts = converted.splitn(2, '/');
            if let (Some(left), Some(right)) = (parts.next(), parts.next()) {
                let right_clean = right.trim_end_matches('/');
                let common_tlds = ["ru", "com", "org", "net", "rf", "su", "io", "dev", "by", "kz"];
                if !left.is_empty() && common_tlds.contains(&right_clean.to_ascii_lowercase().as_str()) {
                    return format!("https://{left}.{right_clean}");
                }
            }
        }
        if is_valid_ascii_domain_like(&converted) {
            return format!("https://{converted}");
        }
    }

    // Исправление опечаток вида vk/com -> vk.com, ya/ru -> ya.ru
    if !trimmed.contains(' ') && !trimmed.contains('.') && trimmed.contains('/') {
        let mut parts = trimmed.splitn(2, '/');
        if let (Some(left), Some(right)) = (parts.next(), parts.next()) {
            let right_clean = right.trim_end_matches('/');
            let common_tlds = ["ru", "com", "org", "net", "rf", "рф", "su", "io", "dev", "by", "kz"];
            if !left.is_empty() && common_tlds.contains(&right_clean.to_lowercase().as_str()) {
                return format!("https://{left}.{right_clean}");
            }
        }
    }

    // Если строка похожа на домен без схемы
    if !trimmed.contains(' ') && trimmed.contains('.') {
        return format!("https://{trimmed}");
    }

    let q = urlencoding::encode(trimmed);
    match default_engine {
        "google" => format!("https://www.google.com/search?q={q}"),
        "wildberries" => format!("https://www.wildberries.ru/catalog/0/search.aspx?search={q}"),
        "ozon" => format!("https://www.ozon.ru/search/?text={q}"),
        "duckduckgo" => format!("https://duckduckgo.com/?q={q}"),
        _ => format!("https://yandex.ru/search/?text={q}"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockedLogEntry {
    pub host: String,
    pub page_host: String,
    pub reason: String,
    pub timestamp: i64,
}

#[derive(Debug, Clone)]
pub struct AdBlocker {
    pub enabled: bool,
    pub blocked_domains: HashSet<String>,
    pub exception_domains: HashSet<String>,
    pub substring_rules: Vec<String>,
    pub cosmetic_selectors: Vec<String>,
    pub bank_whitelist: HashSet<String>,
    pub blocked_count: u64,
    pub blocked_log: VecDeque<BlockedLogEntry>,
    pub filters_dir: PathBuf,
}

impl AdBlocker {
    pub fn new(filters_dir: PathBuf) -> Self {
        let mut bank_whitelist = HashSet::new();
        for domain in [
            "sberbank.ru",
            "online.sberbank.ru",
            "tbank.ru",
            "tinkoff.ru",
            "vtb.ru",
            "alfabank.ru",
            "raiffeisen.ru",
            "gazprombank.ru",
            "psbank.ru",
            "sovcombank.ru",
            "gosuslugi.ru",
            "esia.gosuslugi.ru",
            "nalog.gov.ru",
            "passport.yandex.ru",
            "id.vk.com",
            "oauth.vk.com",
            "auth.mail.ru",
            "mirconnect.ru",
            "nspk.ru",
        ] {
            bank_whitelist.insert(domain.to_string());
        }

        let mut blocker = Self {
            enabled: true,
            blocked_domains: HashSet::new(),
            exception_domains: HashSet::new(),
            substring_rules: Vec::new(),
            cosmetic_selectors: vec![
                ".adsbygoogle".to_string(),
                "[id^=\"yandex_rtb_\"]".to_string(),
                "[class*=\"ad-banner\"]".to_string(),
                "[data-ad-slot]".to_string(),
                ".b-banner".to_string(),
            ],
            bank_whitelist,
            blocked_count: 0,
            blocked_log: VecDeque::with_capacity(50),
            filters_dir,
        };

        // Базовые встроенные правила до завершения фоновой загрузки
        for d in [
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "adservice.google.com",
            "an.yandex.ru",
            "mc.yandex.ru",
            "ads.vk.com",
            "top-fwz10.mail.ru",
            "adriver.ru",
            "adfox.ru",
        ] {
            blocker.blocked_domains.insert(d.to_string());
        }

        blocker.load_custom_filters();
        blocker
    }

    pub fn load_custom_filters(&mut self) {
        let custom_path = self.filters_dir.join("custom_filters.txt");
        if let Ok(content) = fs::read_to_string(custom_path) {
            let mut domains = HashSet::new();
            let mut exceptions = HashSet::new();
            let mut substrings = Vec::new();
            let mut cosmetics = Vec::new();
            parse_filter_list(
                &content,
                &mut domains,
                &mut exceptions,
                &mut substrings,
                &mut cosmetics,
            );
            for d in domains {
                self.exception_domains.remove(&d);
                self.blocked_domains.insert(d);
            }
            for e in exceptions {
                self.blocked_domains.remove(&e);
                self.exception_domains.insert(e);
            }
            self.substring_rules.extend(substrings);
            self.cosmetic_selectors.extend(cosmetics);
        }
    }

    pub fn rules_count(&self) -> usize {
        self.blocked_domains.len() + self.substring_rules.len() + self.cosmetic_selectors.len()
    }

    pub fn recent_blocked_log(&self) -> Vec<BlockedLogEntry> {
        self.blocked_log.iter().cloned().collect()
    }

    pub fn record_block(&mut self, host: &str, page_host: Option<&str>, reason: &str) {
        self.blocked_count = self.blocked_count.saturating_add(1);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if self.blocked_log.len() >= 50 {
            self.blocked_log.pop_back();
        }
        self.blocked_log.push_front(BlockedLogEntry {
            host: host.to_string(),
            page_host: page_host.unwrap_or("").to_string(),
            reason: reason.to_string(),
            timestamp: ts,
        });
    }

    pub fn record_ssrf_block(&mut self, host: &str, page_host: Option<&str>) {
        self.record_block(host, page_host, "SSRF");
    }

    fn update_custom_filter_file(&self, allow_rule: Option<&str>, block_rule: Option<&str>) -> Result<()> {
        fs::create_dir_all(&self.filters_dir)?;
        let custom_path = self.filters_dir.join("custom_filters.txt");
        let existing = fs::read_to_string(&custom_path).unwrap_or_default();
        let target_host = allow_rule.or(block_rule).unwrap_or("");
        let exc_line = format!("@@||{target_host}^");
        let blk_line = format!("||{target_host}^");
        let mut lines: Vec<String> = existing
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && l != &exc_line && l != &blk_line)
            .collect();
        if let Some(h) = allow_rule {
            lines.push(format!("@@||{h}^"));
        } else if let Some(h) = block_rule {
            lines.push(format!("||{h}^"));
        }
        let body = if lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", lines.join("\n"))
        };
        fs::write(custom_path, body)?;
        Ok(())
    }

    pub fn add_custom_exception(&mut self, host: &str) -> Result<()> {
        let clean = host.trim().to_ascii_lowercase();
        if clean.is_empty() || !clean.contains('.') {
            bail!("Укажите корректный домен для исключения");
        }
        self.blocked_domains.remove(&clean);
        self.exception_domains.insert(clean.clone());
        self.update_custom_filter_file(Some(&clean), None)
    }

    pub fn add_custom_block(&mut self, host: &str) -> Result<()> {
        let clean = host.trim().to_ascii_lowercase();
        if clean.is_empty() || !clean.contains('.') {
            bail!("Укажите корректный домен для блокировки");
        }
        self.exception_domains.remove(&clean);
        self.blocked_domains.insert(clean.clone());
        self.update_custom_filter_file(None, Some(&clean))
    }

    pub fn spawn_background_refresh(shared: SharedAdBlocker) {
        Self::spawn_background_refresh_with_options(shared, false, |_| {});
    }

    pub fn spawn_background_refresh_with_options<F>(
        shared: SharedAdBlocker,
        force: bool,
        on_done: F,
    ) where
        F: FnOnce(usize) + Send + 'static,
    {
        std::thread::spawn(move || {
            let filters_dir = match shared.read() {
                Ok(guard) => guard.filters_dir.clone(),
                Err(_) => return,
            };

            if fs::create_dir_all(&filters_dir).is_err() {
                on_done(0);
                return;
            }

            let sources = [
                (
                    "ruadlist_easylist.txt",
                    "https://easylist-downloads.adblockplus.org/ruadlist+easylist.txt",
                ),
                (
                    "stevenblack_hosts.txt",
                    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
                ),
            ];

            let max_age = if force {
                Duration::ZERO
            } else {
                Duration::from_secs(24 * 3600)
            };

            let mut loaded_contents = Vec::new();
            for (filename, url) in sources {
                let path = filters_dir.join(filename);
                if let Some(content) = load_or_fetch_cached(&path, url, max_age) {
                    loaded_contents.push(content);
                }
            }

            let mut new_domains = HashSet::new();
            let mut new_exceptions = HashSet::new();
            let mut new_substrings = Vec::new();
            let mut new_cosmetics = Vec::new();

            for content in &loaded_contents {
                parse_filter_list(
                    content,
                    &mut new_domains,
                    &mut new_exceptions,
                    &mut new_substrings,
                    &mut new_cosmetics,
                );
            }

            let total_rules = if let Ok(mut guard) = shared.write() {
                guard.blocked_domains.extend(new_domains);
                guard.exception_domains.extend(new_exceptions);
                if !new_substrings.is_empty() {
                    guard.substring_rules = new_substrings.into_iter().take(128).collect();
                }
                if !new_cosmetics.is_empty() {
                    guard.cosmetic_selectors.extend(new_cosmetics.into_iter().take(250));
                }
                guard.load_custom_filters();
                guard.rules_count()
            } else {
                0
            };

            on_done(total_rules);
        });
    }

    pub fn is_whitelisted_host(&self, host: &str) -> bool {
        let lower = host.to_ascii_lowercase();
        self.bank_whitelist
            .iter()
            .any(|w| lower == *w || lower.ends_with(&format!(".{w}")))
    }

    pub fn should_block_host(&mut self, target_host: &str, page_host: Option<&str>) -> bool {
        if !self.enabled {
            return false;
        }

        if let Some(ph) = page_host {
            if self.is_whitelisted_host(ph) {
                return false;
            }
        }

        let host = target_host.trim().to_ascii_lowercase();
        if host.is_empty()
            || host == "kontur.newtab"
            || self.is_whitelisted_host(&host)
            || self.domain_matches(&host, &self.exception_domains)
        {
            return false;
        }

        if self.domain_matches(&host, &self.blocked_domains) {
            self.record_block(&host, page_host, "AdBlock");
            return true;
        }

        false
    }

    pub fn should_block_request(&mut self, url_str: &str, page_host: Option<&str>) -> bool {
        if !self.enabled {
            return false;
        }

        if let Some(ph) = page_host {
            if self.is_whitelisted_host(ph) {
                return false;
            }
        }

        let parsed = match Url::parse(url_str) {
            Ok(u) => u,
            Err(_) => return false,
        };

        let host = match parsed.host_str() {
            Some(h) => h.to_ascii_lowercase(),
            None => return false,
        };

        if host == "kontur.newtab"
            || self.is_whitelisted_host(&host)
            || self.domain_matches(&host, &self.exception_domains)
        {
            return false;
        }

        if self.domain_matches(&host, &self.blocked_domains) {
            self.record_block(&host, page_host, "AdBlock");
            return true;
        }

        let lower_url = url_str.to_ascii_lowercase();
        if self.substring_rules.iter().any(|pat| lower_url.contains(pat)) {
            self.record_block(&host, page_host, "AdBlock");
            return true;
        }

        false
    }

    fn domain_matches(&self, host: &str, set: &HashSet<String>) -> bool {
        if set.contains(host) {
            return true;
        }
        let mut rest = host;
        while let Some(pos) = rest.find('.') {
            rest = &rest[pos + 1..];
            if set.contains(rest) {
                return true;
            }
        }
        false
    }

    pub fn cosmetic_css(&self, page_host: Option<&str>) -> String {
        if !self.enabled {
            return String::new();
        }
        if let Some(ph) = page_host {
            if self.is_whitelisted_host(ph) {
                return String::new();
            }
        }
        let selectors = self
            .cosmetic_selectors
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if selectors.is_empty() {
            String::new()
        } else {
            format!("{selectors} {{ display: none !important; }}")
        }
    }

    pub fn cosmetic_hide_script(&self, page_host: Option<&str>) -> String {
        let css = self.cosmetic_css(page_host);
        if css.is_empty() {
            return String::new();
        }
        let escaped = serde_json::to_string(&css).unwrap_or_else(|_| "\"\"".to_string());
        format!(
            "(function(){{try{{if(window.__gxApplyCosmetic){{window.__gxApplyCosmetic({escaped});return;}}if(document.getElementById('gx-adblock-style'))return;var s=document.createElement('style');s.id='gx-adblock-style';s.textContent={escaped};(document.head||document.documentElement).appendChild(s);}}catch(e){{}}}})();"
        )
    }
}

fn load_or_fetch_cached(path: &Path, url: &str, max_age: Duration) -> Option<String> {
    if let Ok(meta) = fs::metadata(path) {
        if let Ok(modified) = meta.modified() {
            if let Ok(elapsed) = SystemTime::now().duration_since(modified) {
                if elapsed < max_age {
                    if let Ok(cached) = fs::read_to_string(path) {
                        return Some(cached);
                    }
                }
            }
        }
    }

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(8))
        .timeout_read(Duration::from_secs(15))
        .build();

    if let Ok(resp) = agent.get(url).set("User-Agent", "KonturGX/0.1").call() {
        if let Ok(body) = resp.into_string() {
            let _ = fs::write(path, &body);
            return Some(body);
        }
    }

    fs::read_to_string(path).ok()
}

fn parse_filter_list(
    content: &str,
    domains: &mut HashSet<String>,
    exceptions: &mut HashSet<String>,
    substrings: &mut Vec<String>,
    cosmetics: &mut Vec<String>,
) {
    for raw_line in content.lines().take(60_000) {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('!')
            || (line.starts_with('#') && !line.starts_with("##"))
            || line.starts_with('[')
        {
            continue;
        }

        // Hosts format: 0.0.0.0 domain.com or 127.0.0.1 domain.com
        if line.starts_with("0.0.0.0 ") || line.starts_with("127.0.0.1 ") {
            if let Some(domain) = line.split_whitespace().nth(1) {
                let d = domain.to_ascii_lowercase();
                if d != "localhost" && d != "0.0.0.0" && d.contains('.') {
                    domains.insert(d);
                }
            }
            continue;
        }

        // Cosmetic rule: ##.selector
        if let Some(sel) = line.strip_prefix("##") {
            let s = sel.trim();
            if !s.is_empty() && !s.contains('\n') && s.len() < 100 {
                cosmetics.push(s.to_string());
            }
            continue;
        }

        // Exception rule: @@||domain^
        if let Some(exc) = line.strip_prefix("@@||") {
            let dom = exc
                .split(['^', '/', '$'])
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !dom.is_empty() && dom.contains('.') {
                exceptions.insert(dom);
            }
            continue;
        }

        // EasyList domain rule: ||domain^
        if let Some(rule) = line.strip_prefix("||") {
            let dom = rule
                .split(['^', '/', '$'])
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !dom.is_empty() && dom.contains('.') && !dom.contains('*') {
                domains.insert(dom);
            }
            continue;
        }

        // Простые подстроки (только явные рекламные пути)
        if !line.contains("##") && !line.contains('#') && line.len() >= 10 && line.len() <= 64 {
            let clean = line.trim_matches('*').to_ascii_lowercase();
            if clean.len() >= 10
                && !clean.contains('$')
                && (clean.starts_with('/') || clean.contains("doubleclick") || clean.contains("adserver") || clean.contains("banner"))
            {
                substrings.push(clean);
            }
        }
    }
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_idn_warning_html(host: &str, target_url: &str) -> String {
    let safe_host = escape_html(host);
    let safe_url = escape_html(target_url);
    let back_cmd = serde_json::to_string(&serde_json::json!({ "cmd": "idn_back" }))
        .unwrap_or_else(|_| "{\"cmd\":\"idn_back\"}".to_string());
    let proceed_cmd = serde_json::to_string(&serde_json::json!({
        "cmd": "idn_proceed",
        "host": host,
        "url": target_url,
    }))
    .unwrap_or_else(|_| "{}".to_string());
    let back_json = serde_json::to_string(&back_cmd)
        .unwrap_or_else(|_| "\"{}\"".to_string())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    let proceed_json = serde_json::to_string(&proceed_cmd)
        .unwrap_or_else(|_| "\"{}\"".to_string())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");

    format!(
        r#"<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Предупреждение о фишинге — Контур GX</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      min-height: 100vh;
      background: #14161b;
      color: #eceef2;
      font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }}
    .card {{
      width: 100%;
      max-width: 560px;
      background: #1d2028;
      border: 1px solid rgba(245, 158, 11, 0.45);
      border-radius: 16px;
      padding: 28px;
      display: flex;
      flex-direction: column;
      gap: 16px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);
    }}
    .badge {{
      display: inline-flex;
      align-self: flex-start;
      padding: 4px 10px;
      border-radius: 999px;
      background: rgba(245, 158, 11, 0.14);
      border: 1px solid rgba(245, 158, 11, 0.4);
      color: #fbbf24;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.04em;
    }}
    h1 {{ font-size: 20px; font-weight: 650; line-height: 1.3; }}
    p {{ font-size: 13.5px; line-height: 1.55; color: #a7afbe; }}
    .target-box {{
      background: #12141a;
      border: 1px solid rgba(255, 255, 255, 0.08);
      border-radius: 10px;
      padding: 12px 14px;
      font-family: Consolas, monospace;
      font-size: 12.5px;
      color: #fbbf24;
      word-break: break-all;
    }}
    .actions {{
      display: flex;
      gap: 10px;
      justify-content: flex-end;
      flex-wrap: wrap;
      margin-top: 6px;
    }}
    button {{
      height: 36px;
      padding: 0 16px;
      border-radius: 9px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
    }}
    .btn-safe {{
      background: #6b9eff;
      color: #0b0e14;
      border: none;
    }}
    .btn-risk {{
      background: transparent;
      color: #a7afbe;
      border: 1px solid rgba(255, 255, 255, 0.16);
    }}
    .btn-risk:hover {{ color: #fff; border-color: rgba(248, 113, 113, 0.6); }}
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">IDN / PUNYCODE АНТИФИШИНГ</span>
    <h1>Возможная подмена домена: {safe_host}</h1>
    <p>Этот адрес содержит Punycode-метку (<code>xn--</code>). Злоумышленники нередко используют похожие символы из других алфавитов для маскировки под известные банки и сервисы.</p>
    <div class="target-box">{safe_url}</div>
    <div class="actions">
      <button class="btn-risk" id="btn-proceed">Продолжить на свой риск</button>
      <button class="btn-safe" id="btn-back">Назад в безопасность</button>
    </div>
  </div>
  <script>
    document.getElementById('btn-back').addEventListener('click', function() {{
      if (window.ipc && window.ipc.postMessage) {{
        window.ipc.postMessage({back_json});
      }}
    }});
    document.getElementById('btn-proceed').addEventListener('click', function() {{
      if (window.ipc && window.ipc.postMessage) {{
        window.ipc.postMessage({proceed_json});
      }}
    }});
  </script>
</body>
</html>"#
    )
}

pub fn build_force_dark_and_privacy_script(
    force_dark: bool,
    privacy_shield: bool,
    muted: bool,
) -> String {
    let dark_flag = if force_dark { "true" } else { "false" };
    let privacy_flag = if privacy_shield { "true" } else { "false" };
    let muted_flag = if muted { "true" } else { "false" };

    format!(
        r#"(function() {{
  if (window.__gxInjected) return;
  window.__gxInjected = true;

  var privacyEnabled = {privacy_flag};
  if (privacyEnabled) {{
    try {{
      var seed = Math.floor(Math.random() * 5) + 1;
      var origToDataURL = HTMLCanvasElement.prototype.toDataURL;
      HTMLCanvasElement.prototype.toDataURL = function() {{
        try {{
          var ctx = this.getContext('2d');
          if (ctx && this.width > 0 && this.height > 0) {{
            var img = ctx.getImageData(0, 0, 1, 1);
            img.data[0] = (img.data[0] + seed) & 255;
            ctx.putImageData(img, 0, 0);
          }}
        }} catch(e) {{}}
        return origToDataURL.apply(this, arguments);
      }};
      Object.defineProperty(navigator, 'doNotTrack', {{ get: function() {{ return '1'; }} }});
    }} catch(e) {{}}
  }}

  var gxMuted = false;
  var gxMuteObserver = null;
  function applyMediaMute(m) {{
    try {{
      document.querySelectorAll('audio, video').forEach(function(el) {{
        el.muted = m;
      }});
    }} catch(e) {{}}
  }}
  window.__gxSetMuted = function(enabled) {{
    gxMuted = Boolean(enabled);
    applyMediaMute(gxMuted);
    if (gxMuted && !gxMuteObserver && window.MutationObserver && document.documentElement) {{
      gxMuteObserver = new MutationObserver(function() {{
        if (gxMuted) applyMediaMute(true);
      }});
      gxMuteObserver.observe(document.documentElement, {{ childList: true, subtree: true }});
    }} else if (!gxMuted && gxMuteObserver) {{
      gxMuteObserver.disconnect();
      gxMuteObserver = null;
    }}
  }};

  var styleId = 'gx-force-dark-style';
  function applyDark(enabled) {{
    var existing = document.getElementById(styleId);
    if (!enabled) {{
      if (existing) existing.remove();
      return;
    }}
    if (existing) return;
    var css = [
      'html {{ filter: invert(0.92) hue-rotate(180deg) !important; background: #0d1117 !important; }}',
      'img, video, picture, canvas, svg, [style*="background-image"] {{ filter: invert(1) hue-rotate(180deg) !important; }}'
    ].join('\n');
    var s = document.createElement('style');
    s.id = styleId;
    s.textContent = css;
    (document.head || document.documentElement).appendChild(s);
  }}

  window.__gxSetForceDark = function(enabled) {{
    applyDark(Boolean(enabled));
  }};

  window.__gxApplyCosmetic = function(cssText) {{
    try {{
      var ex = document.getElementById('gx-adblock-style');
      if (!cssText) {{
        if (ex) ex.remove();
        return;
      }}
      if (!ex) {{
        ex = document.createElement('style');
        ex.id = 'gx-adblock-style';
        (document.head || document.documentElement).appendChild(ex);
      }}
      ex.textContent = cssText;
    }} catch(e) {{}}
  }};

  window.__gxRunUserScripts = function(sig, code) {{
    if (!code) return;
    if (window.__gxRanScriptsSig === sig) return;
    window.__gxRanScriptsSig = sig;
    try {{
      (new Function(code))();
    }} catch(e) {{}}
  }};

  if ({dark_flag}) {{
    if (document.readyState === 'loading') {{
      document.addEventListener('DOMContentLoaded', function() {{ applyDark(true); }});
    }} else {{
      applyDark(true);
    }}
  }}
  if ({muted_flag}) {{
    if (document.readyState === 'loading') {{
      document.addEventListener('DOMContentLoaded', function() {{ window.__gxSetMuted(true); }});
    }} else {{
      window.__gxSetMuted(true);
    }}
  }}
}})();"#
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintsifryCertStatus {
    pub trusted: bool,
    pub details: String,
}

pub fn check_mintsifry_cert_status() -> MintsifryCertStatus {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = std::process::Command::new("certutil");
        cmd.args(["-store", "Root"]).creation_flags(CREATE_NO_WINDOW);
        if let Ok(output) = cmd.output() {
            let text = String::from_utf8_lossy(&output.stdout).to_lowercase();
            if text.contains("russian trusted root ca")
                || text.contains("mincifry")
                || text.contains("минцифр")
            {
                return MintsifryCertStatus {
                    trusted: true,
                    details: "Сертификат Минцифры (Russian Trusted Root CA) установлен в системе"
                        .to_string(),
                };
            }
        }
    }

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(4))
        .timeout_read(Duration::from_secs(4))
        .build();

    match agent.head("https://www.gosuslugi.ru").call() {
        Ok(_) => MintsifryCertStatus {
            trusted: true,
            details: "TLS-проверка Госуслуг пройдена успешно".to_string(),
        },
        Err(e) => MintsifryCertStatus {
            trusted: false,
            details: format!(
                "Корневой сертификат Минцифры не подтверждён ({e}). Для работы банков и Госуслуг установите Russian Trusted Root CA."
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_ru_omnibox_layout_fix() {
        assert_eq!(resolve_ru_omnibox("мл.сщь"), "https://vk.com");
        assert_eq!(resolve_ru_omnibox("нф.кг"), "https://ya.ru");
        assert_eq!(resolve_ru_omnibox("щящт.кг"), "https://ozon.ru");
        assert_eq!(resolve_ru_omnibox("пщщпду.сщь"), "https://google.com");
        assert_eq!(resolve_ru_omnibox("мл/сщь"), "https://vk.com");
    }

    #[test]
    fn test_resolve_ru_omnibox_rf_domain_preserved() {
        assert_eq!(resolve_ru_omnibox("госуслуги.рф"), "https://госуслуги.рф");
    }

    #[test]
    fn test_resolve_ru_omnibox_typos_and_russian_queries_to_search() {
        let u1 = resolve_ru_omnibox_with_engine("вконтатке", "yandex");
        assert!(u1.starts_with("https://yandex.ru/search/?text="));
        assert!(u1.contains("%D0%B2%D0%BA%D0%BE%D0%BD%D1%82%D0%B0%D1%82%D0%BA%D0%B5"));

        let u2 = resolve_ru_omnibox_with_engine("ютуб", "google");
        assert!(u2.starts_with("https://www.google.com/search?q="));

        let u3 = resolve_ru_omnibox_with_engine("яндексс", "yandex");
        assert!(u3.starts_with("https://yandex.ru/search/?text="));

        let u4 = resolve_ru_omnibox_with_engine("сайт госуслуг", "yandex");
        assert!(u4.starts_with("https://yandex.ru/search/?text="));
        assert!(u4.contains("%20"));
    }

    #[test]
    fn test_security_policy_schemes_and_private_ips() {
        let p = SecurityPolicy::new();
        assert!(matches!(
            p.inspect_url("https://ya.ru"),
            UrlVerdict::Allowed { .. }
        ));
        assert!(matches!(
            p.inspect_url("http://example.com/a"),
            UrlVerdict::Upgraded { ref url, .. } if url == "https://example.com/a"
        ));
        assert!(matches!(
            p.inspect_url("kontur://newtab/idn-warning?host=xn--80ak6aa92e.com"),
            UrlVerdict::Allowed { ref url, .. } if url.starts_with("kontur://newtab/idn-warning")
        ));
        for bad in [
            "javascript:alert(1)",
            "data:text/html,<script>",
            "file:///C:/Windows/win.ini",
            "ftp://example.com/a",
            "http://localhost:8080",
            "https://127.0.0.1/admin",
            "https://10.0.0.1/",
            "https://192.168.1.1/",
            "https://100.64.0.1/",
            "https://[::1]/",
            "https://[fc00::1]/",
        ] {
            assert!(
                matches!(p.inspect_url(bad), UrlVerdict::Blocked { .. }),
                "Expected blocked for {bad}"
            );
        }
        assert!(matches!(
            p.inspect_url("https://xn--80ak6aa92e.com/"),
            UrlVerdict::PhishingWarning { .. }
        ));
    }

    #[test]
    fn test_download_policy_and_path_traversal() {
        let p = SecurityPolicy::new();
        assert!(p.is_download_allowed("https://example.com/report.pdf?v=1"));
        assert!(p.is_download_allowed("archive.zip"));
        assert!(!p.is_download_allowed("setup.exe"));
        assert!(!p.is_download_allowed("script.ps1"));
        assert!(!p.is_download_allowed("invoice.pdf.exe"));

        let tmp = std::env::temp_dir().join(format!("kontur_gx_sec_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(p.workspace_profile_dir(&tmp, "../etc").is_err());
        assert!(p.workspace_profile_dir(&tmp, "a/b").is_err());
        assert!(p.workspace_profile_dir(&tmp, "C:bad").is_err());
        let ok_dir = p.workspace_profile_dir(&tmp, "work_1").expect("valid ws dir");
        assert!(ok_dir.exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_omnibox_bangs_and_engines() {
        assert_eq!(
            resolve_ru_omnibox_with_engine("!g rust proxy", "yandex"),
            "https://www.google.com/search?q=rust%20proxy"
        );
        assert_eq!(
            resolve_ru_omnibox_with_engine("!wb клавиатура", "yandex"),
            "https://www.wildberries.ru/catalog/0/search.aspx?search=%D0%BA%D0%BB%D0%B0%D0%B2%D0%B8%D0%B0%D1%82%D1%83%D1%80%D0%B0"
        );
        assert_eq!(
            resolve_ru_omnibox_with_engine("!oz монитор", "yandex"),
            "https://www.ozon.ru/search/?text=%D0%BC%D0%BE%D0%BD%D0%B8%D1%82%D0%BE%D1%80"
        );
        assert_eq!(
            resolve_ru_omnibox_with_engine("!d утка", "yandex"),
            "https://duckduckgo.com/?q=%D1%83%D1%82%D0%BA%D0%B0"
        );
        assert!(resolve_ru_omnibox_with_engine("ноутбук", "wildberries")
            .starts_with("https://www.wildberries.ru/"));
        assert!(resolve_ru_omnibox_with_engine("ноутбук", "ozon")
            .starts_with("https://www.ozon.ru/"));
        assert!(resolve_ru_omnibox_with_engine("ноутбук", "duckduckgo")
            .starts_with("https://duckduckgo.com/?q="));
    }

    #[test]
    fn test_adblocker_parsing_whitelist_and_counts() {
        let mut blocker = AdBlocker::new(PathBuf::from("unused"));
        let list = "\
! comment
0.0.0.0 tracker.example.com
||ads.example.org^
@@||allowed.ads.example.org^
##.sponsored-box
";
        let mut domains = HashSet::new();
        let mut exceptions = HashSet::new();
        let mut substrings = Vec::new();
        let mut cosmetics = Vec::new();
        parse_filter_list(
            list,
            &mut domains,
            &mut exceptions,
            &mut substrings,
            &mut cosmetics,
        );
        blocker.blocked_domains.extend(domains);
        blocker.exception_domains.extend(exceptions);
        blocker.cosmetic_selectors.extend(cosmetics);

        assert!(blocker.should_block_host("tracker.example.com", Some("news.ru")));
        assert_eq!(blocker.blocked_count, 1);
        assert!(blocker.should_block_host("sub.ads.example.org", Some("news.ru")));
        assert_eq!(blocker.blocked_count, 2);
        assert!(!blocker.should_block_host("allowed.ads.example.org", Some("news.ru")));
        assert!(!blocker.should_block_host("doubleclick.net", Some("online.sberbank.ru")));
        assert!(blocker.cosmetic_css(Some("news.ru")).contains(".sponsored-box"));
        assert!(blocker.cosmetic_css(Some("sberbank.ru")).is_empty());
    }

    #[test]
    fn test_idn_warning_html_escapes_xss() {
        let html = render_idn_warning_html(
            "xn--test<script>.com",
            "https://xn--test<script>.com/?q=\"1\"&x=2",
        );
        assert!(!html.contains("xn--test<script>.com"));
        assert!(html.contains("xn--test&lt;script&gt;.com"));
    }

    #[test]
    fn test_adblocker_custom_rules_and_log() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("kontur_gx_cust_filt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp)?;

        let mut blocker = AdBlocker::new(tmp.clone());
        assert!(blocker.should_block_host("ads.vk.com", Some("news.ru")));
        let log = blocker.recent_blocked_log();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].host, "ads.vk.com");
        assert_eq!(log[0].reason, "AdBlock");

        blocker.add_custom_exception("ads.vk.com")?;
        assert!(!blocker.should_block_host("ads.vk.com", Some("news.ru")));

        blocker.add_custom_block("annoying.example.org")?;
        assert!(blocker.should_block_host("annoying.example.org", Some("news.ru")));

        let reloaded = AdBlocker::new(tmp.clone());
        assert!(!reloaded.blocked_domains.contains("ads.vk.com"));
        assert!(reloaded.exception_domains.contains("ads.vk.com"));
        assert!(reloaded.blocked_domains.contains("annoying.example.org"));

        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn test_security_policy_http_badge_when_upgrade_off() {
        let mut p = SecurityPolicy::new();
        p.allow_http_upgrade = false;
        assert!(matches!(
            p.inspect_url("http://example.com/test"),
            UrlVerdict::Allowed { ref url, ref badge } if url == "http://example.com/test" && badge == "HTTP"
        ));
        assert!(matches!(
            p.inspect_url("http://127.0.0.1/admin"),
            UrlVerdict::Blocked { .. }
        ));
    }

    #[test]
    fn test_security_policy_chrome_extension_urls() {
        let p = SecurityPolicy::new();
        let valid_url = "chrome-extension://eimadpbcbfnmbkopoojfekhnkhdbieeh/ui/popup/index.html";
        assert!(matches!(
            p.inspect_url(valid_url),
            UrlVerdict::Allowed { ref badge, .. } if badge == "EXT"
        ));
        assert!(p.is_navigation_allowed(valid_url));
        assert!(matches!(
            p.inspect_url("chrome-extension://bad/popup.html"),
            UrlVerdict::Blocked { .. }
        ));
        assert_eq!(resolve_ru_omnibox_with_engine(valid_url, "yandex"), valid_url);
    }

    #[test]
    fn test_security_policy_kontur_weather_urls() {
        let p = SecurityPolicy::new();
        assert!(matches!(
            p.inspect_url("kontur://weather"),
            UrlVerdict::Allowed { ref url, ref badge } if url == "kontur://weather" && badge == "KONTUR"
        ));
        assert!(matches!(
            p.inspect_url("http://kontur.weather/"),
            UrlVerdict::Allowed { ref url, ref badge } if url == "kontur://weather" && badge == "KONTUR"
        ));
        assert!(matches!(
            p.inspect_url("https://kontur.weather.evil.com/"),
            UrlVerdict::Allowed { ref url, ref badge } if url == "https://kontur.weather.evil.com/" && badge == "HTTPS"
        ));
    }

    #[test]
    fn test_resolve_ru_omnibox_yandex_bang() {
        let u = resolve_ru_omnibox_with_engine("!y погода", "google");
        assert!(u.starts_with("https://yandex.ru/search/?text="));
    }

    #[test]
    fn test_side_panel_presets_include_max_deepseek_qwen() {
        let presets = runet_side_panel_presets();
        let mut ids = std::collections::HashSet::new();
        for p in &presets {
            assert!(ids.insert(p.id), "duplicate preset id: {}", p.id);
            assert!(p.url.starts_with("https://"), "preset url must be https: {}", p.url);
        }
        assert!(presets.iter().any(|p| p.id == "max" && p.url == "https://web.max.ru/"));
        assert!(presets.iter().any(|p| p.id == "deepseek" && p.url == "https://chat.deepseek.com/"));
        assert!(presets.iter().any(|p| p.id == "qwen" && p.url == "https://chat.qwen.ai/"));
    }
}
