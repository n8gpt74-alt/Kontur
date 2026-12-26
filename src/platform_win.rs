#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use serde::Serialize;
use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::panic;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tao::dpi::{PhysicalPosition, PhysicalSize};

use crate::extensions::ensure_extension_dirs;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliArgs {
    pub data_dir: Option<PathBuf>,
    pub initial_url: Option<String>,
}

pub fn parse_cli_args<I: IntoIterator<Item = String>>(args: I) -> CliArgs {
    let mut data_dir: Option<PathBuf> = None;
    let mut initial_url: Option<String> = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--data-dir" {
            if let Some(val) = iter.next() {
                if !val.trim().is_empty() {
                    data_dir = Some(PathBuf::from(val));
                }
            }
        } else if let Some(val) = arg.strip_prefix("--data-dir=") {
            if !val.trim().is_empty() {
                data_dir = Some(PathBuf::from(val));
            }
        } else if !arg.starts_with("--") && initial_url.is_none() {
            initial_url = Some(arg);
        }
    }
    CliArgs {
        data_dir,
        initial_url,
    }
}

#[derive(Debug, Clone)]
pub struct DataPaths {
    pub profiles_dir: PathBuf,
    pub filters_dir: PathBuf,
    pub downloads_dir: PathBuf,
    pub crash_reports_dir: PathBuf,
    pub themes_media_dir: PathBuf,
    pub favicons_dir: PathBuf,
    pub extensions_dir: PathBuf,
    pub extensions_unpacked_dir: PathBuf,
}

pub fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_recursive(&path, &target)?;
        } else {
            fs::copy(&path, &target)?;
        }
    }
    Ok(())
}

pub fn migrate_legacy_dir(src: &Path, dst: &Path) {
    if src.is_dir() && !dst.exists() && fs::rename(src, dst).is_err() {
        let _ = copy_dir_recursive(src, dst);
    }
}

pub fn resolve_data_paths(cli_data_dir: Option<PathBuf>) -> Result<DataPaths> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));

    let root = match &cli_data_dir {
        Some(p) => p.clone(),
        None => exe_dir.join("data"),
    };

    let profiles_dir = root.join("profiles");
    let filters_dir = root.join("filters");
    let downloads_dir = root.join("downloads");
    let crash_reports_dir = root.join("crash_reports");
    let themes_media_dir = root.join("themes").join("media");
    let favicons_dir = root.join("favicons");
    let extensions_dir = root.join("extensions");

    fs::create_dir_all(&root)?;
    if cli_data_dir.is_none() {
        migrate_legacy_dir(&exe_dir.join("profiles"), &profiles_dir);
        migrate_legacy_dir(&exe_dir.join("filters"), &filters_dir);
        migrate_legacy_dir(&exe_dir.join("downloads"), &downloads_dir);
    }

    fs::create_dir_all(&profiles_dir)?;
    fs::create_dir_all(&filters_dir)?;
    fs::create_dir_all(&downloads_dir)?;
    fs::create_dir_all(&crash_reports_dir)?;
    fs::create_dir_all(&themes_media_dir)?;
    fs::create_dir_all(&favicons_dir)?;
    let (extensions_unpacked_dir, _, _) = ensure_extension_dirs(&extensions_dir)?;

    Ok(DataPaths {
        profiles_dir,
        filters_dir,
        downloads_dir,
        crash_reports_dir,
        themes_media_dir,
        favicons_dir,
        extensions_dir,
        extensions_unpacked_dir,
    })
}

pub fn setup_panic_hook(crash_dir: PathBuf) {
    panic::set_hook(Box::new(move |info| {
        let _ = fs::create_dir_all(&crash_dir);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let path = crash_dir.join(format!("crash_{ts}.log"));
        let report = format!("Kontur GX Panic Report\nTimestamp: {ts}\nDetails: {info}\n");
        let _ = fs::write(path, report);
    }));
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrashReportInfo {
    pub filename: String,
    pub path: String,
    pub size_bytes: u64,
    pub preview: String,
}

pub fn list_crash_reports(crash_dir: &Path) -> Vec<CrashReportInfo> {
    let Ok(entries) = fs::read_dir(crash_dir) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname.ends_with(".log") {
                let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                let raw = fs::read_to_string(&p).unwrap_or_default();
                let preview: String = raw.chars().take(240).collect();
                items.push(CrashReportInfo {
                    filename: fname,
                    path: p.to_string_lossy().to_string(),
                    size_bytes,
                    preview,
                });
            }
        }
    }
    items.sort_by(|a, b| b.filename.cmp(&a.filename));
    items.truncate(20);
    items
}

pub fn try_forward_to_running_instance(port_file: &Path, arg_url: Option<&str>) -> bool {
    let Ok(port_str) = fs::read_to_string(port_file) else {
        return false;
    };
    let Ok(port) = port_str.trim().parse::<u16>() else {
        return false;
    };
    if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
        let payload = match arg_url {
            Some(u) if !u.trim().is_empty() => format!("OPEN:{}\n", u.trim()),
            _ => "FOCUS\n".to_string(),
        };
        let _ = stream.write_all(payload.as_bytes());
        return true;
    }
    false
}

pub fn capture_window_screenshot_bg(
    pos: PhysicalPosition<i32>,
    size: PhysicalSize<u32>,
    downloads_dir: &Path,
) -> Result<PathBuf> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _out_path = downloads_dir.join(format!("screenshot_{ts}.png"));

    #[cfg(windows)]
    {
        let abs = fs::canonicalize(downloads_dir).unwrap_or_else(|_| downloads_dir.to_path_buf());
        let abs_out = abs.join(format!("screenshot_{ts}.png"));
        let ps_path = abs_out.to_string_lossy().replace('\'', "''");
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; \
             $bmp = New-Object System.Drawing.Bitmap({}, {}); \
             $g = [System.Drawing.Graphics]::FromImage($bmp); \
             $g.CopyFromScreen({}, {}, 0, 0, $bmp.Size); \
             $bmp.Save('{}', [System.Drawing.Imaging.ImageFormat]::Png); \
             $g.Dispose(); $bmp.Dispose();",
            size.width.max(1),
            size.height.max(1),
            pos.x,
            pos.y,
            ps_path
        );
        let status = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .status()
            .context("Не удалось выполнить снимок экрана")?;
        if !status.success() {
            anyhow::bail!("PowerShell завершился с ошибкой при создании скриншота");
        }
        Ok(abs_out)
    }

    #[cfg(not(windows))]
    {
        let _ = (pos, size);
        fs::write(&_out_path, b"")?;
        Ok(_out_path)
    }
}

pub fn pick_profile_import_dialog() -> Result<Option<PathBuf>> {
    run_open_file_dialog(
        "Импорт профиля Контур GX",
        "Профиль Контур GX|*.gxprofile.json;*.json|Все файлы|*.*",
    )
}

pub fn pick_passwords_csv_dialog() -> Result<Option<PathBuf>> {
    run_open_file_dialog(
        "Выберите файл паролей CSV из другого браузера",
        "CSV-таблицы|*.csv|Все файлы|*.*",
    )
}

fn run_open_file_dialog(title: &str, filter: &str) -> Result<Option<PathBuf>> {
    #[cfg(windows)]
    {
        let t_ps = title.replace('\'', "''");
        let f_ps = filter.replace('\'', "''");
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
             $d = New-Object System.Windows.Forms.OpenFileDialog; \
             $d.Title = '{t_ps}'; \
             $d.Filter = '{f_ps}'; \
             if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Write-Output $d.FileName }}"
        );
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", &script])
            .output()
            .context("Не удалось открыть диалог выбора файла")?;
        if !output.status.success() {
            anyhow::bail!("Диалог выбора файла завершился с ошибкой");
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
        let _ = (title, filter);
        Ok(None)
    }
}

pub fn register_default_browser_hkcu() -> Result<String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().context("Не удалось определить путь к exe")?;
        let exe_str = exe.to_string_lossy().to_string();
        let open_cmd = format!("\"{exe_str}\" \"%1\"");
        let icon_val = format!("\"{exe_str}\",0");

        let commands: Vec<[&str; 4]> = vec![
            [r"HKCU\Software\Classes\KonturGXHTML", "", "Контур GX Web Document", "REG_SZ"],
            [r"HKCU\Software\Classes\KonturGXHTML\DefaultIcon", "", &icon_val, "REG_SZ"],
            [r"HKCU\Software\Classes\KonturGXHTML\shell\open\command", "", &open_cmd, "REG_SZ"],
            [r"HKCU\Software\Clients\StartMenuInternet\KonturGX", "", "Контур GX", "REG_SZ"],
            [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\Capabilities", "ApplicationDescription", "Защищённый браузер Контур GX", "REG_SZ"],
            [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\Capabilities", "ApplicationIcon", &icon_val, "REG_SZ"],
            [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\Capabilities", "ApplicationName", "Контур GX", "REG_SZ"],
            [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\Capabilities\Startmenu", "StartMenuInternet", "KonturGX", "REG_SZ"],
            [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\Capabilities\URLAssociations", "http", "KonturGXHTML", "REG_SZ"],
            [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\Capabilities\URLAssociations", "https", "KonturGXHTML", "REG_SZ"],
            [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\Capabilities\FileAssociations", ".htm", "KonturGXHTML", "REG_SZ"],
            [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\Capabilities\FileAssociations", ".html", "KonturGXHTML", "REG_SZ"],
            [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\DefaultIcon", "", &icon_val, "REG_SZ"],
            [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\shell\open\command", "", &open_cmd, "REG_SZ"],
            [r"HKCU\Software\RegisteredApplications", "KonturGX", r"Software\Clients\StartMenuInternet\KonturGX\Capabilities", "REG_SZ"],
        ];

        for [key, val_name, data, reg_type] in commands {
            let mut cmd = std::process::Command::new("reg.exe");
            cmd.arg("add").arg(key);
            if val_name.is_empty() {
                cmd.arg("/ve");
            } else {
                cmd.args(["/v", val_name]);
            }
            cmd.args(["/t", reg_type, "/d", data, "/f"]);
            let status = cmd
                .status()
                .with_context(|| format!("Не удалось выполнить reg.exe для {key}"))?;
            if !status.success() {
                anyhow::bail!("reg.exe вернул ошибку для {key}");
            }
        }

        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "ms-settings:defaultapps"])
            .spawn();

        Ok("Зарегистрирован в Windows (HKCU). Выберите «Контур GX» в открывшихся настройках.".to_string())
    }

    #[cfg(not(windows))]
    {
        Ok("Регистрация поддерживается только на Windows".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::is_internal_kontur_uri;

    #[test]
    fn test_parse_cli_args_and_internal_uri() {
        let a1 = parse_cli_args(vec![
            "--data-dir".to_string(),
            "C:\\KonturData".to_string(),
            "https://ya.ru".to_string(),
        ]);
        assert_eq!(a1.data_dir, Some(PathBuf::from("C:\\KonturData")));
        assert_eq!(a1.initial_url, Some("https://ya.ru".to_string()));

        let a2 = parse_cli_args(vec!["--data-dir=/tmp/k".to_string()]);
        assert_eq!(a2.data_dir, Some(PathBuf::from("/tmp/k")));
        assert_eq!(a2.initial_url, None);

        assert!(is_internal_kontur_uri("kontur://newtab"));
        assert!(is_internal_kontur_uri("http://kontur.newtab/idn-warning?host=x"));
        assert!(is_internal_kontur_uri("https://kontur.newtab/"));
        assert!(!is_internal_kontur_uri("https://kontur.newtab.evil.com/"));
        assert!(!is_internal_kontur_uri("https://ya.ru/"));
    }

    #[test]
    fn test_list_crash_reports() {
        let tmp = std::env::temp_dir().join(format!("kontur_gx_crash_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");
        fs::write(tmp.join("crash_100.log"), "First panic details").expect("w1");
        fs::write(tmp.join("crash_200.log"), "Latest panic details").expect("w2");
        fs::write(tmp.join("ignore.txt"), "not a log").expect("w3");

        let reports = list_crash_reports(&tmp);
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0].filename, "crash_200.log");
        assert!(reports[0].preview.contains("Latest panic"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
