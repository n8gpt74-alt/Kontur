#![forbid(unsafe_code)]
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const SFX_MAGIC: &[u8; 8] = b"KGXSFX01";
const FOOTER_LEN: usize = 24;
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
struct InstallOptions {
    install_dir: PathBuf,
    create_desktop_shortcut: bool,
    create_start_menu_shortcut: bool,
    register_windows: bool,
    launch_after: bool,
}

fn default_install_dir() -> PathBuf {
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        PathBuf::from(local).join("Programs").join("KonturGX")
    } else {
        PathBuf::from(r"C:\KonturGX")
    }
}

fn default_data_dir(install_dir: &Path) -> PathBuf {
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        PathBuf::from(local).join("KonturGX").join("Data")
    } else {
        install_dir.join("data")
    }
}

pub fn parse_sfx_footer(data: &[u8]) -> Result<(usize, usize, usize), String> {
    if data.len() < FOOTER_LEN {
        return Err("Файл установщика слишком мал или повреждён".to_string());
    }
    let tail_start = data.len() - FOOTER_LEN;
    if &data[data.len() - 8..] != SFX_MAGIC {
        return Err("Внутри установщика отсутствует пакет приложения (KGXSFX01)".to_string());
    }

    let exe_len_u64 = u64::from_le_bytes([
        data[tail_start],
        data[tail_start + 1],
        data[tail_start + 2],
        data[tail_start + 3],
        data[tail_start + 4],
        data[tail_start + 5],
        data[tail_start + 6],
        data[tail_start + 7],
    ]);
    let dll_len_u64 = u64::from_le_bytes([
        data[tail_start + 8],
        data[tail_start + 9],
        data[tail_start + 10],
        data[tail_start + 11],
        data[tail_start + 12],
        data[tail_start + 13],
        data[tail_start + 14],
        data[tail_start + 15],
    ]);

    let exe_len = usize::try_from(exe_len_u64).map_err(|_| "Некорректный размер exe".to_string())?;
    let dll_len = usize::try_from(dll_len_u64).map_err(|_| "Некорректный размер dll".to_string())?;
    if exe_len == 0 || dll_len == 0 {
        return Err("Внутри установщика обнаружен пустой пакет".to_string());
    }
    let payload_total = exe_len
        .checked_add(dll_len)
        .ok_or_else(|| "Переполнение длины пакета установщика".to_string())?;
    let needed = payload_total
        .checked_add(FOOTER_LEN)
        .ok_or_else(|| "Переполнение общего размера установщика".to_string())?;
    if needed > data.len() {
        return Err("Установщик усечён: недостаточно данных".to_string());
    }
    let payload_start = data.len() - needed;
    Ok((payload_start, exe_len, dll_len))
}

fn write_payload_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|err| {
        format!(
            "Не удалось записать {}: {err}. Если Контур GX сейчас открыт, закройте его и повторите установку.",
            path.display()
        )
    })
}

fn build_readme_text(version: &str) -> String {
    format!(
        "Контур GX v{version} (Windows 10/11 x64)\r\n\
         ========================================\r\n\r\n\
         Запуск: откройте kontur-gx.exe или ярлык «Контур GX» в меню Пуск / на Рабочем столе.\r\n\
         Оба файла (kontur-gx.exe и WebView2Loader.dll) должны находиться в одной папке.\r\n\
         Удаление программы: запустите uninstall.cmd из этой папки или через «Приложения и возможности».\r\n"
    )
}

fn build_uninstall_cmd(install_dir: &Path) -> String {
    let dir_str = install_dir.to_string_lossy();
    format!(
        "@echo off\r\n\
         chcp 65001 >nul\r\n\
         echo Удаление Контур GX...\r\n\
         reg delete \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\KonturGX\" /f >nul 2>&1\r\n\
         reg delete \"HKCU\\Software\\Clients\\StartMenuInternet\\KonturGX\" /f >nul 2>&1\r\n\
         reg delete \"HKCU\\Software\\Classes\\KonturGXHTML\" /f >nul 2>&1\r\n\
         reg delete \"HKCU\\Software\\RegisteredApplications\" /v \"KonturGX\" /f >nul 2>&1\r\n\
         del /f /q \"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Контур GX.lnk\" >nul 2>&1\r\n\
         del /f /q \"%USERPROFILE%\\Desktop\\Контур GX.lnk\" >nul 2>&1\r\n\
         del /f /q \"{dir_str}\\kontur-gx.exe\" >nul 2>&1\r\n\
         del /f /q \"{dir_str}\\WebView2Loader.dll\" >nul 2>&1\r\n\
         del /f /q \"{dir_str}\\README.txt\" >nul 2>&1\r\n\
         echo Готово. Пользовательские данные профиля сохранены в %%LOCALAPPDATA%%\\KonturGX\\Data.\r\n\
         start \"\" cmd /c \"timeout /t 1 /nobreak >nul & del /f /q \\\"{dir_str}\\uninstall.cmd\\\" & rmdir \\\"{dir_str}\\\"\"\r\n"
    )
}

fn install_from_sfx_bytes(sfx_bytes: &[u8], opts: &InstallOptions) -> Result<PathBuf, String> {
    let (payload_start, exe_len, dll_len) = parse_sfx_footer(sfx_bytes)?;
    let exe_slice = &sfx_bytes[payload_start..payload_start + exe_len];
    let dll_slice = &sfx_bytes[payload_start + exe_len..payload_start + exe_len + dll_len];

    fs::create_dir_all(&opts.install_dir)
        .map_err(|e| format!("Не удалось создать папку {}: {e}", opts.install_dir.display()))?;
    let data_dir = default_data_dir(&opts.install_dir);
    let _ = fs::create_dir_all(&data_dir);

    let exe_dest = opts.install_dir.join("kontur-gx.exe");
    let dll_dest = opts.install_dir.join("WebView2Loader.dll");
    let readme_dest = opts.install_dir.join("README.txt");
    let uninstall_dest = opts.install_dir.join("uninstall.cmd");

    write_payload_file(&exe_dest, exe_slice)?;
    write_payload_file(&dll_dest, dll_slice)?;
    let _ = fs::write(&readme_dest, build_readme_text(APP_VERSION));
    let _ = fs::write(&uninstall_dest, build_uninstall_cmd(&opts.install_dir));

    #[cfg(windows)]
    if opts.create_desktop_shortcut || opts.create_start_menu_shortcut {
        create_windows_shortcuts(&exe_dest, &data_dir, &opts.install_dir, opts)?;
    }

    #[cfg(windows)]
    if opts.register_windows {
        register_windows_entries(&exe_dest, &data_dir, &opts.install_dir, &uninstall_dest);
    }

    #[cfg(windows)]
    if opts.launch_after {
        let _ = Command::new(&exe_dest)
            .arg("--data-dir")
            .arg(&data_dir)
            .spawn();
    }

    Ok(exe_dest)
}

#[cfg(windows)]
fn create_windows_shortcuts(
    exe_dest: &Path,
    data_dir: &Path,
    install_dir: &Path,
    opts: &InstallOptions,
) -> Result<(), String> {
    let exe_ps = exe_dest.to_string_lossy().replace('\'', "''");
    let data_ps = data_dir.to_string_lossy().replace('\'', "''");
    let work_ps = install_dir.to_string_lossy().replace('\'', "''");
    let mk_start = if opts.create_start_menu_shortcut { "$true" } else { "$false" };
    let mk_desk = if opts.create_desktop_shortcut { "$true" } else { "$false" };

    let script = format!(
        "$ws = New-Object -ComObject WScript.Shell; \
         $args = '--data-dir \"' + '{data_ps}' + '\"'; \
         if ({mk_start}) {{ \
           $sm = Join-Path $env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs\\Контур GX.lnk'; \
           $s = $ws.CreateShortcut($sm); $s.TargetPath = '{exe_ps}'; $s.Arguments = $args; \
           $s.WorkingDirectory = '{work_ps}'; $s.IconLocation = '{exe_ps},0'; $s.Save(); \
         }}; \
         if ({mk_desk}) {{ \
           $dt = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Контур GX.lnk'; \
           $d = $ws.CreateShortcut($dt); $d.TargetPath = '{exe_ps}'; $d.Arguments = $args; \
           $d.WorkingDirectory = '{work_ps}'; $d.IconLocation = '{exe_ps},0'; $d.Save(); \
         }}"
    );

    let out = Command::new("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
        .output()
        .map_err(|e| format!("Не удалось создать ярлыки: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("Ошибка создания ярлыков: {}", err.trim()));
    }
    Ok(())
}

#[cfg(windows)]
fn register_windows_entries(
    exe_dest: &Path,
    data_dir: &Path,
    install_dir: &Path,
    uninstall_dest: &Path,
) {
    let exe_str = exe_dest.to_string_lossy();
    let data_str = data_dir.to_string_lossy();
    let dir_str = install_dir.to_string_lossy();
    let uninst_str = uninstall_dest.to_string_lossy();
    let open_cmd = format!("\"{exe_str}\" --data-dir \"{data_str}\" \"%1\"");
    let launch_cmd = format!("\"{exe_str}\" --data-dir \"{data_str}\"");
    let icon_val = format!("\"{exe_str}\",0");

    let entries: Vec<[&str; 4]> = vec![
        [r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\KonturGX", "DisplayName", "Контур GX", "REG_SZ"],
        [r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\KonturGX", "DisplayVersion", APP_VERSION, "REG_SZ"],
        [r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\KonturGX", "Publisher", "Kontur GX", "REG_SZ"],
        [r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\KonturGX", "DisplayIcon", &icon_val, "REG_SZ"],
        [r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\KonturGX", "InstallLocation", &dir_str, "REG_SZ"],
        [r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\KonturGX", "UninstallString", &uninst_str, "REG_SZ"],
        [r"HKCU\Software\Classes\KonturGXHTML", "", "Контур GX Web Document", "REG_SZ"],
        [r"HKCU\Software\Classes\KonturGXHTML\DefaultIcon", "", &icon_val, "REG_SZ"],
        [r"HKCU\Software\Classes\KonturGXHTML\shell\open\command", "", &open_cmd, "REG_SZ"],
        [r"HKCU\Software\Clients\StartMenuInternet\KonturGX", "", "Контур GX", "REG_SZ"],
        [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\Capabilities", "ApplicationDescription", "Защищённый браузер Контур GX", "REG_SZ"],
        [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\Capabilities", "ApplicationIcon", &icon_val, "REG_SZ"],
        [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\Capabilities", "ApplicationName", "Контур GX", "REG_SZ"],
        [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\Capabilities\URLAssociations", "http", "KonturGXHTML", "REG_SZ"],
        [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\Capabilities\URLAssociations", "https", "KonturGXHTML", "REG_SZ"],
        [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\DefaultIcon", "", &icon_val, "REG_SZ"],
        [r"HKCU\Software\Clients\StartMenuInternet\KonturGX\shell\open\command", "", &launch_cmd, "REG_SZ"],
        [r"HKCU\Software\RegisteredApplications", "KonturGX", r"Software\Clients\StartMenuInternet\KonturGX\Capabilities", "REG_SZ"],
    ];

    for [key, val_name, data, reg_type] in entries {
        let mut cmd = Command::new("reg.exe");
        cmd.arg("add").arg(key);
        if val_name.is_empty() {
            cmd.arg("/ve");
        } else {
            cmd.arg("/v").arg(val_name);
        }
        cmd.args(["/t", reg_type, "/d", data, "/f"]);
        let _ = cmd.output();
    }
}

#[cfg(windows)]
fn show_message_box(title: &str, text: &str, is_error: bool) {
    let t_ps = title.replace('\'', "''");
    let m_ps = text.replace('\'', "''");
    let icon = if is_error { "Error" } else { "Information" };
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms; \
         [System.Windows.Forms.MessageBox]::Show('{m_ps}', '{t_ps}', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::{icon}) | Out-Null"
    );
    let _ = Command::new("powershell")
        .args(["-NoProfile", "-STA", "-WindowStyle", "Hidden", "-Command", &script])
        .output();
}

#[cfg(windows)]
fn show_installer_dialog(default_dir: &Path) -> Result<Option<InstallOptions>, String> {
    let dir_ps = default_dir.to_string_lossy().replace('\'', "''");
    let script = format!(
        r#"
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$f = New-Object System.Windows.Forms.Form
$f.Text = 'Установка «Контур GX» v{APP_VERSION}'
$f.Size = New-Object System.Drawing.Size(490, 290)
$f.StartPosition = 'CenterScreen'
$f.FormBorderStyle = 'FixedDialog'
$f.MaximizeBox = $false
$f.MinimizeBox = $false
$f.BackColor = [System.Drawing.Color]::FromArgb(18, 22, 30)
$f.ForeColor = [System.Drawing.Color]::FromArgb(238, 240, 244)

$lblTitle = New-Object System.Windows.Forms.Label
$lblTitle.Text = 'Контур GX v{APP_VERSION} — Защищённый браузер (Windows x64)'
$lblTitle.Font = New-Object System.Drawing.Font('Segoe UI', 10.5, [System.Drawing.FontStyle]::Bold)
$lblTitle.Location = New-Object System.Drawing.Point(18, 16)
$lblTitle.Size = New-Object System.Drawing.Size(440, 24)
$f.Controls.Add($lblTitle)

$lblDir = New-Object System.Windows.Forms.Label
$lblDir.Text = 'Папка установки:'
$lblDir.Location = New-Object System.Drawing.Point(18, 52)
$lblDir.Size = New-Object System.Drawing.Size(200, 18)
$f.Controls.Add($lblDir)

$txtDir = New-Object System.Windows.Forms.TextBox
$txtDir.Text = '{dir_ps}'
$txtDir.Location = New-Object System.Drawing.Point(18, 74)
$txtDir.Size = New-Object System.Drawing.Size(346, 24)
$txtDir.BackColor = [System.Drawing.Color]::FromArgb(28, 33, 44)
$txtDir.ForeColor = [System.Drawing.Color]::White
$f.Controls.Add($txtDir)

$btnBrowse = New-Object System.Windows.Forms.Button
$btnBrowse.Text = 'Обзор…'
$btnBrowse.Location = New-Object System.Drawing.Point(372, 72)
$btnBrowse.Size = New-Object System.Drawing.Size(86, 26)
$btnBrowse.FlatStyle = 'Flat'
$btnBrowse.BackColor = [System.Drawing.Color]::FromArgb(38, 44, 58)
$btnBrowse.ForeColor = [System.Drawing.Color]::White
$btnBrowse.Add_Click({{
    $fbd = New-Object System.Windows.Forms.FolderBrowserDialog
    $fbd.SelectedPath = $txtDir.Text
    if ($fbd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{
        $txtDir.Text = Join-Path $fbd.SelectedPath 'KonturGX'
    }}
}})
$f.Controls.Add($btnBrowse)

$chkDesk = New-Object System.Windows.Forms.CheckBox
$chkDesk.Text = 'Создать ярлык на Рабочем столе'
$chkDesk.Checked = $true
$chkDesk.Location = New-Object System.Drawing.Point(18, 114)
$chkDesk.Size = New-Object System.Drawing.Size(420, 22)
$f.Controls.Add($chkDesk)

$chkReg = New-Object System.Windows.Forms.CheckBox
$chkReg.Text = 'Зарегистрировать в Windows и меню «Пуск» (без прав админа)'
$chkReg.Checked = $true
$chkReg.Location = New-Object System.Drawing.Point(18, 140)
$chkReg.Size = New-Object System.Drawing.Size(440, 22)
$f.Controls.Add($chkReg)

$chkRun = New-Object System.Windows.Forms.CheckBox
$chkRun.Text = 'Запустить «Контур GX» сразу после установки'
$chkRun.Checked = $true
$chkRun.Location = New-Object System.Drawing.Point(18, 166)
$chkRun.Size = New-Object System.Drawing.Size(420, 22)
$f.Controls.Add($chkRun)

$script:accepted = $false
$btnOk = New-Object System.Windows.Forms.Button
$btnOk.Text = 'Установить'
$btnOk.Location = New-Object System.Drawing.Point(248, 206)
$btnOk.Size = New-Object System.Drawing.Size(112, 32)
$btnOk.FlatStyle = 'Flat'
$btnOk.BackColor = [System.Drawing.Color]::FromArgb(91, 141, 239)
$btnOk.ForeColor = [System.Drawing.Color]::White
$btnOk.Add_Click({{ $script:accepted = $true; $f.Close() }})
$f.Controls.Add($btnOk)

$btnCancel = New-Object System.Windows.Forms.Button
$btnCancel.Text = 'Отмена'
$btnCancel.Location = New-Object System.Drawing.Point(368, 206)
$btnCancel.Size = New-Object System.Drawing.Size(90, 32)
$btnCancel.FlatStyle = 'Flat'
$btnCancel.BackColor = [System.Drawing.Color]::FromArgb(38, 44, 58)
$btnCancel.ForeColor = [System.Drawing.Color]::White
$btnCancel.Add_Click({{ $f.Close() }})
$f.Controls.Add($btnCancel)

$f.AcceptButton = $btnOk
[void]$f.ShowDialog()
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
if ($script:accepted) {{
    $d = if ($chkDesk.Checked) {{ '1' }} else {{ '0' }}
    $r = if ($chkReg.Checked) {{ '1' }} else {{ '0' }}
    $l = if ($chkRun.Checked) {{ '1' }} else {{ '0' }}
    Write-Output ('OK|' + $txtDir.Text.Trim() + '|' + $d + '|' + $r + '|' + $l)
}} else {{
    Write-Output 'CANCEL'
}}
"#
    );

    let out = Command::new("powershell")
        .args(["-NoProfile", "-STA", "-WindowStyle", "Hidden", "-Command", &script])
        .output()
        .map_err(|e| format!("Не удалось открыть окно установки: {e}"))?;

    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !stdout.starts_with("OK|") {
        return Ok(None);
    }
    let parts: Vec<&str> = stdout.split('|').collect();
    if parts.len() < 5 || parts[1].trim().is_empty() {
        return Ok(None);
    }

    Ok(Some(InstallOptions {
        install_dir: PathBuf::from(parts[1].trim()),
        create_desktop_shortcut: parts[2] == "1",
        create_start_menu_shortcut: true,
        register_windows: parts[3] == "1",
        launch_after: parts[4] == "1",
    }))
}

fn run_installer() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let check_only = args.iter().any(|a| a == "--check-payload");
    let silent = args.iter().any(|a| a == "--silent");

    let Ok(self_exe) = env::current_exe() else {
        return ExitCode::from(1);
    };
    let Ok(sfx_bytes) = fs::read(&self_exe) else {
        return ExitCode::from(1);
    };

    if let Err(err) = parse_sfx_footer(&sfx_bytes) {
        #[cfg(windows)]
        if !silent && !check_only {
            show_message_box("Контур GX — Ошибка установщика", &err, true);
        }
        return ExitCode::from(1);
    }

    if check_only {
        return ExitCode::SUCCESS;
    }

    if silent {
        let mut opts = InstallOptions {
            install_dir: default_install_dir(),
            create_desktop_shortcut: true,
            create_start_menu_shortcut: true,
            register_windows: true,
            launch_after: false,
        };
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--install-dir" if i + 1 < args.len() => {
                    opts.install_dir = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
                "--no-shortcuts" => {
                    opts.create_desktop_shortcut = false;
                    opts.create_start_menu_shortcut = false;
                }
                "--no-registry" => opts.register_windows = false,
                "--no-launch" => opts.launch_after = false,
                _ => {}
            }
            i += 1;
        }
        return match install_from_sfx_bytes(&sfx_bytes, &opts) {
            Ok(_) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(1),
        };
    }

    #[cfg(windows)]
    {
        let opts = match show_installer_dialog(&default_install_dir()) {
            Ok(Some(o)) => o,
            Ok(None) => return ExitCode::SUCCESS,
            Err(err) => {
                show_message_box("Контур GX — Ошибка", &err, true);
                return ExitCode::from(1);
            }
        };

        if let Err(err) = install_from_sfx_bytes(&sfx_bytes, &opts) {
            show_message_box("Контур GX — Ошибка установки", &err, true);
            return ExitCode::from(1);
        }
        if !opts.launch_after {
            show_message_box(
                "Контур GX установлен",
                &format!("Браузер установлен в:\n{}", opts.install_dir.display()),
                false,
            );
        }
    }

    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    run_installer()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_fake_sfx(stub: &[u8], exe: &[u8], dll: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(stub);
        buf.extend_from_slice(exe);
        buf.extend_from_slice(dll);
        buf.extend_from_slice(&(exe.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(dll.len() as u64).to_le_bytes());
        buf.extend_from_slice(SFX_MAGIC);
        buf
    }

    #[test]
    fn test_parse_sfx_footer_valid_and_errors() {
        let sfx = build_fake_sfx(b"STUB", b"EXE_BYTES", b"DLL");
        let (start, exe_len, dll_len) = parse_sfx_footer(&sfx).expect("valid sfx");
        assert_eq!(start, 4);
        assert_eq!(exe_len, 9);
        assert_eq!(dll_len, 3);
        assert_eq!(&sfx[start..start + exe_len], b"EXE_BYTES");
        assert_eq!(&sfx[start + exe_len..start + exe_len + dll_len], b"DLL");

        assert!(parse_sfx_footer(b"SHORT").is_err());

        let mut bad_magic = sfx.clone();
        let last = bad_magic.len() - 1;
        bad_magic[last] = b'X';
        assert!(parse_sfx_footer(&bad_magic).is_err());

        let mut truncated = Vec::new();
        truncated.extend_from_slice(b"TINY");
        truncated.extend_from_slice(&999999u64.to_le_bytes());
        truncated.extend_from_slice(&100u64.to_le_bytes());
        truncated.extend_from_slice(SFX_MAGIC);
        assert!(parse_sfx_footer(&truncated).is_err());
    }

    #[test]
    fn test_install_from_sfx_bytes_writes_expected_files() {
        let sfx = build_fake_sfx(b"STUB_HDR", b"MZ_FAKE_EXE", b"MZ_FAKE_DLL");
        let tmp = env::temp_dir().join(format!("kgx_installer_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);

        let opts = InstallOptions {
            install_dir: tmp.clone(),
            create_desktop_shortcut: false,
            create_start_menu_shortcut: false,
            register_windows: false,
            launch_after: false,
        };
        let exe_path = install_from_sfx_bytes(&sfx, &opts).expect("extract payload");
        assert_eq!(fs::read(exe_path).expect("read exe"), b"MZ_FAKE_EXE");
        assert_eq!(
            fs::read(tmp.join("WebView2Loader.dll")).expect("read dll"),
            b"MZ_FAKE_DLL"
        );
        assert!(tmp.join("README.txt").is_file());
        assert!(tmp.join("uninstall.cmd").is_file());

        let _ = fs::remove_dir_all(&tmp);
    }
}
