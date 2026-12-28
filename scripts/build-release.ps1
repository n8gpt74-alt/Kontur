param(
    [switch]$SkipCargoBuild,
    [switch]$Sign,
    [string]$PfxPath = $env:KONTUR_SIGN_PFX,
    [string]$PfxPassword = $env:KONTUR_SIGN_PFX_PASS,
    [string]$Thumbprint = $env:KONTUR_SIGN_THUMBPRINT,
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [switch]$UpdateManifest,
    [string]$UpdateKeyFile = $env:KONTUR_UPDATE_SIGN_KEY,
    [string]$Notes
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Split-Path -Parent $ScriptDir
$DistDir = Join-Path $RootDir "dist"
$ReleaseDir = Join-Path $RootDir "target\release"
$StagingDir = Join-Path $DistDir "kontur-gx-portable"
$ZipPath = Join-Path $DistDir "kontur-gx-portable.zip"
$SumsPath = Join-Path $DistDir "SHA256SUMS.txt"

$CargoToml = [System.IO.File]::ReadAllText((Join-Path $RootDir "Cargo.toml"), [System.Text.Encoding]::UTF8)
if ($CargoToml -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
    throw "Cannot read package version from Cargo.toml"
}
$Version = $Matches[1]

if (-not (Test-Path -LiteralPath $DistDir)) {
    New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
}

$ExePath = Join-Path $ReleaseDir "kontur-gx.exe"
$DllPath = Join-Path $ReleaseDir "WebView2Loader.dll"
$SetupStubPath = Join-Path $ReleaseDir "kontur-gx-setup.exe"
$SetupOutPath = Join-Path $DistDir "kontur-gx-setup-$Version.exe"

function Find-SignTool {
    $cmd = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $kitsRoots = @()
    if (${env:ProgramFiles(x86)}) { $kitsRoots += (Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin") }
    if ($env:ProgramFiles) { $kitsRoots += (Join-Path $env:ProgramFiles "Windows Kits\10\bin") }
    foreach ($root in $kitsRoots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $candidate = Get-ChildItem -LiteralPath $root -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($candidate) { return $candidate.FullName }
    }
    return $null
}

function Invoke-SignFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$SignTool,
        [string]$Pfx,
        [string]$PfxPass,
        [string]$CertThumbprint,
        [string]$Timestamp
    )
    $signArgs = @("sign", "/fd", "SHA256", "/td", "SHA256", "/tr", $Timestamp)
    if ($Pfx) {
        $signArgs += @("/f", $Pfx)
        if ($PfxPass) { $signArgs += @("/p", $PfxPass) }
    } else {
        $signArgs += @("/sha1", $CertThumbprint)
    }
    $signArgs += $Path
    & $SignTool @signArgs | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed for $Path (exit code $LASTEXITCODE)"
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ($sig.Status -ne "Valid") {
        throw "Signature verification failed for $Path (status: $($sig.Status))"
    }
    Write-Host "Signed: $Path"
}

$PfxPath = if ($PfxPath) { $PfxPath.Trim() } else { "" }
$Thumbprint = if ($Thumbprint) { $Thumbprint.Trim() } else { "" }
$SigningRequested = $Sign.IsPresent -or ($PfxPath -ne "") -or ($Thumbprint -ne "")
$SignTool = $null
if ($SigningRequested) {
    if ($PfxPath -and $Thumbprint) {
        throw "Specify either a PFX file (KONTUR_SIGN_PFX) or a certificate thumbprint (KONTUR_SIGN_THUMBPRINT), not both."
    }
    if (-not $PfxPath -and -not $Thumbprint) {
        throw "Signing requested, but no certificate was provided. Set KONTUR_SIGN_PFX (+ KONTUR_SIGN_PFX_PASS) or KONTUR_SIGN_THUMBPRINT. See docs/RELEASING.md."
    }
    if ($PfxPath -and -not (Test-Path -LiteralPath $PfxPath)) {
        throw "Signing certificate file not found: $PfxPath"
    }
    $SignTool = Find-SignTool
    if (-not $SignTool) {
        throw "signtool.exe was not found. Install the Windows SDK (Signing Tools) or add signtool.exe to PATH. See docs/RELEASING.md."
    }
} else {
    Write-Warning "Code signing is not configured - release binaries will be unsigned. See docs/RELEASING.md."
}

if (-not $SkipCargoBuild) {
    Write-Host "Building release binary (cargo build --release --offline)..."
    Push-Location $RootDir
    try {
        & cargo build --release --offline
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release --offline failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

if (-not (Test-Path -LiteralPath $ExePath)) {
    throw "Missing release binary: $ExePath"
}
if (-not (Test-Path -LiteralPath $DllPath)) {
    throw "Missing WebView2Loader.dll: $DllPath (both kontur-gx.exe and WebView2Loader.dll are required)"
}
if (-not (Test-Path -LiteralPath $SetupStubPath)) {
    throw "Missing setup stub binary: $SetupStubPath"
}

if ($SigningRequested) {
    Invoke-SignFile -Path $ExePath -SignTool $SignTool -Pfx $PfxPath -PfxPass $PfxPassword -CertThumbprint $Thumbprint -Timestamp $TimestampUrl
}

if (Test-Path -LiteralPath $StagingDir) {
    Remove-Item -Recurse -Force -LiteralPath $StagingDir
}
New-Item -ItemType Directory -Force -Path $StagingDir | Out-Null

Copy-Item -Force -LiteralPath $ExePath -Destination (Join-Path $StagingDir "kontur-gx.exe")
Copy-Item -Force -LiteralPath $DllPath -Destination (Join-Path $StagingDir "WebView2Loader.dll")

$ReadmeText = @"
Контур GX v$Version — портативная сборка для Windows 10/11 (x64)
================================================================

Запуск:
1. Держите файлы kontur-gx.exe и WebView2Loader.dll в одной папке.
2. Запустите kontur-gx.exe двойным кликом.
3. Все данные профиля (SQLite-база, закладки, коллекции, темы, фавиконки,
   отчёты о сбоях и расширения) по умолчанию сохраняются в подпапку ./data/
   рядом с kontur-gx.exe.

Параметры командной строки:
  kontur-gx.exe --data-dir "C:\Path\To\Profile"   Указать папку профиля вручную
  kontur-gx.exe "https://example.org"             Открыть ссылку в браузере

Основные сочетания клавиш:
  Ctrl+T / Ctrl+W           Новая / закрыть вкладку
  Ctrl+Shift+T              Восстановить закрытую вкладку
  Ctrl+Shift+N              Вкладка Инкогнито
  Ctrl+1..9 / Ctrl+Tab      Переключение вкладок
  Ctrl+L / Ctrl+K           Адресная строка / Command Palette
  Ctrl+D / Ctrl+H / Ctrl+J  Закладка / история / загрузки
  Ctrl+R / F5               Обновить вкладку
  Ctrl+F / F3               Поиск на странице
  Ctrl+Shift+L              Быстрое автозаполнение из Криптосейфа
"@

Set-Content -Path (Join-Path $StagingDir "README.txt") -Value $ReadmeText -Encoding UTF8

if (Test-Path -LiteralPath $ZipPath) {
    Remove-Item -Force -LiteralPath $ZipPath
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($StagingDir, $ZipPath)

Copy-Item -Force -LiteralPath $SetupStubPath -Destination $SetupOutPath
$exeBytes = [System.IO.File]::ReadAllBytes($ExePath)
$dllBytes = [System.IO.File]::ReadAllBytes($DllPath)
$exeLenBytes = [System.BitConverter]::GetBytes([uint64]$exeBytes.LongLength)
$dllLenBytes = [System.BitConverter]::GetBytes([uint64]$dllBytes.LongLength)
$magicBytes = [System.Text.Encoding]::ASCII.GetBytes("KGXSFX01")

$fs = [System.IO.File]::Open($SetupOutPath, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write)
try {
    $fs.Write($exeBytes, 0, $exeBytes.Length)
    $fs.Write($dllBytes, 0, $dllBytes.Length)
    $fs.Write($exeLenBytes, 0, $exeLenBytes.Length)
    $fs.Write($dllLenBytes, 0, $dllLenBytes.Length)
    $fs.Write($magicBytes, 0, $magicBytes.Length)
} finally {
    $fs.Dispose()
}

if ($SigningRequested) {
    Invoke-SignFile -Path $SetupOutPath -SignTool $SignTool -Pfx $PfxPath -PfxPass $PfxPassword -CertThumbprint $Thumbprint -Timestamp $TimestampUrl
}

$Targets = @(
    @{ Name = "kontur-gx-setup-$Version.exe"; Path = $SetupOutPath },
    @{ Name = "kontur-gx-portable.zip"; Path = $ZipPath },
    @{ Name = "kontur-gx-portable/kontur-gx.exe"; Path = (Join-Path $StagingDir "kontur-gx.exe") },
    @{ Name = "kontur-gx-portable/WebView2Loader.dll"; Path = (Join-Path $StagingDir "WebView2Loader.dll") }
)

$HashByTarget = @{}
$Lines = foreach ($item in $Targets) {
    $hash = (Get-FileHash -LiteralPath $item.Path -Algorithm SHA256).Hash.ToLowerInvariant()
    $HashByTarget[$item.Name] = $hash
    "$hash  $($item.Name)"
}
Set-Content -Path $SumsPath -Value $Lines -Encoding ASCII

if ($UpdateManifest) {
    $ManifestPath = Join-Path $RootDir "latest.json"
    $UpdateKeyFile = if ($UpdateKeyFile) { $UpdateKeyFile.Trim() } else { "" }
    if (-not $UpdateKeyFile) {
        throw "Update manifest signing key is required. Pass -UpdateKeyFile <path> or set KONTUR_UPDATE_SIGN_KEY. See docs/RELEASING.md."
    }
    if (-not (Test-Path -LiteralPath $UpdateKeyFile)) {
        throw "Update manifest signing key not found: $UpdateKeyFile"
    }
    $PrevNotes = ""
    $PrevVersion = ""
    if (Test-Path -LiteralPath $ManifestPath) {
        try {
            $prev = [System.IO.File]::ReadAllText($ManifestPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
            $PrevNotes = [string]$prev.notes
            $PrevVersion = [string]$prev.version
        } catch {
            Write-Warning "Could not parse existing latest.json: $($_.Exception.Message)"
        }
    }
    $FinalNotes = if ($PSBoundParameters.ContainsKey("Notes")) { $Notes } else { $PrevNotes }
    if ($PrevVersion -ne $Version) {
        if ($FinalNotes -eq "") {
            Write-Warning "latest.json: version changed to $Version but -Notes is empty."
        } elseif (-not $PSBoundParameters.ContainsKey("Notes")) {
            Write-Warning "latest.json: version changed to $Version, but notes were carried over from $PrevVersion. Pass -Notes to update them."
        }
    }
    $manifest = [ordered]@{
        version = $Version
        downloadUrl = "https://github.com/n8gpt74-alt/Kontur/releases/latest/download/kontur-gx-setup-$Version.exe"
        sha256 = $HashByTarget["kontur-gx-setup-$Version.exe"]
        portableUrl = "https://github.com/n8gpt74-alt/Kontur/releases/latest/download/kontur-gx-portable.zip"
        portableSha256 = $HashByTarget["kontur-gx-portable.zip"]
        notes = $FinalNotes
    }
    $json = $manifest | ConvertTo-Json -Depth 4
    $TmpManifest = Join-Path $RootDir "latest.json.tmp"
    [System.IO.File]::WriteAllText($TmpManifest, $json + "`n", (New-Object System.Text.UTF8Encoding($false)))
    try {
        $SignProc = Start-Process -FilePath $ExePath -ArgumentList @("--sign-update-manifest", "`"$TmpManifest`"", "--key-file", "`"$UpdateKeyFile`"") -Wait -PassThru -WindowStyle Hidden
        if ($SignProc.ExitCode -ne 0) {
            throw "Update manifest signing failed (exit code $($SignProc.ExitCode)). Check that the signing key is a valid 64-hex Ed25519 seed."
        }
        $signed = [System.IO.File]::ReadAllText($TmpManifest, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
        if (-not $signed.signature -or ([string]$signed.signature).Length -ne 128) {
            throw "Signed latest.json has no valid Ed25519 signature field."
        }
        [System.IO.File]::Copy($TmpManifest, $ManifestPath, $true)
    } finally {
        if (Test-Path -LiteralPath $TmpManifest) {
            Remove-Item -Force -LiteralPath $TmpManifest
        }
    }
    Write-Host "Manifest updated and signed: $ManifestPath"
}

Write-Host "Release v$Version packages created:"
Write-Host "  Installer: $SetupOutPath"
Write-Host "  Archive:   $ZipPath"
Write-Host "  Staging:   $StagingDir"
Write-Host "  Checksums: $SumsPath"
