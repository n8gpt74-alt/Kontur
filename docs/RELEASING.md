# Релиз, подпись кода и манифест обновлений

## 1. Подготовка версии

1. Поднимите версию в `Cargo.toml` (`version = "x.y.z"`). Ядро отдаёт версию в UI из `CARGO_PKG_VERSION`; резервные строки `1.0.2` в `src/ui.html`, ссылки и суммы в `index.html`, `README.md`, `SECURITY.md` обновите вручную.
2. Обновите `CHANGELOG.md`: новый раздел с изменениями и контрольными суммами (их выдаст скрипт после сборки).
3. Прогоните проверки:

```powershell
cargo test --locked
cargo clippy --locked --all-targets
```

## 2. Сборка релиза

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1 -UpdateManifest -Notes "Что нового в vX.Y.Z"
```

`-SkipCargoBuild` — не пересобирать release-бинарник, если он уже готов.

Что делает скрипт:

- читает версию из `Cargo.toml` (без хардкода в именах файлов);
- запускает `cargo build --release --offline`;
- если настроена подпись — подписывает `target\release\kontur-gx.exe` до упаковки в ZIP;
- собирает `dist\kontur-gx-portable.zip` (`kontur-gx.exe`, `WebView2Loader.dll`, `README.txt`);
- собирает `dist\kontur-gx-setup-<версия>.exe` (SFX: stub + exe + dll + футер `KGXSFX01`);
- если настроена подпись — подписывает финальный установщик после склейки;
- пишет `dist\SHA256SUMS.txt`;
- с `-UpdateManifest` — обновляет корневой `latest.json` (UTF-8 без BOM), подставляя `sha256` и `portableSha256` из фактически собранных файлов.

Параметры: `-SkipCargoBuild`, `-Sign`, `-PfxPath` / `KONTUR_SIGN_PFX`, `-PfxPassword` / `KONTUR_SIGN_PFX_PASS`, `-Thumbprint` / `KONTUR_SIGN_THUMBPRINT`, `-TimestampUrl`, `-UpdateManifest`, `-Notes`.

Пути внутри скрипта считаются от корня репозитория; `dist\` и `target\` в git не попадают (`.gitignore`).

## 3. Подпись кода

Без цифровой подписи SmartScreen показывает «неизвестный издатель», а репутация новой сборки начинается с нуля. Варианты сертификата:

| Вариант | Что даёт | Где взять |
| --- | --- | --- |
| OV Code Signing (PFX или токен) | Подпись с именем издателя; репутация SmartScreen набирается со временем | Certum, GlobalSign, Sectigo, SSL.com и другие CA |
| EV Code Signing (токен/HSM) | Репутация SmartScreen сразу | Те же CA; дороже, требует проверки организации/ИП |
| Azure Trusted Signing | Облачная подпись без физического токена | Подписка Azure + проверка личности |

Скрипт поддерживает локальный `signtool.exe` с сертификатом из PFX-файла или из хранилища `Cert:\CurrentUser\My` (по отпечатку). Нужен Windows SDK (Signing Tools): `signtool.exe` ищется в `PATH` и в `Windows Kits\10\bin\*\x64\`.

### Вариант A — PFX-файл

Пароль передавайте через переменную окружения, не храните его в репозитории:

```powershell
$env:KONTUR_SIGN_PFX = "D:\keys\kontur-codesign.pfx"
$env:KONTUR_SIGN_PFX_PASS = "пароль от PFX"
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1 -UpdateManifest -Notes "..."
```

### Вариант B — сертификат в хранилище Windows

Установите сертификат с закрытым ключом в `Cert:\CurrentUser\My` и укажите отпечаток:

```powershell
$env:KONTUR_SIGN_THUMBPRINT = "0123456789ABCDEF0123456789ABCDEF01234567"
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1 -UpdateManifest -Notes "..."
```

Метка времени по умолчанию — `http://timestamp.digicert.com` (меняется через `-TimestampUrl`). После подписи скрипт проверяет `Get-AuthenticodeSignature` = `Valid`; если подпись не прошла — сборка останавливается с ошибкой.

Поведение без сертификата: если `-Sign` не указан и переменные `KONTUR_SIGN_PFX` / `KONTUR_SIGN_THUMBPRINT` пусты, скрипт выводит предупреждение `Code signing is not configured` и собирает неподписанные файлы. Если подпись запрошена, но сертификата или `signtool.exe` нет — понятная ошибка и остановка.

Сертификаты и пароли не коммитятся: `.gitignore` исключает `*.pfx`, `*.p12`, `*.pvk`, `*.key`, `*.pem`, `.env*`.

### Azure Trusted Signing

Скрипт подписывает локальным `signtool.exe`. Для Azure подпишите `dist\kontur-gx-setup-<версия>.exe` и `kontur-gx.exe` (до упаковки в ZIP) через `trusted-signing-cli` или `signtool` с Azure dlib, затем пересоберите ZIP/установщик и `SHA256SUMS.txt`/`latest.json` вручную или добавьте вызов в `Invoke-SignFile`.

## 4. Формат `latest.json`

```json
{
  "version": "1.0.2",
  "downloadUrl": "https://github.com/n8gpt74-alt/Kontur/releases/latest/download/kontur-gx-setup-1.0.2.exe",
  "sha256": "<SHA-256 установщика, 64 hex>",
  "portableUrl": "https://github.com/n8gpt74-alt/Kontur/releases/latest/download/kontur-gx-portable.zip",
  "portableSha256": "<SHA-256 ZIP, 64 hex>",
  "notes": "Кратко о версии"
}
```

- `version` обязателен; сравнение — по semver.
- `downloadUrl` (или `url`) принимается только со схемой `https://`; иначе ссылка отбрасывается, а UI сообщает, что HTTPS-ссылки на загрузку нет.
- `sha256` — SHA-256 файла по `downloadUrl`. Валидный хеш (64 hex-символа, регистр не важен) показывается в окне «О браузере → Обновления»; после загрузки файла с тем же именем приложение сверяет его SHA-256 с манифестом. При совпадении статус — «SHA-256 обновления подтверждён», при расхождении — «SHA-256 не совпадает — не запускайте!» и предупреждающий toast. Если `sha256` нет или он невалиден, обновление не блокируется, но UI честно предупреждает, что автосверка невозможна.
- `portableSha256` — SHA-256 портативного ZIP (для ручной проверки и документации).
- `notes` — краткое описание версии.

Манифест отдаётся GitHub Pages из корня `main`: `https://n8gpt74-alt.github.io/Kontur/latest.json`.

## 5. Порядок публикации релиза

1. Соберите релиз (шаг 2) и проверьте `dist\SHA256SUMS.txt` собственным `Get-FileHash`.
2. Обновите `CHANGELOG.md` (суммы, изменения), закоммитьте и запушьте исходники, лендинг и `CHANGELOG.md` в `main` — **пока без нового `latest.json`**.
3. Поставьте тег `vX.Y.Z` и создайте GitHub Release; прикрепите `dist\kontur-gx-setup-X.Y.Z.exe`, `dist\kontur-gx-portable.zip`, `dist\SHA256SUMS.txt`.
4. Закоммитьте сгенерированный `latest.json` и запушьте — Pages начнёт отдавать манифест, ссылки которого уже ведут на существующий релиз.
5. Проверьте: `https://n8gpt74-alt.github.io/Kontur/latest.json` открывается и хеши совпадают с `SHA256SUMS.txt`; в браузере «О браузере → Обновления» видны версия, SHA-256 и кнопка загрузки; после загрузки установщик получает статус «SHA-256 обновления подтверждён».

Манифест с новой версией должен стать доступен одновременно с релизом (или после загрузки ассетов), иначе кнопка «Скачать обновление» временно ведёт на 404.
