# Контур GX v1.0.2

`Windows 10/11 (x64)` · `Версия v1.0.2` · `Freeware` · `Source-Available` · `Локальное хранение без телеметрии`

Защищённый десктопный браузер для Windows 10 и Windows 11 (x64) на базе Rust и WebView2: локальное хранение данных без телеметрии, встроенный блокировщик рекламы, Криптосейф для паролей, живые 60fps-обои, мобильные боковые панели и быстрый перенос данных из других браузеров.

- **Страница загрузки:** [https://n8gpt74-alt.github.io/Kontur/](https://n8gpt74-alt.github.io/Kontur/)
- **Исходный код:** [github.com/n8gpt74-alt/Kontur](https://github.com/n8gpt74-alt/Kontur) — открыт для проверки и аудита (лицензия [Source-Available / All Rights Reserved](LICENSE))
- **Все релизы:** [Releases](https://github.com/n8gpt74-alt/Kontur/releases)
- **Документация:** [История версий](CHANGELOG.md) · [Безопасность](SECURITY.md) · [Релиз и подпись кода](docs/RELEASING.md) · [Лицензия](LICENSE) · [Сообщить об ошибке](https://github.com/n8gpt74-alt/Kontur/issues/new/choose)

---

## Скачать v1.0.2 (Windows 10/11 x64)

| Формат | Файл | Размер | Прямая ссылка |
| --- | --- | --- | --- |
| **Установщик (рекомендуется)** | `kontur-gx-setup-1.0.2.exe` | 17.9 МБ | [Скачать .exe](https://github.com/n8gpt74-alt/Kontur/releases/latest/download/kontur-gx-setup-1.0.2.exe) |
| **Портативная сборка** | `kontur-gx-portable.zip` | 14.1 МБ | [Скачать .zip](https://github.com/n8gpt74-alt/Kontur/releases/latest/download/kontur-gx-portable.zip) |
| **Контрольные суммы** | `SHA256SUMS.txt` | — | [Скачать SHA256SUMS](https://github.com/n8gpt74-alt/Kontur/releases/latest/download/SHA256SUMS.txt) |

### Контрольные суммы SHA-256 (`v1.0.2`)

```text
06d0a7b4f7ddfbbe95ce9732892bede2b028925ae644b1aa359e32a3cc154eeb  kontur-gx-setup-1.0.2.exe
e2554ed2bf2254d1f5c60d892e9323e2c99d4e2a6b4336913d36a3c923ea89ee  kontur-gx-portable.zip
```

---

## Первый запуск и Windows SmartScreen

Установщик не требует прав администратора — браузер ставится в `%LOCALAPPDATA%\Programs\KonturGX`, создаёт ярлыки в меню «Пуск» и на Рабочем столе.

Поскольку сборка распространяется без платного EV-сертификата подписи кода, при первом запуске Windows Defender SmartScreen может показать предупреждение *«Система Windows защитила ваш компьютер»*:

1. Нажмите **Подробнее** (*More info*).
2. Нажмите **Выполнить в любом случае** (*Run anyway*).

Целостность файла всегда можно сверить по SHA-256 выше (`certutil -hashfile kontur-gx-setup-1.0.2.exe SHA256`). В `scripts/build-release.ps1` предусмотрен крючок для подписи кода — см. [docs/RELEASING.md](docs/RELEASING.md).

---

## Исходный код

Исходники «Контур GX» публикуются в этом же репозитории рядом с лендингом и релизами:

- все модули `src/` собраны с `#![forbid(unsafe_code)]` — небезопасных блоков в коде нет;
- нет телеметрии, скрытых загрузчиков, обфускации и чужих сборочных скриптов;
- сетевые запросы ограничены погодой, фильтрами AdBlock, магазинами расширений Chrome/Edge и HTTPS-манифестом обновлений;
- Криптосейф шифрует данные локально (Argon2id + XChaCha20-Poly1305) и не имеет сетевого кода.

Лицензия — [Source-Available / All Rights Reserved](LICENSE): код открыт для просмотра, клонирования и сборки в целях личной проверки и аудита; коммерческое использование и распространение изменённых сборок — только с письменного согласия автора. Внутренние спеки и артефакты сборки в репозиторий не входят.

## Сборка из исходников

Требования: Windows 10/11 x64, стабильный Rust (toolchain MSVC), Visual Studio Build Tools с компонентом «Разработка классических приложений на C++», Microsoft Edge WebView2 Runtime (в Windows 11 уже установлен). Для подписи релиза дополнительно нужен Windows SDK (`signtool.exe`).

```powershell
git clone https://github.com/n8gpt74-alt/Kontur.git
cd Kontur
cargo test --locked
cargo build --release --locked
```

Готовый бинарник — `target\release\kontur-gx.exe`; `WebView2Loader.dll` копируется в `target\release\` автоматически (`build.rs`). Для портативного запуска держите оба файла в одной папке.

Сборка релизных пакетов (SFX-установщик, портативный ZIP, контрольные суммы, при необходимости — подпись и обновление `latest.json`):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1
```

Артефакты складываются в `dist/`: `kontur-gx-setup-<версия>.exe`, `kontur-gx-portable.zip`, `SHA256SUMS.txt`. Флаги `-Sign`, `-UpdateManifest`, `-SkipCargoBuild`, `-Notes` и настройка сертификата описаны в [docs/RELEASING.md](docs/RELEASING.md).

## Проверка обновлений

Приложение проверяет обновления по HTTPS-манифесту `latest.json` (по умолчанию — `https://n8gpt74-alt.github.io/Kontur/latest.json`). Манифест содержит SHA-256 установщика (`sha256`) и портативного архива (`portableSha256`). После загрузки обновления приложение автоматически сверяет SHA-256 скачанного файла с манифестом и показывает результат в «Загрузках»: при совпадении — «SHA-256 обновления подтверждён», при расхождении — «SHA-256 не совпадает — не запускайте!». Ссылка на загрузку принимается только по `https://`; приложение ничего не скачивает и не запускает без вашего действия.

## Структура репозитория

| Путь | Назначение |
| --- | --- |
| `src/` | исходники Rust-ядра и HTML-интерфейса (браузер, установщик, встроенные страницы, ассеты) |
| `build.rs` | иконка, ресурсы Windows, копирование `WebView2Loader.dll` |
| `scripts/build-release.ps1` | сборка ZIP/SFX, подпись, `SHA256SUMS.txt`, обновление манифеста |
| `docs/RELEASING.md` | порядок релиза, формат манифеста, подпись кода |
| `latest.json`, `index.html`, `hero-glitch.jpg`, `.nojekyll` | лендинг и канал обновлений на GitHub Pages |
| `.github/` | шаблоны обращений и CI (GitHub Actions) |
| `Cargo.toml`, `Cargo.lock` | манифест и зафиксированные зависимости (только crates.io) |

## Основные возможности

- **Щит и приватность:** фильтрация трекеров и рекламы через локальный HTTP/HTTPS-прокси, защита от SSRF/локальной сети и IDN-фишинга (`xn--`), HTTPS-Only и Force Dark для отдельных сайтов.
- **Криптосейф:** локальное шифрование **Argon2id + XChaCha20-Poly1305**, встроенный генератор паролей и 2FA-коды TOTP, быстрое автозаполнение по `Ctrl+Shift+L`.
- **Быстрый переезд:** импорт закладок и свежей истории из Chrome, Яндекс Браузера, Edge, Opera, Opera GX и Brave в 1 клик + импорт паролей из стандартного CSV.
- **Боковые веб-панели:** Telegram, MAX, ВКонтакте, Яндекс Музыка, Кинопоиск, DeepSeek AI, Qwen AI, Алиса AI и Госуслуги в компактной панели с переключением ширины (`420 / 560 px`) и масштаба.
- **Живые обои новой вкладки:** встроенные видео- и 2.5D-сцены + загрузка собственных `.mp4` и картинок с умным кадрированием.
- **Aurora Weather (`kontur://weather`):** встроенный дашборд погоды в стиле Liquid Glass с автоопределением местоположения, 6-дневным графиком температуры и поиском городов.
- **Магазин расширений:** установка расширений из Chrome Web Store / Edge Add-ons или локальных `.crx`/`.zip` с быстрым запуском из панели.

## Горячие клавиши

| Сочетание | Действие |
| --- | --- |
| `Ctrl+T` / `Ctrl+W` | Новая / закрыть вкладку |
| `Ctrl+Shift+T` | Восстановить закрытую вкладку |
| `Ctrl+Shift+N` | Вкладка Инкогнито |
| `Ctrl+L` / `Ctrl+K` | Адресная строка / Command Palette |
| `Ctrl+Shift+L` | Быстрое автозаполнение из Криптосейфа |
| `Ctrl+F` / `F3` | Поиск на странице |
| `H` (на новой вкладке) | Режим «Чистый кадр» |

---

## Обратная связь и тестирование

Нашли ошибку или есть идея для следующей версии? Откройте [форму обратной связи](https://github.com/n8gpt74-alt/Kontur/issues/new/choose) и приложите описание или скриншот.

- **Лицензия:** [Source-Available / All Rights Reserved](LICENSE) — скомпилированный браузер бесплатен для использования и тестирования, исходный код открыт для просмотра и аудита.
- **Безопасность и проверка файлов:** [SECURITY.md](SECURITY.md)
- **Журнал изменений:** [CHANGELOG.md](CHANGELOG.md)
