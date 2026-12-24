<div align="center">

# 🛡️ Sentor

**Универсальный VPN / прокси-клиент для Windows**

Один интерфейс для всего: ядра VPN, обфускация, обход блокировок,
маршрутизация и блокировка рекламы — без десятка отдельных программ.

![Version](https://img.shields.io/badge/version-1.3.0-blueviolet)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-blue)
![Engine](https://img.shields.io/badge/Rust%20%2B%20Tauri-2-orange)
![VPN](https://img.shields.io/badge/cores-sing--box%20%7C%20Xray%20%7C%20AWG-red)
![License](https://img.shields.io/badge/license-GPL--3.0-green)

</div>

---

## ✨ Возможности

### 🔐 VPN-ядра

| Ядро | Что умеет |
|---|---|
| **sing-box / Xray** | VLESS, VMess, Trojan, Shadowsocks, Hysteria2 — включая REALITY, WS/gRPC/H2/XHTTP-транспорты и port hopping |
| **WARP / AmneziaWG** | через встроенный хелпер `SentorWarp.exe` — полная AWG-обфускация (Jc/S1-S2/H1-H4/I1-I5), генерация конфига, автоподбор endpoint |
| **TUN-режим** | полноценный туннель на wintun или системный прокси; цепочка xray+TUN для xhttp-ключей |

- 📥 **Подписки:** `vless://`, `vmess://`, `ss://`, `trojan://`, `hysteria2://`
  и клиентские ссылки **`happ://crypt…`**, **`incy://`**, **`v2raytun://`** (расшифровка встроена)
- 📋 **Форматы тел подписок:** base64, sing-box JSON, v2rayN JSON, Xray JSON, Clash/Mihomo YAML
- 🎯 **Единый экран «Импорт подписок»:**
  - **Перехват Happ** — сессия перехвата: несколько подписок за раз, атрибуция источника по процессу,
    выбор отдельных серверов, импорт названия/срока/трафика подписки, расшифровка тела подписки Happ
    (AES-128-GCM, `Encrypt-Tag`, ключи `key01..key90`)
  - **Из базы Incy** — чтение локальной `incy.db` (+ `-wal`) через системную `winsqlite3.dll`,
    без сетевых запросов; секреты не логируются и не покидают бэкенд
- ⏳ **Индикатор загрузки подписки** при добавлении и обновлении: кнопка «Загружаю…», строка статуса,
  защита от повторных кликов
- 🎭 **Маскировка под Happ** при запросе подписки: HTTP-отпечаток настоящего Happ (UA, X-заголовки,
  ОС/версия/модель, локаль, язык, gzip+deflate); поля версии ОС, модели, локали и языка — в «Подмене отпечатка»

### 🚧 Обход блокировок

- **Zapret** (winws + WinDivert) — стратегии `.bat`, окно «Проверка стратегий» с автоподбором
- **TG WS Proxy** — прокси для Telegram со счётным релеем трафика

### 🕳 Собственные туннели

- **WDTT / CSQTT** — туннели через TURN/VK-звонки: пул воркеров, авто-решение
  VK Smart Captcha v2 (PoW + слайдер), DTLS-транспорт (WIP);
  WireGuard-конфиг от сервера поднимается через sing-box
- **WDTT + VK Teams** — получение TURN-кредов через VK Teams (5 шагов, кэш на диск, rate limit,
  когорты по 9 воркеров, backoff); в UI — переключатель «Способ получения доступа»
  (по умолчанию VK Teams) и кнопка «Получить новые креды»

### 🧰 Прочее

- 🌐 **Sentor DNS** — вкладка выбора DNS: провайдеры (Cloudflare, Google, AdGuard, Quad9, NextDNS, Mullvad, Control D или свой сервер) по DoH / DoT / обычному DNS, профили (создание, переименование, удаление), свои DNS-серверы карточками (до 16) с кнопкой «Проверить», замер «Найти лучший DNS», свои правила, журнал и график запросов
- 🚫 **Блокировка рекламы во всей системе** — тот же локальный DNS-резолвер: вшитые списки HaGeZi и Phishing Army по шести категориям, «Блокировать всегда» из настроек VPN; не ответивший шифрованный DNS сменяется обычным (с предупреждением во вкладке), в конце цепочки — исходные DNS адаптеров. Вместо голой ошибки блокировки — страница с причиной и кнопками «Разрешить», «Разрешить один раз» (2 минуты) и «Игнорировать»
- 🗺 **Маршрутизация:** «всё через VPN» / «РФ напрямую» / избирательный режим (пресеты YouTube, Telegram, Discord, OpenAI)
- 🌍 Гео на глобусе, флаги стран, проверки доступности сервисов, счётчики трафика
- 🧷 Трей, single-instance, стражи прокси/DNS (восстановление системных настроек после краха)

---

## 📦 Установка

1. Скачай `Sentor_1.3.0.zip` из [Releases](../../releases) и распакуй.
2. Запусти `Sentor.exe` — приложение запросит права администратора (UAC).
3. Требуется **WebView2 Runtime** — в Windows 11 есть изначально; на Windows 10
   ставится как «Microsoft Edge WebView2 Runtime». `WebView2Loader.dll`
   должен лежать рядом с exe (в архиве уже лежит).

> Всё остальное приложение вшивает в себя и распаковывает само в папку
> инструментов (`D:\NetTools`, fallback: `C:\NetTools` → `%ProgramData%\NetTools`)
> при установке через UI: ядра VPN, Zapret, TG-прокси, списки маршрутизации,
> флаги стран. Кнопка «Обновить» качает свежие версии с GitHub, если нужен
> релиз новее вшитого.

Закрытие окна прячет приложение в трей — реальный выход: **«Выход» в меню трея**.

---

## 🛠 Сборка из исходников

**Требования:** Windows 10/11 x64, Rust (stable), mingw64 ([w64devkit](https://github.com/skeeto/w64devkit)), Go ≥ 1.27.

```bash
# 1) основное приложение (Rust + Tauri 2)
cd src-tauri
cargo build --release
# → src-tauri/target/release/sentor.exe
#    рядом нужен WebView2Loader.dll (mingw-сборка Tauri грузит его из папки exe)

# 2) хелпер WARP (Go), вшивается в приложение через include_bytes!
cd warp-helper
go build -o SentorWarp.exe .
# → скопировать в src-tauri/assets/vpn/SentorWarp.exe перед сборкой пункта 1
```

Профиль release: `strip + lto + codegen-units=1`. Манифест exe — `requireAdministrator`.
Версия приложения задаётся в `src-tauri/Cargo.toml` и `src-tauri/tauri.conf.json`;
манифест exe берёт её из `CARGO_PKG_VERSION`.

При правке ключевых материалов happ/incy/v2raytun не забудь перегенерировать
`.enc` (они вшиваются в exe): положи исходники в `src-tauri/assets/happcrypt/`
и выполни `cargo run --bin encrypt-keymat`.

Вкладка «Sentor DNS» генерируется из макета: разметка, стили и оформление —
`design/dns/Sentor-DNS.html`, данные и действия — `frontend/dns/source/dns.js`.
Сгенерированные `frontend/dns/dns.html` и `dns.js` руками не правятся.

```bash
python3 scripts/build-dns-ui.py   # пересобрать вкладку из макета
node scripts/dns-ui-headless.mjs  # сценарий кликов в headless Edge (нужен Node 22+)
```

---

## ⌨️ Командная строка

```
Sentor.exe              основное окно
Sentor.exe --checker    окно «Проверка стратегий»
```

Служебные режимы (не вызывать руками): `--relay`, `--proxy-guard`, `--adsdns`.

---

## 📁 Структура проекта

<details>
<summary>Дерево каталогов</summary>

```
├── frontend/            # UI — единый index.html (вшивается в exe)
│   └── dns/             # вкладка «Sentor DNS»: dns.html + dns.js (генерируются), source/dns.js — исходник
├── src-tauri/           # бэкенд (Rust)
│   ├── src/             # сессии VPN/туннелей, DNS-резолвер (dns*.rs), подписки (subfetch.rs, subparse.rs),
│   │                     # импорт Happ/Incy (happcapture.rs, happbody.rs, happ_capture_addon.py, incyimport.rs),
│   │                     # страница блокировки DNS (dnsblock.rs)
│   │   └── bin/         # encrypt-keymat — шифрование keymat в *.enc
│   ├── assets/          # вшиваемые бинарники и ресурсы (see include_bytes!)
│   │   ├── vpn/         # sing-box, xray, wintun.dll, SentorWarp.exe
│   │   ├── cqstt/       # ядро CSQTT
│   │   ├── wdtt/        # ядро WDTT
│   │   ├── dns/         # страница блокировки DNS (block-page.html, block-waiting.html)
│   │   ├── happcrypt/   # keymat расшифровки клиентских ссылок (*.enc)
│   │   └── route/       # сжатые списки доменов DNS-фильтров (*.lst.gz), ads_pro.srs
│   └── build.rs         # манифест exe (requireAdministrator)
├── design/dns/          # макет вкладки «Sentor DNS» (Sentor-DNS.html)
├── scripts/             # build-dns-ui.py — вкладка из макета; dns-ui-* — сценарий кликов
├── warp-helper/         # SentorWarp.exe (Go, amneziawg-go 1.5)
└── release/             # готовая сборка (в git не входит)
```

</details>

---

## 🧩 Вшитые компоненты

| Компонент | Назначение | Источник | Лицензия |
|---|---|---|---|
| [sing-box](https://github.com/SagerNet/sing-box) | универсальное VPN-ядро | upstream | см. LICENSE в репозитории |
| [Xray-core](https://github.com/XTLS/Xray-core) | ядро Xray (VLESS/REALITY/XHTTP) | upstream | MPL-2.0 |
| [wintun](https://www.wintun.net/) | TUN-драйвер Windows | upstream | Wintun License |
| [zapret](https://github.com/bol-van/zapret) | обход DPI (winws + WinDivert) | upstream | см. репозиторий |
| WDTT core ([pwdtt-client](https://github.com/ildarmaga/pwdtt-client)) | туннель через TURN-звонки | upstream + обёртка | GPL-3.0 |
| csqtt-client | ядро CSQTT | закрытый бинарник поставщика | — |
| TG WS Proxy | прокси Telegram | закрытый бинарник | — |
| [warp-config-ru](https://github.com/AppsGanin/warp-config-ru) | параметры генерации WARP (маски I1, DNS) | заимствованы константы | MIT |
| [HaGeZi dns-blocklists](https://github.com/hagezi/dns-blocklists) | списки доменов DNS-фильтров: Multi NORMAL, Multi PRO, TIF, Gambling | upstream, отсортированы и сжаты | см. репозиторий |
| [Phishing Army](https://github.com/mitchellkrogza/Phishing-Database) | список фишинговых доменов | upstream, отсортирован и сжат | см. репозиторий |

---

## ⚠️ Дисклеймер

Проект создан для личного использования. Всё программное обеспечение
принадлежит его авторам; ответственности за использование несёт пользователь.

---

## 📄 Лицензия

[GNU GPL-3.0](LICENSE)
