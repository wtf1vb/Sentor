// Subscription fetching - port of Go subfetch.go (fetch_url_content flow).
//
// TLS fingerprints: the Go version uses bogdanfinn/tls-client with OkHttp-Android
// profiles. The Rust stack here is reqwest+rustls (no JA3 impersonation): the
// wreq/BoringSSL route needs cmake/clang, which are absent on this machine.
// For raw-text subscription hosts this makes no difference; revisit if a panel
// starts blocking by fingerprint.
//
// Заголовки — точный отпечаток настоящего Happ 2.17.1 (Windows, HTTP/1.1):
// User-Agent, X-App-Version, X-Device-Locale/Os/Model, X-Hwid, X-Ver-Os,
// Connection: Keep-Alive, Accept-Encoding: gzip, deflate, Accept-Language.
// Заголовка Accept нет. X-Hwid уходит только на хост исходного URL.
use std::cell::RefCell;
use std::collections::HashSet;
use std::io::Read;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use regex::Regex;
use sha2::{Digest, Sha256};
use windows_sys::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

use crate::logging::log_add;
use crate::models::VpnSettings;
use crate::vpnlinks::b64_decode;

const LAST_RESORT_UA: &str = "Mozilla/5.0 (Linux; Android 10) AppleWebKit/537.36";
// Версия Happ по умолчанию (совпадает с эталонным отпечатком).
const HAPP_VERSION: &str = "2.17.1";
const DEFAULT_LANGUAGE: &str = "ru-RU,en,*";
const BODY_LIMIT: usize = 8 << 20; // 8 МБ
const MAX_HTML: usize = 100000;

// SubFetchInfo — метаданные подписки из HTTP-заголовков панели:
// profile-title (название профиля), subscription-userinfo (трафик/срок),
// announce (объявление), profile-web-page-url (сайт) и support-url (поддержка).
#[derive(Debug, Default, Clone)]
pub struct SubFetchInfo {
    pub profile_title: String,
    pub userinfo: String,
    pub announce: String,
    pub announce_url: String,
    pub web_page_url: String,
    pub support_url: String,
}

impl SubFetchInfo {
    // Каждое поле заполняется первым непустым значением (в цепочке редиректов
    // заголовки не должны затираться пустыми промежуточными ответами).
    fn take(cur: &mut String, h: &reqwest::header::HeaderMap, key: &str) {
        if cur.is_empty() {
            if let Some(v) = h.get(key).and_then(|x| x.to_str().ok()) {
                *cur = v.trim().to_string();
            }
        }
    }

    pub fn set_from(&mut self, h: &reqwest::header::HeaderMap) {
        Self::take(&mut self.profile_title, h, "Profile-Title");
        Self::take(&mut self.userinfo, h, "Subscription-Userinfo");
        Self::take(&mut self.announce, h, "Announce");
        Self::take(&mut self.announce_url, h, "Announce-Url");
        Self::take(&mut self.web_page_url, h, "Profile-Web-Page-Url");
        Self::take(&mut self.support_url, h, "Support-Url");
    }
}

fn client() -> &'static reqwest::blocking::Client {
    static CLI: OnceLock<reqwest::blocking::Client> = OnceLock::new();
    CLI.get_or_init(|| {
        reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(35))
            // S1: авто-редиректы отключены — reqwest повторял запрос со ВСЕМИ
            // заголовками на кросс-хост 30x, и X-HWID/X-Device-Os утекали
            // стороннему домену. Редиректы следуем вручную (см. sub_fetch_get).
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client")
    })
}

// sanitize_net_err — S2: Display ошибки reqwest содержит полный URL запроса
// (с ?token=...&hwid=...), который оседал в логах и UI. Режем query/fragment.
fn sanitize_net_err(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"https?://[^\s"')]+"#).unwrap());
    re.replace_all(s, |c: &regex::Captures| {
        let u = c.get(0).map(|m| m.as_str()).unwrap_or_default();
        match url::Url::parse(u) {
            Ok(mut parsed) => {
                parsed.set_query(None);
                parsed.set_fragment(None);
                parsed.to_string()
            }
            Err(_) => u.to_string(),
        }
    })
    .to_string()
}

// ---------- отпечаток Happ ----------

// Spoof — настройки подмены отпечатка. Все поля необязательны: пустая
// строка означает «авто» (значение выводится из ОС и стабильных
// идентификаторов машины).
#[derive(Clone, Copy, Default)]
pub struct Spoof<'a> {
    pub ua: &'a str,
    pub hwid: &'a str,
    pub os: &'a str,
    pub os_version: &'a str,
    pub model: &'a str,
    pub locale: &'a str,
    pub language: &'a str,
}

impl<'a> Spoof<'a> {
    // Собирает отпечаток из настроек (пробелы по краям не значимы).
    pub fn from_settings(s: &'a VpnSettings) -> Self {
        Spoof {
            ua: s.spoof_ua.trim(),
            hwid: s.spoof_hwid.trim(),
            os: s.spoof_os.trim(),
            os_version: s.spoof_os_version.trim(),
            model: s.spoof_model.trim(),
            locale: s.spoof_locale.trim(),
            language: s.spoof_language.trim(),
        }
    }
}

// reg_value — чтение произвольного значения из реестра (kind + байты).
// Тот же приём, что в adsdns.rs/sysproxy.rs: размер узнаём первым вызовом.
fn reg_value(root: HKEY, subkey: &str, name: &str) -> Option<(u32, Vec<u8>)> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, KEY_QUERY_VALUE,
    };
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(root, wide(subkey).as_ptr(), 0, KEY_QUERY_VALUE, &mut key) != 0 {
            return None;
        }
        let mut kind = 0u32;
        let mut size: u32 = 0;
        let mut out = None;
        if RegQueryValueExW(key, wide(name).as_ptr(), std::ptr::null_mut(), &mut kind, std::ptr::null_mut(), &mut size) == 0
            && size > 0
        {
            let mut buf = vec![0u8; size as usize];
            if RegQueryValueExW(key, wide(name).as_ptr(), std::ptr::null_mut(), &mut kind, buf.as_mut_ptr().cast(), &mut size) == 0 {
                buf.truncate(size as usize);
                out = Some((kind, buf));
            }
        }
        RegCloseKey(key);
        out
    }
}

fn reg_string(root: HKEY, subkey: &str, name: &str) -> Option<String> {
    let (_, buf) = reg_value(root, subkey, name)?;
    let units: Vec<u16> = buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let len = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    let s = String::from_utf16_lossy(&units[..len]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn reg_dword(root: HKEY, subkey: &str, name: &str) -> Option<u32> {
    let (_, buf) = reg_value(root, subkey, name)?;
    (buf.len() >= 4).then(|| u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
}

// windows_version — «10_10.0.19045»: формат Happ (регион_мажор.минор.сборка).
// Сборку не хардкодим: она берётся из CurrentVersion реестра.
fn windows_version() -> &'static str {
    static V: OnceLock<String> = OnceLock::new();
    V.get_or_init(|| {
        const KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let current = || reg_string(HKEY_LOCAL_MACHINE, KEY, "CurrentVersion");
        let major = reg_dword(HKEY_LOCAL_MACHINE, KEY, "CurrentMajorVersionNumber")
            .or_else(|| current().and_then(|v| v.split('.').next().and_then(|x| x.parse::<u32>().ok())));
        let minor = reg_dword(HKEY_LOCAL_MACHINE, KEY, "CurrentMinorVersionNumber")
            .or_else(|| current().and_then(|v| v.split('.').nth(1).and_then(|x| x.parse::<u32>().ok())));
        let build = reg_string(HKEY_LOCAL_MACHINE, KEY, "CurrentBuildNumber").unwrap_or_else(|| "0".into());
        match major {
            Some(ma) => format!("{}_{}.{}.{}", ma, ma, minor.unwrap_or(0), build),
            None => "10_10.0".into(),
        }
    })
    .as_str()
}

fn host_name() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| {
        std::env::var("COMPUTERNAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "DESKTOP".into())
    })
    .as_str()
}

// machine_guid — сырой идентификатор машины. Наружу НЕ отдаётся: из него
// выводятся только хэши (UA-id и HWID).
fn machine_guid() -> &'static str {
    static G: OnceLock<String> = OnceLock::new();
    G.get_or_init(|| {
        reg_string(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", "MachineGuid")
            .unwrap_or_else(|| format!("{}_{}", host_name(), std::env::consts::ARCH))
    })
    .as_str()
}

// sha256-байты от «домен + machineGuid + имя ПК»: одинаковый вход даёт
// одинаковый отпечаток между запусками, а сырые идентификаторы не утекают.
fn machine_hash(domain: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(machine_guid().as_bytes());
    h.update(host_name().as_bytes());
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

// Стабильный числовой id для UA: 13–19 цифр, детерминированно из машины.
fn stable_numeric_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| {
        let d = machine_hash(b"happ-ua-id\0");
        let n = u64::from_be_bytes(d[..8].try_into().unwrap());
        (1_000_000_000_000u64 + n % 9_000_000_000_000_000_000u64).to_string()
    })
    .as_str()
}

// Стабильный HWID в форме UUID (версия 4, вариант RFC 4122), производный
// от MachineGuid: сам MachineGuid на сервер не уходит.
fn stable_hwid() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| {
        let d = machine_hash(b"happ-hwid\0");
        let mut b = [0u8; 16];
        b.copy_from_slice(&d[..16]);
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        uuid::Uuid::from_bytes(b).to_string()
    })
    .as_str()
}

// Регион из LocaleName («ru-RU» → «RU», «zh-Hans-CN» → «CN»).
fn region_from_locale(name: &str) -> String {
    let parts: Vec<&str> = name.split(['-', '_']).filter(|p| !p.is_empty()).collect();
    if let Some(r) = parts
        .iter()
        .rev()
        .find(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_alphabetic()))
    {
        return r.to_uppercase();
    }
    parts.first().map(|p| p.to_uppercase()).unwrap_or_default()
}

// Регион для X-Device-Locale, кэшируется: реестр читается один раз.
fn system_region() -> &'static str {
    static R: OnceLock<String> = OnceLock::new();
    R.get_or_init(|| {
        let name = reg_string(HKEY_CURRENT_USER, r"Control Panel\International", "LocaleName")
            .unwrap_or_default();
        let region = region_from_locale(&name);
        if region.is_empty() { "RU".into() } else { region }
    })
    .as_str()
}

fn resolved_ua(spoof: &Spoof) -> String {
    let t = spoof.ua.trim();
    if !t.is_empty() {
        return t.to_string();
    }
    format!("Happ/{}/Windows/{}", HAPP_VERSION, stable_numeric_id())
}

// Версия приложения из UA вида «Happ/<версия>/...»; иначе версия по умолчанию.
fn ua_app_version(ua: &str) -> String {
    let mut parts = ua.trim().split('/');
    if parts.next().unwrap_or("").eq_ignore_ascii_case("Happ") {
        if let Some(v) = parts.next() {
            let v = v.trim();
            if !v.is_empty() && v.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                return v.to_string();
            }
        }
    }
    HAPP_VERSION.to_string()
}

// Платформа/версия ОС/модель. Пустая или незнакомая ОС — Windows-авто.
fn resolved_platform(spoof: &Spoof) -> (String, String, String) {
    let os = spoof.os.trim();
    let low = os.to_lowercase();
    let win = || {
        let ver = if spoof.os_version.is_empty() {
            windows_version().to_string()
        } else {
            spoof.os_version.to_string()
        };
        let model = if spoof.model.is_empty() {
            format!("{}_{}", host_name(), std::env::consts::ARCH)
        } else {
            spoof.model.to_string()
        };
        ("Windows".to_string(), ver, model)
    };
    if low.starts_with("android") {
        let rest = os["android".len()..].trim();
        let ver = if !spoof.os_version.is_empty() {
            spoof.os_version.to_string()
        } else if !rest.is_empty() {
            rest.to_string()
        } else {
            "14".to_string()
        };
        let model = if spoof.model.is_empty() {
            "Android Device".to_string()
        } else {
            spoof.model.to_string()
        };
        ("Android".to_string(), ver, model)
    } else if low.starts_with("iphone") || low.starts_with("ipad") || low.starts_with("ios") {
        let model = if spoof.model.is_empty() {
            os.to_string()
        } else {
            spoof.model.to_string()
        };
        ("iOS".to_string(), spoof.os_version.to_string(), model)
    } else {
        // пусто (авто) или Windows/неизвестная ОС
        win()
    }
}

// happ_headers — заголовки запроса в точном порядке эталона Happ 2.17.1.
// Заголовка Accept нет намеренно.
fn happ_headers(spoof: &Spoof) -> Vec<(String, String)> {
    let ua = resolved_ua(spoof);
    let app_version = ua_app_version(&ua);
    let (platform, os_version, model) = resolved_platform(spoof);
    let hwid = if spoof.hwid.is_empty() {
        stable_hwid().to_string()
    } else {
        spoof.hwid.to_string()
    };
    let locale = if spoof.locale.is_empty() {
        system_region().to_string()
    } else {
        spoof.locale.to_string()
    };
    let language = if spoof.language.is_empty() {
        DEFAULT_LANGUAGE.to_string()
    } else {
        spoof.language.to_string()
    };
    vec![
        ("User-Agent".into(), ua),
        ("X-App-Version".into(), app_version),
        ("X-Device-Locale".into(), locale),
        ("X-Device-Os".into(), platform),
        ("X-Device-Model".into(), model),
        ("X-Hwid".into(), hwid),
        ("X-Ver-Os".into(), os_version),
        ("Connection".into(), "Keep-Alive".into()),
        ("Accept-Encoding".into(), "gzip, deflate".into()),
        ("Accept-Language".into(), language),
    ]
}

// Распаковка тела ответа: gzip по магии (и заголовку), deflate по заголовку
// или zlib-магии. Лимит распакованного тела — тот же BODY_LIMIT.
fn decode_http_body(body: Vec<u8>, content_encoding: &str) -> Result<Vec<u8>, String> {
    let enc = content_encoding.to_ascii_lowercase();
    if body.len() > 2 && body[0] == 0x1f && body[1] == 0x8b {
        return gunzip(&body);
    }
    let zlib_magic = body.len() >= 2
        && (body[0] & 0x0f) == 8
        && (u16::from(body[0]) << 8 | u16::from(body[1])) % 31 == 0;
    if enc.contains("deflate") {
        return inflate(&body);
    }
    // магия — только подсказка: если это не deflate, тело отдаём как есть
    if zlib_magic {
        if let Ok(plain) = inflate(&body) {
            return Ok(plain);
        }
    }
    if enc.contains("gzip") {
        return gunzip(&body);
    }
    Ok(body)
}

fn gunzip(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut plain = Vec::new();
    flate2::read::GzDecoder::new(body)
        .take(BODY_LIMIT as u64 + 1)
        .read_to_end(&mut plain)
        .map_err(|e| format!("gzip: {}", e))?;
    check_body_limit(plain)
}

fn inflate(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut plain = Vec::new();
    let z = flate2::read::ZlibDecoder::new(body);
    if z.take(BODY_LIMIT as u64 + 1).read_to_end(&mut plain).is_ok() {
        return check_body_limit(plain);
    }
    // часть серверов шлёт «deflate» без zlib-обёртки — пробуем сырой deflate
    plain.clear();
    flate2::read::DeflateDecoder::new(body)
        .take(BODY_LIMIT as u64 + 1)
        .read_to_end(&mut plain)
        .map_err(|e| format!("deflate: {}", e))?;
    check_body_limit(plain)
}

fn check_body_limit(plain: Vec<u8>) -> Result<Vec<u8>, String> {
    if plain.len() > BODY_LIMIT {
        return Err("распакованное тело подписки больше 8 МБ — загрузка прервана".into());
    }
    Ok(plain)
}

// subFetchGet — один GET с заголовками Happ, gzip/deflate распаковываем сами.
// deadline — общий бюджет загрузки подписки: проверяется перед КАЖДЫМ хопом
// (раньше 10 хопов × 30 с могли длиться до 300 с, игнорируя бюджет уровня выше).
pub fn sub_fetch_get(
    try_url: &str,
    spoof: &Spoof,
    orig_host: &str,
    info: Option<&RefCell<SubFetchInfo>>,
    deadline: Instant,
) -> Result<String, String> {
    // S1: редиректы 30x следуем вручную и пересобираем заголовки на КАЖДЫЙ
    // хоп: X-Hwid уходит только на хост исходного URL (meta/js-редиректы
    // обрабатываются уровнем выше и здесь не видны).
    let mut current = try_url.trim().to_string();
    let mut resp = None;
    for _hop in 0..10 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("истёк общий бюджет времени загрузки подписки".into());
        }
        let cli = client();
        let send_hwid = orig_host.is_empty()
            || url::Url::parse(&current)
                .ok()
                .map(|u| {
                    u.host_str()
                        .map(|h| h.eq_ignore_ascii_case(orig_host))
                        .unwrap_or(false)
                })
                .unwrap_or(false);
        let mut req = cli.request(reqwest::Method::GET, &current);
        for (name, value) in happ_headers(spoof) {
            // HWID не утекает стороннему домену при редиректе
            if name == "X-Hwid" && !send_hwid {
                continue;
            }
            req = req.header(name.as_str(), value.as_str());
        }
        // остаток бюджета меньше дефолтного таймаута клиента — режем таймаут
        // запроса, чтобы один хоп не вылезал за бюджет
        if rem < Duration::from_secs(35) {
            req = req.timeout(rem);
        }
        let r = req.send().map_err(|e| sanitize_net_err(&e.to_string()))?;
        let status = r.status().as_u16();
        if (300..400).contains(&status) {
            let loc = r
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(|v| v.trim().to_string())
                .unwrap_or_default();
            let next = absolutize_redirect(&loc, &current);
            if !next.is_empty() && next != current {
                // Редирект на клиентскую схему: HTTP-клиент по happ:// не ходит —
                // отдаём ссылку наружу специальной ошибкой, верхний уровень
                // развернёт её через vpn_resolve_link (как входную клиентскую).
                if is_client_link(&next) {
                    return Err(format!("CLIENT_LINK:{}", next));
                }
                if scheme_downgrade(&current, &next) {
                    return Err("редирект https→http заблокирован: токен подписки ушёл бы открытым текстом".into());
                }
                current = next;
                continue;
            }
            // 30x без Location / зацикленный — отдаём как есть (ошибка ниже)
        }
        resp = Some(r);
        break;
    }
    let resp = resp.ok_or_else(|| "нет ответа".to_string())?;
    if resp.status().as_u16() >= 400 {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    if let Some(cell) = info {
        cell.borrow_mut().set_from(resp.headers());
    }
    let encrypt_tag = resp
        .headers()
        .get("encrypt-tag")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string();
    let content_encoding = resp
        .headers()
        .get(reqwest::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    // лимит с запасом в 1 байт: переполнение — явная ошибка, а не тихая обрезка
    let mut body: Vec<u8> = Vec::new();
    resp.take(BODY_LIMIT as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| e.to_string())?;
    if body.len() > BODY_LIMIT {
        return Err("тело подписки больше 8 МБ — загрузка прервана".into());
    }
    // gzip/deflate: раньше бинарный мусор уходил дальше как «тело подписки»
    // и ломал парсинг с невнятной ошибкой
    let body = decode_http_body(body, &content_encoding)?;
    // Happ-шифрование тела подписки: AES-128-GCM, тег в заголовке Encrypt-Tag,
    // идентификатор ключа — параметр key=keyNN в ссылке подписки. Токен и тело
    // в текст ошибки не попадают.
    if !encrypt_tag.is_empty() {
        let key_url = if crate::happbody::key_id_from_url(&current).is_some() {
            current.as_str()
        } else {
            try_url
        };
        let key_id = crate::happbody::key_id_from_url(key_url)
            .ok_or_else(|| "зашифрованный ответ Happ: в ссылке нет параметра key".to_string())?;
        let text = String::from_utf8_lossy(&body);
        let plain = crate::happbody::decrypt_body(&text, &encrypt_tag, &key_id)?;
        return Ok(String::from_utf8_lossy(&plain).to_string());
    }
    Ok(String::from_utf8_lossy(&body).to_string())
}

// ---------- regex helpers ----------

fn re_meta_refresh() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        // Захват до кавычки; «;»-рез делается В КОДЕ после декода сущностей.
        // Резать по «;» в regex (как раньше) было нельзя: «;» внутри «&amp;»
        // обрезала сам URL («x=1&amp;b=2» → «x=1&amp»)
        Regex::new(r#"(?i)<meta\s+http-equiv=["']?refresh["']?[^>]*content=["']([^"']*url=([^"']+))"#).unwrap()
    })
}

fn re_js_redirects() -> &'static Vec<Regex> {
    static R: OnceLock<Vec<Regex>> = OnceLock::new();
    R.get_or_init(|| {
        vec![
            Regex::new(r#"(?i)window\.location\.href\s*=\s*['"]([^'"]+)['"]"#).unwrap(),
            Regex::new(r#"(?i)location\.href\s*=\s*['"]([^'"]+)['"]"#).unwrap(),
            Regex::new(r#"(?i)window\.location\.replace\(['"]([^'"]+)['"]"#).unwrap(),
            Regex::new(r#"(?i)window\.location\s*=\s*['"]([^'"]+)['"]"#).unwrap(),
            Regex::new(r#"(?i)location\s*=\s*['"]([^'"]+)['"]"#).unwrap(),
        ]
    })
}

fn re_data_redirect() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"(?i)data-redirect=["']([^"']+)["']"#).unwrap())
}

fn re_first_link() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"(?i)<a\s+[^>]*href=["']([^"']+)["']"#).unwrap())
}

fn re_const_raw() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"(?s)(?:const|var|let)\s+RAW\s*=\s*["']([^"']+)["']"#).unwrap())
}

fn re_data_block() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?:const|var|let)\s+DATA\s*=\s*").unwrap())
}

// extractRedirectFromHTML — meta refresh / window.location / data-redirect / первая ссылка
pub fn extract_redirect_from_html(page: &str) -> String {
    // URL из HTML может содержать сущности («&amp;» в query) — декодируем
    let get = |s: &str| html_escape::decode_html_entities(s).trim().to_string();
    if let Some(m) = re_meta_refresh().captures(page) {
        if let Some(g) = m.get(2) {
            // Сначала декод HTML-сущностей, ПОТОМ «;»-рез: content="0;url=/a;jwt=x"
            // → путь режется по «;» как раньше, а «;» внутри «&amp;» больше не
            // встречается (уже декодирована) и URL не рвёт
            let decoded = get(g.as_str());
            return match decoded.find(';') {
                Some(i) => decoded[..i].trim().to_string(),
                None => decoded,
            };
        }
    }
    for re in re_js_redirects() {
        if let Some(m) = re.captures(page) {
            if let Some(g) = m.get(1) {
                return get(g.as_str());
            }
        }
    }
    if let Some(m) = re_data_redirect().captures(page) {
        if let Some(g) = m.get(1) {
            return get(g.as_str());
        }
    }
    if let Some(m) = re_first_link().captures(page) {
        if let Some(g) = m.get(1) {
            let l = get(g.as_str());
            let low2 = l.to_lowercase();
            // первая попавшаяся ссылка может быть якорем/навигацией — это не редирект
            if !low2.starts_with('#')
                && !low2.starts_with("javascript:")
                && !low2.starts_with("mailto:")
                && !low2.starts_with("tel:")
            {
                return l;
            }
        }
    }
    String::new()
}

// extractDataBlock — const DATA = {...} из фронт-страниц подписок: links[] + subUrl
pub fn extract_data_block(html: &str) -> (Vec<String>, String) {
    let Some(loc) = re_data_block().find(html) else {
        return (Vec::new(), String::new());
    };
    let rest = &html[loc.end()..];
    let mut de = serde_json::Deserializer::from_str(rest).into_iter::<serde_json::Value>();
    let Some(Ok(serde_json::Value::Object(obj))) = de.next() else {
        return (Vec::new(), String::new());
    };
    let mut links = Vec::new();
    if let Some(serde_json::Value::Array(arr)) = obj.get("links") {
        for it in arr {
            if let serde_json::Value::String(s) = it {
                let t = s.trim();
                if !t.is_empty() {
                    links.push(t.to_string());
                }
            }
        }
    }
    let sub_url = obj
        .get("subUrl")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    (links, sub_url)
}

// is_client_link(s) — happ:// / incy:// / v2raytun://
pub fn is_client_link(s: &str) -> bool {
    let low = s.trim().to_lowercase();
    low.starts_with("happ://") || low.starts_with("incy://") || low.starts_with("v2raytun://")
}

// scheme_downgrade — переход https→http в цепочке редиректов. Подписочный URL
// почти всегда содержит токен (и к нему добавляется hwid в query): компрометиро-
// ванная панель или MITM могли 302-ом увести запрос на http, и секреты ушли бы
// открытым текстом. Такой переход блокируется.
fn scheme_downgrade(from: &str, to: &str) -> bool {
    let f = from.trim().to_lowercase();
    let t = to.trim().to_lowercase();
    f.starts_with("https://") && t.starts_with("http://")
}

// looks_like_subscription — «похоже на подписку»: есть ссылка(-и), либо тело
// декодируется из base64 в текст со ссылками/переводами строк. Порог len>50
// отбрасывал валидные подписки из одного узла (<50 байт).
fn looks_like_subscription(text: &str) -> bool {
    let t = text.trim();
    if t.is_empty() {
        return false;
    }
    if t.to_lowercase().contains("://") {
        return true;
    }
    if let Ok(dec) = crate::vpnlinks::b64_decode(t) {
        let d = dec.trim();
        if d.contains("://") || d.contains('\n') {
            return true;
        }
    }
    false
}

// looksLikeHTML — HTML-страница по совокупности тегов
pub fn looks_like_html(low: &str) -> bool {
    low.contains("<html")
        || low.contains("<!doctype")
        || low.contains("<meta")
        || low.contains("<body")
}

// absolutizeRedirect — относительный редирект от базового URL (RFC 3986)
pub fn absolutize_redirect(redir: &str, base: &str) -> String {
    let low = redir.to_lowercase();
    if low.starts_with("http://") || low.starts_with("https://") || is_client_link(redir) {
        return redir.to_string();
    }
    url::Url::parse(base)
        .ok()
        .and_then(|b| b.join(redir).ok())
        .map(|u| u.to_string())
        .unwrap_or_else(|| redir.to_string())
}

// resolveDataLinks разворачивает клиентские ссылки и URL из DATA-блока
// HTML-обёртки: иначе такие ссылки молча терялись при парсинге подписки.
// base_url — страница, с которой взят блок: переход https→http блокируется.
pub fn resolve_data_links(
    links: &[String],
    spoof: &Spoof,
    depth: i32,
    deadline: Instant,
    base_url: &str,
) -> Vec<String> {
    let mut out = Vec::with_capacity(links.len());
    for l in links {
        let l = l.trim();
        if l.is_empty() {
            continue;
        }
        let mut l = l.to_string();
        if is_client_link(&l) {
            match crate::happcrypt::vpn_resolve_link(&l, 0) {
                Err(e) => {
                    log_add("decrypt", &format!("клиентская ссылка из DATA не расшифровалась: {}", e));
                    continue;
                }
                Ok((inner_url, body, _)) => {
                    let b = body.trim();
                    if !b.is_empty() {
                        out.push(b.to_string());
                        continue;
                    }
                    let inner = inner_url.trim();
                    if inner.is_empty() {
                        continue;
                    }
                    l = inner.to_string();
                }
            }
        }
        let low = l.to_lowercase();
        if low.starts_with("http://") || low.starts_with("https://") {
            if scheme_downgrade(base_url, &l) {
                log_add("decrypt", "ссылка из DATA https→http заблокирована (токен ушёл бы открытым текстом)");
                continue;
            }
            match sub_fetch_content(&l, spoof, depth + 1, Some(deadline)) {
                Err(e) => {
                    log_add("decrypt", &format!("ссылка из DATA не загрузилась: {}", e));
                    continue;
                }
                Ok(b) => {
                    let b = b.trim();
                    if !b.is_empty() {
                        out.push(b.to_string());
                    }
                }
            }
            continue;
        }
        out.push(l);
    }
    out
}

// subFetchContent — полный флоу fetch_url_content из бота.
pub fn sub_fetch_content(
    raw_url: &str,
    spoof: &Spoof,
    depth: i32,
    budget: Option<Instant>,
) -> Result<String, String> {
    sub_fetch_content_info(raw_url, spoof, depth, None, budget)
}

// subFetchContentInfo — ядро subFetchContent + захват метаданных подписки.
pub fn sub_fetch_content_info(
    raw_url: &str,
    spoof: &Spoof,
    depth: i32,
    info: Option<&RefCell<SubFetchInfo>>,
    budget: Option<Instant>,
) -> Result<String, String> {
    let deadline = budget.unwrap_or_else(|| Instant::now() + Duration::from_secs(90));
    if Instant::now() > deadline {
        return Err("истёк общий бюджет времени загрузки подписки (90 с)".into());
    }
    if depth > 3 {
        return Err("слишком глубокая вложенность редиректов".into());
    }
    // Клиентские схемы могут встретиться не только во входной ссылке,
    // но и в HTML-редиректе: сначала разворачиваем их.
    if is_client_link(raw_url) {
        let (inner_url, body, _) = crate::happcrypt::vpn_resolve_link(raw_url, 0)
            .map_err(|e| format!("клиентская ссылка не расшифровалась: {}", e))?;
        let b = body.trim();
        if !b.is_empty() {
            return Ok(b.to_string());
        }
        let inner = inner_url.trim();
        if inner.is_empty() {
            return Err("клиентская ссылка не содержит подписки".into());
        }
        if inner.eq_ignore_ascii_case(raw_url.trim()) {
            return Err("циклическая клиентская ссылка".into());
        }
        return sub_fetch_content_info(inner, spoof, depth + 1, info, Some(deadline));
    }
    // ОДИН отпечаток на всю загрузку — настоящий клиент не меняет UA.
    let u = url::Url::parse(raw_url).map_err(|e| e.to_string())?;
    let orig_host = u.host_str().unwrap_or("").to_string();
    let mut url_with_hwid = raw_url.to_string();
    // В query hwid добавляем только если он задан явно: авто-сгенерированный
    // HWID уходит заголовком X-Hwid, но не меняет URL подписки.
    let hwid = spoof.hwid;
    if !hwid.is_empty() {
        // через Query().Set: раньше hwid= дописывался в хвост строки и уезжал
        // ПОСЛЕ #fragment (сервер его не видел) или удваивал «?». Дублирующийся
        // параметр не добавляем: некоторые панели берут первое вхождение.
        let mut u2 = u.clone();
        if !u2.query_pairs().any(|(k, _)| k == "hwid") {
            u2.query_pairs_mut().append_pair("hwid", hwid);
        }
        url_with_hwid = u2.to_string();
    }

    // ОДИН UA на всю загрузку: обычный отпечаток или последний заход Mozilla.
    let chosen_ua = resolved_ua(spoof);

    #[derive(Clone)]
    struct Attempt<'a> {
        u: String,
        spoof: Spoof<'a>,
    }
    let mut attempts = vec![
        Attempt { u: raw_url.to_string(), spoof: Spoof { ua: &chosen_ua, ..*spoof } },
        Attempt { u: url_with_hwid.clone(), spoof: Spoof { ua: &chosen_ua, ..*spoof } },
    ];
    let mut tried: HashSet<String> = HashSet::new();
    let mut fallback_used = false;

    let mut content = String::new();
    let mut content_base = raw_url.to_string();
    while content.is_empty() {
        if attempts.is_empty() {
            if !fallback_used && deadline.duration_since(Instant::now()) > Duration::from_secs(1) {
                // Mozilla — отдельный последний заход для «тупых» серверов
                fallback_used = true;
                attempts = vec![
                    Attempt { u: raw_url.to_string(), spoof: Spoof { ua: LAST_RESORT_UA, ..*spoof } },
                    Attempt { u: url_with_hwid.clone(), spoof: Spoof { ua: LAST_RESORT_UA, ..*spoof } },
                ];
            } else {
                break;
            }
        }
        let at = attempts.remove(0);
        let key = format!("{}\u{0}{}", at.u, at.spoof.ua);
        if !tried.insert(key) {
            continue;
        }
        if deadline.duration_since(Instant::now()) < Duration::from_secs(1) {
            break;
        }
        // настоящий клиент не стреляет запросами вплотную — микро-пауза
        let pause_ms = 200 + fastrand::u64(0..600);
        std::thread::sleep(Duration::from_millis(pause_ms));
        // Клиентская ссылка, пришедшая через HTML-редирект или DATA-блок:
        // разворачиваем как входную.
        if is_client_link(&at.u) {
            if let Ok((inner, body, _)) = crate::happcrypt::vpn_resolve_link(&at.u, 0) {
                let b = body.trim();
                if !b.is_empty() {
                    content = b.to_string();
                    content_base = at.u.clone();
                    break;
                }
                let inner = inner.trim();
                if !inner.is_empty() {
                    attempts.insert(0, Attempt { u: inner.to_string(), spoof: at.spoof });
                }
                continue;
            }
            // не расшифровалась — попробуем как обычный URL (упадёт с понятной ошибкой)
        }
        let text = sub_fetch_get(&at.u, &at.spoof, &orig_host, info, deadline);
        let text = match text {
            Err(e) => {
                // 30x-редирект на клиентскую схему: разворачиваем как входную
                // (раньше попытка просто терялась — http-клиент по happ:// не ходит)
                if let Some(link) = e.strip_prefix("CLIENT_LINK:") {
                    if let Ok((inner, body, _)) = crate::happcrypt::vpn_resolve_link(link, 0) {
                        let b = body.trim();
                        if !b.is_empty() {
                            content = b.to_string();
                            content_base = link.to_string();
                            break;
                        }
                        let inner = inner.trim();
                        if !inner.is_empty() {
                            attempts.insert(0, Attempt { u: inner.to_string(), spoof: at.spoof });
                            continue;
                        }
                        continue;
                    }
                }
                let cut = at.spoof.ua.chars().take(20).collect::<String>();
                log_add("decrypt", &format!("загрузка не удалась ({}): {}", cut, e));
                continue;
            }
            Ok(t) => t,
        };
        let text = text.trim().to_string();
        let low = text.to_lowercase();
        // HTML-страница: с редиректом — идём по ссылке с тем же UA;
        // без редиректа — сохраняем как контент, RAW/DATA разберём после цикла.
        if looks_like_html(&low) && text.len() < MAX_HTML {
            let redir = extract_redirect_from_html(&text);
            if !redir.is_empty() {
                let abs = absolutize_redirect(&redir, &at.u);
                if scheme_downgrade(&at.u, &abs) {
                    log_add("decrypt", "HTML-редирект https→http заблокирован (токен ушёл бы открытым текстом)");
                    continue;
                }
                attempts.insert(0, Attempt { u: abs, spoof: at.spoof });
                continue;
            }
            content = text;
            content_base = at.u.clone();
            break;
        }
        if text.len() > 50 || looks_like_subscription(&text) {
            content = text;
            content_base = at.u.clone();
        }
    }
    if content.is_empty() {
        return Err("не удалось загрузить подписку ни с одного маршрута".into());
    }

    let low = content.to_lowercase();
    if looks_like_html(&low) {
        // HTML-обёртка: RAW-переменная → DATA → редирект-ссылка
        if let Some(m) = re_const_raw().captures(&content) {
            if let Some(g) = m.get(1) {
                let extracted = g.as_str().trim().to_string();
                let el = extracted.to_lowercase();
                if is_client_link(&extracted) {
                    let (inner_url, body, _) = crate::happcrypt::vpn_resolve_link(&extracted, 0)
                        .map_err(|e| format!("клиентская ссылка из HTML не расшифровалась: {}", e))?;
                    let b = body.trim();
                    if !b.is_empty() {
                        return Ok(b.to_string());
                    }
                    if !inner_url.is_empty() {
                        return sub_fetch_content_info(
                            inner_url.trim(),
                            spoof,
                            depth + 1,
                            info,
                            Some(deadline),
                        );
                    }
                    return Err("клиентская ссылка из HTML не содержит подписки".into());
                }
                if el.starts_with("http://") || el.starts_with("https://") {
                    if scheme_downgrade(&content_base, &extracted) {
                        return Err("RAW-редирект https→http заблокирован (токен ушёл бы открытым текстом)".into());
                    }
                    return sub_fetch_content_info(
                        &extracted,
                        spoof,
                        depth + 1,
                        info,
                        Some(deadline),
                    );
                }
                return Ok(extracted);
            }
        }
        let (links, sub_url) = extract_data_block(&content);
        if !links.is_empty() {
            let resolved = resolve_data_links(&links, spoof, depth, deadline, &content_base);
            if resolved.is_empty() {
                return Err("DATA-блок не содержит распознанных ссылок".into());
            }
            return Ok(resolved.join("\n"));
        } else if !sub_url.is_empty() {
            let abs = absolutize_redirect(&sub_url, &content_base);
            if scheme_downgrade(&content_base, &abs) {
                return Err("DATA subUrl https→http заблокирован (токен ушёл бы открытым текстом)".into());
            }
            return sub_fetch_content_info(
                &abs,
                spoof,
                depth + 1,
                info,
                Some(deadline),
            );
        }
        if content.len() < MAX_HTML {
            let redir = extract_redirect_from_html(&content);
            if !redir.is_empty() {
                return sub_fetch_content_info(
                    &absolutize_redirect(&redir, &content_base),
                    spoof,
                    depth + 1,
                    info,
                    Some(deadline),
                );
            }
        }
        return Err("HTML-ответ не содержит подписки (RAW/DATA/редирект не найдены)".into());
    }

    // Тело подписки может само быть клиентской ссылкой — разворачиваем её так же.
    if is_client_link(&content) {
        return sub_fetch_content_info(
            content.trim(),
            spoof,
            depth + 1,
            info,
            Some(deadline),
        );
    }
    // base64-тело: внутри может быть URL подписки — идём по нему
    if !content.contains("://") && content.len() > 50 {
        if let Ok(dec) = b64_decode(content.trim()) {
            let dec = dec.trim().to_string();
            let dl = dec.to_lowercase();
            if dl.starts_with("http://") || dl.starts_with("https://") || is_client_link(&dec) {
                if scheme_downgrade(&content_base, &dec) {
                    return Err("URL из base64-тела https→http заблокирован (токен ушёл бы открытым текстом)".into());
                }
                return sub_fetch_content_info(&dec, spoof, depth + 1, info, Some(deadline));
            }
            if !dl.is_empty() && (dec.contains("://") || dec.contains('\n')) {
                return Ok(dec);
            }
        }
    }
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use std::io::{BufRead, BufReader, Write};

    #[test]
    fn meta_refresh_redirect() {
        let page = r#"<html><head><meta http-equiv="refresh" content="0; url=https://panel.example/get_sub.php?x=1&amp;b=2"></head></html>"#;
        assert_eq!(extract_redirect_from_html(page), "https://panel.example/get_sub.php?x=1&b=2");
    }

    #[test]
    fn js_redirect() {
        let page = "<script>window.location.href='https://x.example/sub';</script>";
        assert_eq!(extract_redirect_from_html(page), "https://x.example/sub");
    }

    #[test]
    fn first_link_skips_anchors() {
        // Go проверяет только ПЕРВУЮ ссылку: javascript-якорь = «редиректа нет»
        let page = r#"<a href="javascript:void(0)">x</a><a href="/real/sub">sub</a>"#;
        assert_eq!(extract_redirect_from_html(page), "");
        let page2 = r#"<a href="/real/sub">sub</a>"#;
        assert_eq!(extract_redirect_from_html(page2), "/real/sub");
    }

    #[test]
    fn absolutize_cases() {
        assert_eq!(
            absolutize_redirect("/get_sub.php", "https://panel.example/panel/user"),
            "https://panel.example/get_sub.php"
        );
        assert_eq!(
            absolutize_redirect("get_sub.php", "https://panel.example/panel/user"),
            "https://panel.example/panel/get_sub.php"
        );
        assert_eq!(
            absolutize_redirect("//mirror.example/sub", "https://panel.example/panel"),
            "https://mirror.example/sub"
        );
        assert_eq!(
            absolutize_redirect("happ://crypt-xxx", "https://panel.example"),
            "happ://crypt-xxx"
        );
    }

    #[test]
    fn data_block_parsing() {
        let page = r#"<html><script>const DATA = {"links":["ss://AAA@1.2.3.4:1#x","  ","vless://u@h:443#y"],"subUrl":"/sub.php"};</script></html>"#;
        let (links, sub) = extract_data_block(page);
        assert_eq!(links.len(), 2);
        assert_eq!(links[0], "ss://AAA@1.2.3.4:1#x");
        assert_eq!(sub, "/sub.php");
    }

    #[test]
    fn const_raw_extraction() {
        let page = r#"<script>var RAW = "vless://u@h:443#raw";</script>"#;
        let m = re_const_raw().captures(page).unwrap();
        assert_eq!(m.get(1).unwrap().as_str(), "vless://u@h:443#raw");
    }

    #[test]
    fn html_detection() {
        assert!(looks_like_html("<!doctype html><body>"));
        assert!(looks_like_html("<meta charset=utf-8>"));
        assert!(!looks_like_html("vless://u@h:443#x"));
        assert!(!looks_like_html(&format!("ss://{}", "A".repeat(200))));
    }

    #[test]
    fn info_headers_first_non_empty() {
        let mut h = reqwest::header::HeaderMap::new();
        h.insert("Profile-Title", "main title".parse().unwrap());
        let mut info = SubFetchInfo {
            profile_title: String::new(),
            userinfo: "upload=1".into(),
            ..Default::default()
        };
        info.set_from(&h);
        assert_eq!(info.profile_title, "main title");
        // непустое значение не затирается промежуточным ответом
        h.clear();
        h.insert("Profile-Title", "second".parse().unwrap());
        info.set_from(&h);
        assert_eq!(info.profile_title, "main title");
        assert_eq!(info.userinfo, "upload=1");
    }

    // Полный флоу на локальном сервере: /a → meta-refresh на /b → /b отдаёт
    // base64-тело подписки.
    #[test]
    fn full_flow_meta_redirect_and_base64() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);
        // тело >50 символов: фильтр len>50 (как в Go) отсекает короткие ответы
        let expected = "vless://u@5.5.5.5:443#final-0123456789-0123456789-0123456789";
        let body_b64 = base64::engine::general_purpose::STANDARD.encode(expected.as_bytes());
        let base_for_server = base.clone();
        let server = std::thread::spawn(move || {
            let base = base_for_server;
            for _ in 0..2 {
                let (sock, _) = listener.accept().unwrap();
                let mut w = std::io::BufWriter::new(&sock);
                let peek = {
                    let mut r = BufReader::new(&sock);
                    let mut first = String::new();
                    let _ = r.read_line(&mut first);
                    // дочитываем заголовки
                    loop {
                        let mut line = String::new();
                        let _ = r.read_line(&mut line);
                        if line == "\r\n" || line.is_empty() {
                            break;
                        }
                    }
                    first
                };
                if peek.contains("GET /a") {
                    let page = format!(
                        "<html><head><meta http-equiv=\"refresh\" content=\"0; url={}/b\"></head></html>",
                        base
                    );
                    let _ = write!(w, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", page.len(), page);
                } else {
                    let _ = write!(w, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body_b64.len(), body_b64);
                }
                let _ = w.flush();
            }
        });
        let got = sub_fetch_content(&format!("{}/a", base), &Spoof::default(), 0, None).unwrap();
        assert_eq!(got, expected);
        server.join().unwrap();
    }

    // Зашифрованное тело Happ (AES-128-GCM, заголовок Encrypt-Tag, ключ по ?key=key02)
    // расшифровывается до разбора подписки.
    #[test]
    fn encrypted_happ_body_is_decrypted() {
        use aead::{Aead, KeyInit};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expected = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example:443#A";
        let key = crate::happbody::key_for_id("key02").unwrap();
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(key.as_slice()).unwrap();
        let mut out = cipher
            .encrypt(aead::generic_array::GenericArray::from_slice(b"kkkkkkkkkkkk"), expected.as_bytes())
            .unwrap();
        let tag = out.split_off(out.len() - 16);
        let body_b64 = base64::engine::general_purpose::STANDARD.encode(out);
        let tag_b64 = base64::engine::general_purpose::STANDARD.encode(tag);
        let server = std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let mut w = std::io::BufWriter::new(&sock);
            {
                let mut r = BufReader::new(&sock);
                let mut line = String::new();
                loop {
                    line.clear();
                    let _ = r.read_line(&mut line);
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
            }
            let _ = write!(
                w,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nEncrypt-Tag: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                tag_b64,
                body_b64.len(),
                body_b64
            );
            let _ = w.flush();
        });
        let url = format!("http://{}/sub/secret?key=key02", addr);
        let got = sub_fetch_content(&url, &Spoof::default(), 0, None).unwrap();
        assert_eq!(got, expected);
        server.join().unwrap();
    }

    // Gzip-тело распаковывается: сервер отдаёт gzip-сжатую подписку.
    #[test]
    fn gzip_body() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let plain = "vless://u@6.6.6.6:443#gzip-test-0123456789-0123456789-0123456789";
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(plain.as_bytes()).unwrap();
        let gz = enc.finish().unwrap();
        let gz_len = gz.len();
        let server = std::thread::spawn(move || {
            for _ in 0..1 {
                let (mut sock, _) = listener.accept().unwrap();
                {
                    let mut r = BufReader::new(&sock);
                    loop {
                        let mut line = String::new();
                        let _ = r.read_line(&mut line);
                        if line == "\r\n" || line.is_empty() {
                            break;
                        }
                    }
                }
                let _ = write!(
                    sock,
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    gz_len
                );
                let _ = sock.write_all(&gz);
            }
        });
        let got = sub_fetch_content(&format!("http://{}/gz", addr), &Spoof::default(), 0, None).unwrap();
        assert_eq!(got, plain);
        server.join().unwrap();
    }

    fn hdr<'a>(h: &'a [(String, String)], name: &str) -> &'a str {
        h.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).unwrap_or("")
    }

    // Порядок и состав заголовков ровно как у Happ 2.17.1; Accept отсутствует.
    #[test]
    fn happ_headers_order_and_values() {
        let s = Spoof {
            ua: "Happ/2.17.1/Windows/1234567890123",
            hwid: "11111111-2222-4333-8444-555555555555",
            os: "Windows",
            os_version: "10_10.0.19045",
            model: "PC_x86_64",
            locale: "RU",
            language: "ru-RU,en,*",
        };
        let h = happ_headers(&s);
        let names: Vec<&str> = h.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            [
                "User-Agent",
                "X-App-Version",
                "X-Device-Locale",
                "X-Device-Os",
                "X-Device-Model",
                "X-Hwid",
                "X-Ver-Os",
                "Connection",
                "Accept-Encoding",
                "Accept-Language",
            ]
        );
        assert!(!names.contains(&"Accept"));
        assert_eq!(hdr(&h, "User-Agent"), "Happ/2.17.1/Windows/1234567890123");
        assert_eq!(hdr(&h, "X-App-Version"), "2.17.1");
        assert_eq!(hdr(&h, "X-Device-Locale"), "RU");
        assert_eq!(hdr(&h, "X-Device-Os"), "Windows");
        assert_eq!(hdr(&h, "X-Device-Model"), "PC_x86_64");
        assert_eq!(hdr(&h, "X-Hwid"), "11111111-2222-4333-8444-555555555555");
        assert_eq!(hdr(&h, "X-Ver-Os"), "10_10.0.19045");
        assert_eq!(hdr(&h, "Connection"), "Keep-Alive");
        assert_eq!(hdr(&h, "Accept-Encoding"), "gzip, deflate");
        assert_eq!(hdr(&h, "Accept-Language"), "ru-RU,en,*");
    }

    #[test]
    fn happ_headers_android() {
        let s = Spoof {
            os: "Android 14",
            model: "",
            ..Default::default()
        };
        let h = happ_headers(&s);
        assert_eq!(hdr(&h, "X-Device-Os"), "Android");
        assert_eq!(hdr(&h, "X-Ver-Os"), "14");
        assert_eq!(hdr(&h, "X-Device-Model"), "Android Device");
    }

    // Пустые значения = авто: UA нужного формата, Windows-платформа,
    // модель <COMPUTERNAME>_<arch>, сгенерированный HWID.
    #[test]
    fn happ_headers_auto() {
        let h = happ_headers(&Spoof::default());
        let ua = hdr(&h, "User-Agent");
        assert!(ua.starts_with("Happ/2.17.1/Windows/"), "ua = {}", ua);
        let id = ua.rsplit('/').next().unwrap();
        assert!(id.chars().all(|c| c.is_ascii_digit()), "id = {}", id);
        assert!((12..=19).contains(&id.len()), "id len = {}", id.len());
        assert_eq!(hdr(&h, "X-App-Version"), "2.17.1");
        assert_eq!(hdr(&h, "X-Device-Os"), "Windows");
        // X-Ver-Os: «мажор_мажор.минор.сборка» из реестра
        let ver = hdr(&h, "X-Ver-Os");
        assert!(ver.contains('_') && ver.contains('.'), "ver = {}", ver);
        assert!(hdr(&h, "X-Device-Model").ends_with(&format!("_{}", std::env::consts::ARCH)));
        assert_eq!(hdr(&h, "Accept-Language"), "ru-RU,en,*");
        assert_eq!(hdr(&h, "Connection"), "Keep-Alive");
        assert!(!hdr(&h, "X-Hwid").is_empty());
        assert_eq!(hdr(&h, "X-Device-Locale").len(), 2);
    }

    #[test]
    fn ua_version_parsing() {
        assert_eq!(ua_app_version("Happ/2.17.1/Windows/123"), "2.17.1");
        assert_eq!(ua_app_version("happ/3.0/Android/x"), "3.0");
        assert_eq!(ua_app_version("Mozilla/5.0 (Windows NT 10.0)"), "2.17.1");
        assert_eq!(ua_app_version("Happ//x"), "2.17.1");
        assert_eq!(ua_app_version(""), "2.17.1");
    }

    // deflate (zlib) и сырой deflate распаковываются, в том числе без
    // корректного Content-Encoding (по магии).
    #[test]
    fn deflate_body() {
        use flate2::write::{DeflateEncoder, ZlibEncoder};
        use flate2::Compression;
        let plain = b"vless://u@7.7.7.7:443#deflate-0123456789-0123456789";

        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(plain).unwrap();
        let zlib = z.finish().unwrap();
        assert_eq!(decode_http_body(zlib.clone(), "deflate").unwrap(), plain);
        // Content-Encoding потерян — zlib определяется по магии
        assert_eq!(decode_http_body(zlib, "").unwrap(), plain);

        let mut d = DeflateEncoder::new(Vec::new(), Compression::default());
        d.write_all(plain).unwrap();
        let raw = d.finish().unwrap();
        assert_eq!(decode_http_body(raw, "deflate").unwrap(), plain);

        // обычный текст без магии не трогаем
        let text = b"<html>not compressed</html>".to_vec();
        assert_eq!(decode_http_body(text.clone(), "").unwrap(), text);
    }

    #[test]
    fn locale_region() {
        assert_eq!(region_from_locale("ru-RU"), "RU");
        assert_eq!(region_from_locale("en-US"), "US");
        assert_eq!(region_from_locale("zh-Hans-CN"), "CN");
        assert_eq!(region_from_locale("de"), "DE");
        assert_eq!(region_from_locale(""), "");
    }
}
