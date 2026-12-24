//! Своя страница вместо ошибки блокировки: 403, причина и кнопки «Разрешить» /
//! «Проигнорировать». Шаблон один на двух потребителей: перехватчик HTTPS
//! (аддон mitmdump только показывает то, что рисует основной процесс) и
//! слушатель порта 80 в резолвере (http://).
//!
//! «Разрешить» принимается только с одноразовым ключом, выданным вместе со
//! страницей, и только в POST с нестандартным заголовком: чужой сайт не может
//! ни прочитать ключ, ни разрешить себя сам.

use crate::dnsconfig as cfg;
use crate::dnsengine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub const STATUS: u16 = 403;
/// Куда страница отправляет «Разрешить»; тот же путь знает аддон перехватчика
pub const ALLOW_PATH: &str = "/__sentor_dns/allow";
/// «Разрешить один раз»: тот же обмен, но пропуск живёт только в памяти
pub const ALLOW_ONCE_PATH: &str = "/__sentor_dns/pass";
/// Сколько действует «Разрешить один раз».
/// Это отдельный механизм от временного правила RULE_TEMP (TEMP_RULE_MS в
/// dnsconfig, 10 минут): здесь ничего не пишется на диск, пропуск живёт в
/// памяти резолвера 2 минуты и исчезает при его перезапуске.
pub const PASS_MS: u64 = 120_000;
/// Заголовок с одноразовым ключом: нестандартный, поэтому из чужой страницы такой запрос не отправить
pub const TOKEN_HEADER: &str = "x-sentor-token";
// Сколько живёт выданный ключ страницы
const TOKEN_TTL: Duration = Duration::from_secs(15 * 60);
// Сколько после разрешения помним, что домен недавно был на странице блокировки:
// браузер может ещё держать старый ответ DNS (TTL блокирующего ответа 5 с).
// Дольше держать нельзя: страница ожидания перезагружает себя каждые 2 с,
// и пока домен «недавний», сайт не открывается вовсе
const RECENT: Duration = Duration::from_secs(12);
// Больше, чем 64: страницы открывают пачками (вкладки, фоновые запросы), и
// вытеснение действующего ключа ломало кнопку «Разрешить» на живой странице
const TOKEN_LIMIT: usize = 256;
const URL_LIMIT: usize = 2048;
const TEMPLATE: &str = include_str!("../assets/dns/block-page.html");
const WAITING: &str = include_str!("../assets/dns/block-waiting.html");

// Заголовки страницы: ничего внешнего, не рисуется во фрейме, не кэшируется
const PAGE_HEADERS: [(&str, &str); 4] = [
    ("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
];

/// Слушатель порта 80 поднят: браузеру, получившему блок, можно показать страницу
pub static PAGE: AtomicBool = AtomicBool::new(false);
// ключ → (домен, до какого момента действует, использован)
static TOKENS: Mutex<Option<HashMap<String, (String, Instant, bool)>>> = Mutex::new(None);

type TokenMap = HashMap<String, (String, Instant, bool)>;

fn tokens() -> MutexGuard<'static, Option<TokenMap>> {
    TOKENS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Выдать ключ для страницы домена
pub fn issue(domain: &str) -> String {
    let mut guard = tokens();
    let now = Instant::now();
    let map = guard.get_or_insert_with(HashMap::new);
    map.retain(|_, (_, until, _)| *until > now);
    if map.len() >= TOKEN_LIMIT {
        // старейший уступает место: страниц больше, чем их читают
        if let Some(oldest) = map.iter().min_by_key(|(_, (_, until, _))| *until).map(|(key, _)| key.clone()) {
            map.remove(&oldest);
        }
    }
    let token = uuid::Uuid::new_v4().simple().to_string();
    map.insert(token.clone(), (domain.to_string(), now + TOKEN_TTL, false));
    token
}

fn live(map: &TokenMap, token: &str, host: &str) -> bool {
    map.get(token).is_some_and(|(domain, until, used)| !*used && *until > Instant::now() && domain == host)
}

/// Ключ из запроса «Разрешить» действителен: не истёк, не использован и выдан этому же домену
pub fn valid(token: &str, host: &str) -> bool {
    tokens().as_ref().is_some_and(|map| live(map, token, host))
}

/// Погасить ключ: повторно тот же «Разрешить» не пройдёт. Домен остаётся
/// «недавним» ещё RECENT — страница «уже разрешён» показывается, пока кэш
/// браузера устарел
pub fn spend(token: &str) {
    if let Some(map) = tokens().as_mut() {
        if let Some((_, until, used)) = map.get_mut(token) {
            *used = true;
            // Короткое окно «недавнего» вместо срока жизни ключа: иначе страница
            // ожидания крутилась бы 15 минут
            *until = Instant::now() + RECENT;
        }
    }
}

// Проверка и изъятие ключа ОДНОЙ операцией под одним замком: иначе два
// одновременных «Разрешить» оба проходили valid() до первого spend().
// Возвращаем конкретную причину: страница покажет её пользователю вместо
// общего «ключ истёк» на любой случай.
fn redeem(token: &str, host: &str) -> Result<(), &'static str> {
    let mut guard = tokens();
    let Some(map) = guard.as_mut() else { return Err("ключ не выдан") };
    let Some((domain, until, used)) = map.get_mut(token) else { return Err("ключ не найден") };
    if domain.as_str() != host {
        return Err("ключ выдан другому домену");
    }
    if *used {
        return Err("ключ уже использован");
    }
    if *until <= Instant::now() {
        return Err("ключ истёк");
    }
    *used = true;
    // то же короткое окно «недавнего», что и у spend()
    *until = Instant::now() + RECENT;
    Ok(())
}

// Вернуть ключ, если действие после redeem не удалось: одноразовость при
// этом не страдает — проигравший одновременный запрос всё равно получил отказ
fn refund(token: &str) {
    if let Some(map) = tokens().as_mut() {
        if let Some((_, until, used)) = map.get_mut(token) {
            // действие не удалось: ключ снова годен на полный срок
            *used = false;
            *until = Instant::now() + TOKEN_TTL;
        }
    }
}

/// Домен недавно был на странице блокировки или его только что разрешали:
/// если он уже не заблокирован, браузер просто держит старый ответ DNS.
/// Погашенный ключ живёт после этого только RECENT (см. spend/redeem):
/// иначе страница ожидания не давала бы сайту открыться 15 минут.
pub fn recent(host: &str) -> bool {
    tokens().as_ref().is_some_and(|map| map.values().any(|(domain, until, _)| *until > Instant::now() && domain == host))
}

// Название причины и списка для страницы: категории 0..5 — как на вкладке DNS,
// 6 — «Блокировать всегда» из настроек VPN
pub fn reason(category: u8) -> Option<(&'static str, &'static str)> {
    match cfg::CATEGORIES.get(usize::from(category)) {
        Some((name, _, list)) => Some((name, list)),
        None if category == cfg::ALWAYS_CATEGORY => Some(("Блокировать всегда", "настройки VPN")),
        None => None,
    }
}

pub struct Page<'a> {
    pub domain: &'a str,
    pub category: u8,
    pub profile: &'a str,
    /// куда вернуться после «Разрешить»; None — просто перезагрузить страницу
    pub url: Option<&'a str>,
}

pub fn render(page: &Page, token: &str) -> String {
    let (name, list) = reason(page.category).unwrap_or(("Пользовательские списки", "Мои правила"));
    let time = chrono::Local::now().format("%d.%m.%Y, %H:%M").to_string();
    fill(TEMPLATE, |key| match key {
        "DOMAIN" => Some(escape(page.domain)),
        "CATEGORY" => Some(escape(name)),
        "LIST" => Some(escape(list)),
        "PROFILE" => Some(escape(page.profile)),
        "TIME" => Some(time.clone()),
        "TOKEN" => Some(escape(token)),
        "URL" => Some(page.url.map(escape).unwrap_or_default()),
        _ => None,
    })
}

/// «Уже разрешён, кэш DNS ещё устарел» — страница сама перезагружается через пару секунд
pub fn waiting(domain: &str, url: Option<&str>) -> String {
    let refresh = match url {
        Some(url) => format!("2;url={}", escape(url)),
        None => "2".to_string(),
    };
    fill(WAITING, |key| match key {
        "DOMAIN" => Some(escape(domain)),
        "REFRESH" => Some(refresh.clone()),
        _ => None,
    })
}

// Подстановка за один проход: подставленное значение снова не разбирается как шаблон
fn fill(template: &str, value: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(template.len() + 1024);
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let Some(end) = rest[start..].find("}}") else {
            // незакрытое место остаётся как есть
            out.push_str(&rest[start..]);
            return out;
        };
        match value(&rest[start + 2..start + end]) {
            Some(text) => out.push_str(&text),
            None => out.push_str(&rest[start..start + end + 2]),
        }
        rest = &rest[start + end + 2..];
    }
    out.push_str(rest);
    out
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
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

// Адрес, куда вернуться после «Разрешить»: только тот же домен и только
// печатный ASCII. Во всём сомнительном страница просто перезагрузится
pub fn safe_url(secure: bool, host: &str, target: &str) -> Option<String> {
    if !cfg::valid_domain(host) || target.len() + host.len() + 9 > URL_LIMIT {
        return None;
    }
    let scheme = if secure { "https" } else { "http" };
    // прокси может прислать адрес целиком — оставляем от него только путь
    let origin = format!("{scheme}://{host}");
    let path = target.strip_prefix(origin.as_str()).unwrap_or(target);
    let path = path.split('#').next()?;
    if !path.starts_with('/') || !path.bytes().all(|b| b.is_ascii_graphic() && !b"\"<>".contains(&b)) {
        return None;
    }
    Some(format!("{origin}{path}"))
}

/// Открывают ли сайт в адресной строке (тогда нужна страница), или это фон
/// внутри чужой страницы (тогда достаточно пустого статуса)
pub fn navigation(dest: Option<&str>, mode: Option<&str>, accept: Option<&str>, method: &str) -> bool {
    match (dest, mode) {
        (Some(dest), _) => dest == "document",
        (None, Some(mode)) => mode == "navigate",
        // клиент без Sec-Fetch: страницу узнаём по HTML в Accept
        (None, None) => method == "GET" && accept.is_some_and(|value| value.to_ascii_lowercase().contains("text/html")),
    }
}

// Значение заголовка не должно ломать строку ответа (инъекция CRLF), даже
// если сейчас reason/content_type передаются константами
fn header_value(text: &str) -> String {
    text.chars().filter(|&c| !matches!(c, '\r' | '\n' | '\0')).collect()
}

// Ответ слушателя порта 80
pub fn http_response(status: u16, reason: &str, body: &str, content_type: &str, page: bool) -> Vec<u8> {
    let reason = header_value(reason);
    let content_type = header_value(content_type);
    let mut out = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n", body.len());
    if page {
        for (name, value) in PAGE_HEADERS {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    out.push_str(body);
    out.into_bytes()
}

// Windows держит пустой ответ DNS в кэше до конца TTL — сбрасываем, чтобы
// разрешённый сайт открылся сразу. Нужно право администратора; без него тихо игнорируется
pub fn flush() {
    let _ = crate::tools::run_hidden_code("ipconfig", &["/flushdns"]);
}

/// Вопрос аддона перехватчика: «этот домен заблокирован?» (dns_check) или
/// «разреши домен, вот ключ со страницы» (dns_allow)
pub struct Ask<'a> {
    pub id: u64,
    pub host: &'a str,
    pub path: &'a str,
    pub navigate: bool,
    pub token: &'a str,
}

// «Разрешить один раз»: правило не пишется, резолвер пропускает домен на PASS_MS
fn pass_once(ask: &Ask, tools: &Path) -> String {
    let Some(domain) = cfg::normalize_domain(ask.host) else { return reply(ask.id, json!({ "error": "неизвестный домен" })) };
    if let Err(reason) = redeem(ask.token, &domain) {
        return reply(ask.id, json!({ "error": reason }));
    }
    match dnsengine::request(tools, "pass", &[("domain", json!(domain)), ("ms", json!(PASS_MS))]) {
        Ok(_) => {
            flush();
            reply(ask.id, json!({ "ok": true }))
        }
        Err(error) => {
            refund(ask.token);
            reply(ask.id, json!({ "error": error }))
        }
    }
}

// Конец среза по границе символа: путь приходит из аддона и может быть UTF-8,
// поэтому байтовый лимит не должен попадать в середину символа (паника среза)
fn char_boundary(text: &str, limit: usize) -> usize {
    if text.len() <= limit {
        return text.len();
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

impl Ask<'_> {
    fn url(&self, domain: &str) -> Option<String> {
        if self.path.is_empty() {
            return None;
        }
        let end = char_boundary(&self.path, URL_LIMIT);
        safe_url(true, domain, &self.path[..end])
    }
}

// Ответ — одна строка JSON в stdin движка; поле reply говорит аддону, на какой запрос она
fn reply(id: u64, value: Value) -> String {
    let mut value = value;
    value["reply"] = json!(id);
    value.to_string()
}

/// Ответ аддону перехватчика: решает и разрешает основной процесс, движок только показывает
pub fn answer(kind: &str, ask: &Ask) -> String {
    let tools = crate::paths::find_tools_dir();
    match kind {
        "dns_allow" => allow(ask, &tools),
        "dns_pass" => pass_once(ask, &tools),
        _ => check(ask, &tools),
    }
}

// Заблокирован ли домен по решению резолвера. Страница — только для открытых
// в адресной строке сайтов; фону внутри страниц достаточно пустого статуса
fn check(ask: &Ask, tools: &Path) -> String {
    let Some(domain) = cfg::normalize_domain(ask.host) else { return reply(ask.id, json!({})) };
    let decision = dnsengine::request(tools, "decide", &[("domain", json!(domain))]).ok();
    let Some(value) = decision.as_ref().filter(|value| value["blocked"] == Value::Bool(true)) else {
        // Страница «уже разрешён» — только для навигации: фоновому запросу
        // внутри чужой страницы HTML не нужен (как и странице блокировки)
        return if ask.navigate && recent(&domain) {
            reply(ask.id, json!({ "html": waiting(&domain, ask.url(&domain).as_deref()) }))
        } else {
            reply(ask.id, json!({}))
        };
    };
    let category = value["category"].as_u64().unwrap_or(0) as u8;
    let profile = value["profile"].as_str().unwrap_or("");
    let html = if ask.navigate {
        let token = issue(&domain);
        render(&Page { domain: &domain, category, profile, url: ask.url(&domain).as_deref() }, &token)
    } else {
        String::new()
    };
    reply(ask.id, json!({ "blocked": true, "html": html }))
}

fn allow(ask: &Ask, tools: &Path) -> String {
    let Some(domain) = cfg::normalize_domain(ask.host) else { return reply(ask.id, json!({ "error": "неизвестный домен" })) };
    if let Err(reason) = redeem(ask.token, &domain) {
        return reply(ask.id, json!({ "error": reason }));
    }
    match crate::dns::allow_domain(tools, &domain, cfg::RULE_ALLOW) {
        Ok(()) => {
            flush();
            reply(ask.id, json!({ "ok": true }))
        }
        Err(error) => {
            refund(ask.token);
            reply(ask.id, json!({ "error": error }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sentor-dns-block-{}-{}-{}", tag, std::process::id(), uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        cfg::DnsConfig::load(&dir).save(&dir).unwrap();
        dir
    }

    #[test]
    fn page_is_filled_once_and_escaped() {
        let page = render(&Page { domain: "ads.example.com", category: 2, profile: "Pri<vacy & \"Co\"", url: Some("https://ads.example.com/a?b=1&c=2") }, "token123");
        assert!(page.contains("Доступ ограничен — ads.example.com · Sentor DNS"));
        assert!(page.contains("Sentor DNS заблокировал <b class=\"host\">ads.example.com</b>"));
        assert!(page.contains(">Вредоносные домены</span>") && page.contains("<dd>HaGeZi TIF</dd>"), "причина и список как на вкладке");
        assert!(page.contains("Pri&lt;vacy &amp; &quot;Co&quot;"), "имя профиля экранировано");
        assert!(!page.contains("Pri<vacy") && !page.contains("{{"), "без сырых символов и без незаполненных мест: {page}");
        assert!(page.contains("data-token=\"token123\" data-url=\"https://ads.example.com/a?b=1&amp;c=2\""));
        assert!(!page.contains("Макет") && !page.contains("?theme="), "демо-переключателей в рабочей странице нет");
        assert!(page.contains("headers:{'X-Sentor-Token':token}"), "ключ уходит только в заголовке");
        assert!(page.contains("act(allowBtn,idle,'/__sentor_dns/allow'") && page.contains("act(passBtn,idlePass,'/__sentor_dns/pass'"), "обе кнопки шлют свой путь");
        // без адреса для возврата страница перезагружает себя
        let bare = render(&Page { domain: "ads.example.com", category: 2, profile: "Privacy", url: None }, "token123");
        assert!(bare.contains("data-url=\"\"") && !bare.contains("data-url=\"{{"));
    }

    #[test]
    fn waiting_page_reloads_the_same_address() {
        let reloaded = waiting("ads.example.com", Some("http://ads.example.com/x"));
        assert!(reloaded.contains("content=\"2;url=http://ads.example.com/x\"") && reloaded.contains("<b class=\"host\">ads.example.com</b> больше не блокируется"));
        assert!(waiting("ads.example.com", None).contains("content=\"2\""));
        assert_eq!(reason(cfg::ALWAYS_CATEGORY), Some(("Блокировать всегда", "настройки VPN")));
        assert_eq!(reason(cfg::RULES_CATEGORY as u8), Some(("Пользовательские списки", "Мои правила")));
        assert_eq!(reason(200), None);
    }

    #[test]
    fn recent_window_after_allowing_is_short() {
        let token = issue("recent.example");
        assert!(recent("recent.example"), "страница показана — домен «недавний»");
        spend(&token);
        assert!(recent("recent.example"), "сразу после разрешения браузер мог держать старый ответ DNS");
        // после гашения окно короткое, а не 15 минут: иначе страница ожидания крутилась бы вечно
        if let Some(map) = TOKENS.lock().unwrap().as_mut() {
            if let Some((_, until, _)) = map.get_mut(&token) {
                *until = Instant::now() - Duration::from_millis(1);
            }
        }
        assert!(!recent("recent.example"), "окно истекло — запрос должен идти на сайт");
    }

    #[test]
    fn value_that_looks_like_a_placeholder_is_not_filled_again() {
        assert_eq!(fill("a {{X}} b", |key| (key == "X").then(|| "{{Y}} z".to_string())), "a {{Y}} z b");
        assert_eq!(fill("a {{X}} b", |key| (key == "Y").then(|| "!".to_string())), "a {{X}} b");
        assert_eq!(fill("a {{X b", |_| None), "a {{X b");
    }

    #[test]
    fn only_a_page_opened_in_the_address_bar_gets_the_page() {
        // Chromium и Firefox: Sec-Fetch-Dest говорит, что это документ
        assert!(navigation(Some("document"), Some("navigate"), None, "GET"));
        assert!(!navigation(Some("script"), Some("no-cors"), None, "GET"));
        assert!(!navigation(Some("iframe"), Some("navigate"), None, "GET"), "сайт во фрейме — не страница для человека");
        assert!(!navigation(Some("empty"), Some("cors"), None, "POST"));
        // клиент без Sec-Fetch: HTML в Accept и GET
        assert!(navigation(None, None, Some("text/html,application/xhtml+xml,*/*;q=0.8"), "GET"));
        assert!(!navigation(None, None, Some("*/*"), "GET"));
        assert!(!navigation(None, None, Some("text/html"), "POST"));
    }

    #[test]
    fn return_address_keeps_only_plain_paths_of_the_same_host() {
        assert_eq!(safe_url(true, "ads.example.com", "/a/b?c=d&e=f"), Some("https://ads.example.com/a/b?c=d&e=f".into()));
        assert_eq!(safe_url(false, "ads.example.com", "http://ads.example.com/x#frag"), Some("http://ads.example.com/x".into()), "абсолютная форма и якорь");
        assert_eq!(safe_url(false, "ads.example.com", "/"), Some("http://ads.example.com/".into()));
        assert_eq!(safe_url(true, "ads.example.com", ""), None, "пустой путь — просто перезагрузка");
        assert_eq!(safe_url(true, "ads.example.com", "javascript:alert(1)"), None);
        assert_eq!(safe_url(true, "ads.example.com", "https://evil.example/"), None, "чужой адрес");
        assert_eq!(safe_url(true, "ads.example.com", "/a b"), None, "пробел");
        assert_eq!(safe_url(true, "ads.example.com", "/\"><script>"), None);
        assert_eq!(safe_url(true, "127.0.0.1", "/"), None, "не домен");
        assert_eq!(safe_url(true, "ads.example.com", &format!("/{}", "a".repeat(URL_LIMIT))), None, "слишком длинно");
    }

    #[test]
    fn token_is_single_use_and_bound_to_its_domain() {
        let token = issue("token-a.example");
        assert!(valid(&token, "token-a.example") && recent("token-a.example"));
        assert!(!valid(&token, "token-b.example"), "чужому домену ключ не подходит");
        assert!(!valid(&token, "token-a.example.com"), "поддомен — тоже чужой");
        spend(&token);
        assert!(!valid(&token, "token-a.example"), "повторно ключ не действует");
        assert!(recent("token-a.example"), "погашенный ключ держит домен «недавним» для страницы ожидания");
    }

    #[test]
    fn allow_from_the_page_saves_a_rule_and_wins_no_second_time() {
        let tools = temp("allow");
        let token = issue("page-allow.example");
        fn ask<'a>(token: &'a str) -> Ask<'a> {
            Ask { id: 7, host: "PAGE-allow.example", path: "/", navigate: true, token }
        }
        let refused = allow(&ask("00000000000000000000000000000000"), &tools);
        assert!(refused.contains("\"error\"") && !refused.contains("\"ok\""), "без действующего ключа — отказ: {refused}");
        // ключ с другой страницы не читается за пределами своего домена
        let other = issue("page-other.example");
        assert!(!allow(&ask(&other), &tools).contains("\"ok\""));
        let ok = allow(&ask(&token), &tools);
        assert!(ok.contains("\"ok\":true") && ok.contains("\"reply\":7"), "{ok}");
        let config = cfg::DnsConfig::load(&tools);
        let profile = config.profile();
        assert_eq!(profile.rule_for("page-allow.example", 0).map(|rule| rule.mode), Some(cfg::RULE_ALLOW), "правило в активном профиле");
        assert!(profile.filters[cfg::RULES_CATEGORY], "категория «Мои правила» включена");
        assert_eq!(profile.rule_for("www.page-allow.example", 0).map(|rule| rule.mode), Some(cfg::RULE_ALLOW));
        assert!(allow(&ask(&token), &tools).contains("\"error\""), "тем же ключом второй раз нельзя");
    }

    #[test]
    fn without_a_resolver_the_engine_answer_is_left_alone() {
        let tools = temp("check");
        fn ask<'a>(host: &'a str, navigate: bool) -> Ask<'a> {
            Ask { id: 3, host, path: "/", navigate, token: "" }
        }
        assert_eq!(check(&ask("no-resolver.example", true), &tools), "{\"reply\":3}", "резолвер не запущен — аддон ничего не подменяет");
        assert_eq!(check(&ask("not a host", true), &tools), "{\"reply\":3}");
        // «Разрешить один раз» без живого резолвера: ключ верный, но пропуск некуда отправить
        let once_token = issue("pass-once.example");
        let once = Ask { id: 4, host: "pass-once.example", path: "/", navigate: true, token: &once_token };
        assert!(pass_once(&once, &tools).contains("\"error\""), "резолвер не запущен");
        // страница только что была показана, а домен уже не заблокирован — кэш браузера устарел.
        // Страница ожидания нужна только навигации; фоновому запросу достаточно пустого ответа
        issue("just-allowed.example");
        assert_eq!(check(&ask("just-allowed.example", false), &tools), "{\"reply\":3}");
        let waiting = check(&ask("just-allowed.example", true), &tools);
        assert!(waiting.starts_with("{\"html\":\"<!doctype html>") && waiting.contains("just-allowed.example") && waiting.ends_with("\"reply\":3}"), "{waiting}");
    }

    #[test]
    fn pass_once_reaches_the_resolvers_control_channel() {
        use std::io::{BufRead, BufReader, Write};
        let tools = temp("pass-live");
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        // heartbeat живого резолвера: именно оттуда берётся порт канала управления
        let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let state = json!({"pid": std::process::id(), "at": at, "port": port, "token": "secret", "v6": true});
        std::fs::write(crate::paths::adsdns_state_file(&tools), serde_json::to_vec(&state).unwrap()).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.contains("\"pass\"") && line.contains("pass-live.example"), "{}", line);
            writeln!(stream, "{{\"ok\":true}}").unwrap();
        });
        let token = issue("pass-live.example");
        let ask = Ask { id: 9, host: "pass-live.example", path: "/", navigate: true, token: &token };
        let answer = pass_once(&ask, &tools);
        assert!(answer.contains("\"ok\":true"), "{}", answer);
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&tools);
    }

    #[test]
    fn port_eighty_answers_carry_the_page_headers() {
        let page = String::from_utf8(http_response(STATUS, "Forbidden", "<p>блок</p>", "text/html; charset=utf-8", true)).unwrap();
        assert!(page.starts_with("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 15\r\n"));
        assert!(page.contains("Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n"));
        assert!(page.contains("X-Frame-Options: DENY\r\n") && page.contains("Cache-Control: no-store\r\n") && page.ends_with("\r\n\r\n<p>блок</p>"));
        let empty = String::from_utf8(http_response(STATUS, "Forbidden", "", "text/plain", false)).unwrap();
        assert!(empty.ends_with("Content-Length: 0\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n") && !empty.contains("Content-Security-Policy"), "{empty}");
        assert_eq!(ALLOW_PATH, "/__sentor_dns/allow");
        assert!(!PAGE.load(std::sync::atomic::Ordering::Relaxed), "флаг поднимает только тело резолвера, заняв порт 80");
    }

    #[test]
    fn token_is_checked_and_consumed_in_one_step() {
        let token = issue("atomic.example");
        assert!(redeem(&token, "atomic.example").is_ok(), "первый раз ключ проходит");
        assert_eq!(redeem(&token, "atomic.example"), Err("ключ уже использован"), "второй раз тот же ключ уже изъят");
        assert!(!valid(&token, "atomic.example"));
        // неудачное действие возвращает ключ
        refund(&token);
        assert!(valid(&token, "atomic.example") && redeem(&token, "atomic.example").is_ok());
    }

    #[test]
    fn header_values_cannot_inject_extra_lines() {
        let raw = http_response(STATUS, "Forbidden\r\nX-Evil: 1", "", "text/plain\nX-Evil: 2", false);
        let text = String::from_utf8(raw).unwrap();
        assert!(text.starts_with("HTTP/1.1 403 ForbiddenX-Evil: 1\r\nContent-Type: text/plainX-Evil: 2\r\n"), "{text}");
        assert!(!text.contains("\r\nX-Evil") && !text.contains("\nX-Evil"));
    }

    #[test]
    fn long_utf8_path_is_cut_on_a_char_boundary() {
        // URL_LIMIT попадает в середину двухбайтовой «é»: байтовый срез паниковал
        let path = format!("/{}é{}", "a".repeat(URL_LIMIT - 2), "tail");
        assert!(!path.is_char_boundary(URL_LIMIT));
        let ask = Ask { id: 1, host: "ads.example.com", path: &path, navigate: true, token: "" };
        assert_eq!(ask.url("ads.example.com"), None);
        let short = Ask { id: 1, host: "ads.example.com", path: "/a/b", navigate: true, token: "" };
        assert_eq!(short.url("ads.example.com"), Some("https://ads.example.com/a/b".into()));
    }
}
