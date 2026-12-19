// Sentor DNS — сторона основного процесса: состояние для интерфейса, правки
// конфига профилей (dns.json), журнал/график/события из резолвера по каналу
// управления (dnsengine) и замер провайдеров «Найти лучший DNS».
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::dnsconfig::{self as cfg, CATEGORIES, DnsConfig, Protocol, PROVIDERS, RULE_TEMP};
use crate::dnsengine;
use crate::dnsupstream::{self as up, Exchanger, Upstream};
use crate::logging::log_add;
use crate::state::AppState;
use crate::store;

pub const RANGES: [&str; 4] = ["1h", "24h", "7d", "30d"];

// ---------- события резолвера → общий журнал ----------

// (pid резолвера, id последнего перенесённого события)
static EVENT_CURSOR: Mutex<(u64, u64)> = Mutex::new((0, 0));

// Резолвер — отдельный процесс: его сообщения приходят по каналу управления и
// попадают в общий журнал, чтобы быть видными в панели «Логи»
pub fn import_events(tools: &Path) {
    let (pid, since) = *EVENT_CURSOR.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(page) = dnsengine::request(tools, "log", &[("pid", json!(pid)), ("since", json!(since))]) else {
        return;
    };
    let new_pid = page["pid"].as_u64().unwrap_or(pid);
    let next = page["next"].as_u64().unwrap_or(since);
    if let Some(rows) = page["rows"].as_array() {
        for row in rows {
            if let Some(text) = row["text"].as_str() {
                log_add("adsdns", text);
            }
        }
    }
    *EVENT_CURSOR.lock().unwrap_or_else(|e| e.into_inner()) = (new_pid, next);
}

// последние события резолвера — почему, например, не прошёл тестовый запрос
pub fn recent_events(tools: &Path) -> Vec<String> {
    let Ok(page) = dnsengine::request(tools, "log", &[]) else {
        return Vec::new();
    };
    page["rows"]
        .as_array()
        .map(|rows| rows.iter().filter_map(|row| row["text"].as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

// ---------- состояние для интерфейса ----------

// Момент, когда тумблер отправил резолвер подниматься или останавливаться в
// фоне (netsh занимает секунды). Пока действие в пути, вкладка пишет
// «запускается»; когда оно кончилось, а резолвера нет, — объясняет почему
static POWER_ACTION: Mutex<Option<Instant>> = Mutex::new(None);
const POWER_ACTION_MAX: Duration = Duration::from_secs(30);

pub fn power_action_started() {
    *POWER_ACTION.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
}

pub fn power_action_finished() {
    *POWER_ACTION.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn power_action_in_flight() -> bool {
    POWER_ACTION.lock().unwrap_or_else(|e| e.into_inner()).is_some_and(|at| at.elapsed() < POWER_ACTION_MAX)
}

fn provider_json(provider: &cfg::Provider) -> Value {
    json!({
        "id": provider.id,
        "name": provider.name,
        "desc": provider.desc,
        "color": provider.color,
        "logo": provider.logo,
        "protocols": provider.protocols.iter().map(|p| p.key().to_lowercase()).collect::<Vec<_>>(),
        "ips": provider.ips,
    })
}

// «Свой DNS» — не провайдер из таблицы: адрес вводит пользователь
fn custom_provider_json() -> Value {
    let protocols: Vec<String> = [Protocol::Dns, Protocol::Doh, Protocol::Dot].iter().map(|p| p.key().to_lowercase()).collect();
    json!({
        "id": cfg::CUSTOM_SERVER,
        "name": cfg::CUSTOM_PROVIDER_NAME,
        "desc": cfg::CUSTOM_PROVIDER_DESC,
        "color": "#abaec5",
        "logo": "+",
        "protocols": protocols,
        "ips": Vec::<&str>::new(),
    })
}

// Название, пояснение и подсказка адреса для каждого протокола — в одном месте с Rust
fn protocol_json(protocol: Protocol) -> Value {
    json!({"key": protocol.key().to_lowercase(), "label": protocol.label(), "note": protocol.note(), "placeholder": protocol.placeholder()})
}

pub fn state(tools: &Path, power: bool, vpn: bool) -> Value {
    import_events(tools);
    let config = DnsConfig::load(tools);
    let profile = config.profile();
    let running = crate::adsdns::adsdns_running(tools);
    let resolver: Option<Value> = if running { dnsengine::request(tools, "state", &[]).ok() } else { None };
    let resolver = resolver.as_ref();
    let lists = resolver.and_then(|s| s["lists"].as_array());
    let filters: Vec<Value> = (0..cfg::CATEGORY_COUNT)
        .map(|category| {
            let list = lists.and_then(|lists| lists.get(category));
            json!({
                "index": category,
                "name": CATEGORIES[category].0,
                "desc": CATEGORIES[category].1,
                "source": CATEGORIES[category].2,
                "on": profile.filters.get(category) == Some(&true),
                "size": list.and_then(|l| l["size"].as_u64()).unwrap_or(0),
                "loaded": list.and_then(|l| l["loaded"].as_bool()).unwrap_or(false),
            })
        })
        .collect();
    let protocols: Vec<Value> = [Protocol::Dns, Protocol::Doh, Protocol::Dot].map(protocol_json).to_vec();
    // резолвер жив, а DNS адаптеров смотрит мимо него (переключить не удалось,
    // адаптер поднялся заново с чужим DNS): защита ничего не перехватывает
    let unswitched =
        running.then(|| crate::adsdns::foreign_dns().map(|left| format!("DNS адаптеров не переключён: {}", left))).flatten();
    // защита включена, а резолвера нет или он не в системе: либо ещё поднимается
    // и переключается, либо не поднялся
    let stalled = power && (!running || unswitched.is_some());
    let starting = stalled && power_action_in_flight();
    let error = stalled && !starting;
    json!({
        "power": power,
        "running": running,
        // тумблер только что отправил команду — резолвер ещё поднимается
        "starting": starting,
        // защита включена, но резолвер не поднялся или умер либо DNS адаптеров
        // остался чужим: причина
        "error": error.then(|| {
            unswitched.clone().or_else(|| crate::adsdns::last_start_error().or_else(|| crate::adsdns::startup_error(tools)))
        }),
        "ready": resolver.is_some_and(|s| s["ready"] == true),
        "active": config.active,
        "profiles": config.profiles,
        "logging": config.logging,
        // каким каналом ушёл последний запрос; null — запросов ещё не было
        "link": resolver.and_then(|s| s["link"].as_object()).filter(|link| link["mode"] != "").map(|link| Value::Object(link.clone())),
        "upstreams": resolver.and_then(|s| s["upstreams"].as_array()).cloned().unwrap_or_default(),
        "filters": filters,
        // «Блокировать всегда» из настроек VPN блокирует всегда, выключить его здесь нельзя
        "always": {"name": cfg::ALWAYS_LIST_LABEL, "size": resolver.and_then(|s| s["always"].as_u64())},
        "vpn": vpn,
        "providers": PROVIDERS.iter().map(provider_json).chain([custom_provider_json()]).collect::<Vec<_>>(),
        "protocols": protocols,
        "ranges": RANGES,
    })
}

pub fn state_of(app: &AppState) -> Value {
    let tools = app.tools();
    let settings = store::load_vpn_settings(&tools).normalize();
    // Через VPN DNS идёт только когда туннель поднят; в режиме «системный прокси»
    // запросы резолвера уходят провайдеру напрямую
    let vpn = app.conn.is_connected() && settings.tun;
    state(&tools, settings.ads_block.unwrap_or(false), vpn)
}

// ---------- журнал и график ----------

pub fn journal(tools: &Path, since: u64, pid: u64) -> Value {
    dnsengine::request(tools, "journal", &[("since", json!(since)), ("pid", json!(pid))])
        .unwrap_or_else(|_| json!({"reset": true, "rows": [], "next": 0, "pid": 0}))
}

pub fn chart(tools: &Path, range: &str) -> Result<Value, String> {
    if !RANGES.contains(&range) {
        return Err("неизвестный диапазон графика".into());
    }
    match dnsengine::request(tools, "chart", &[("range", json!(range))]) {
        Ok(chart) => Ok(chart),
        // резолвер не запущен: история за часы и дни остаётся — счётчики на диске
        Err(_) => dnsengine::stored_chart(tools, range),
    }
}

pub fn clear_journal(tools: &Path) -> Value {
    match dnsengine::request(tools, "clear", &[]) {
        Ok(_) => json!({"ok": true}),
        Err(error) => json!({"ok": false, "error": error}),
    }
}

// ---------- правки конфига ----------

// Прочитать → изменить → нормализовать → сохранить → сказать резолверу
// перечитать. Не запущенному резолверу говорить нечего: он прочитает файл при старте.
fn edit(app: &AppState, change: impl FnOnce(&mut DnsConfig) -> Result<(), String>) -> Result<Value, String> {
    let tools = app.tools();
    {
        let _guard = app.dns_store.lock().unwrap_or_else(|e| e.into_inner());
        let mut config = DnsConfig::load(&tools);
        config.prune_rules(dnsengine::now_ms());
        change(&mut config)?;
        config.normalize();
        config.save(&tools)?;
        // перезагрузка может грузить списки — резолвер отвечает, когда применит
        if let Err(error) = dnsengine::request(&tools, "reload", &[]) {
            if crate::adsdns::adsdns_running(&tools) {
                log_add("adsdns", &format!("резолвер не подтвердил применение правил: {}", error));
            }
        }
    }
    Ok(state_of(app))
}

pub fn select_profile(app: &AppState, index: usize) -> Result<Value, String> {
    edit(app, |config| {
        if index >= config.profiles.len() {
            return Err("Такого профиля нет".into());
        }
        config.active = index;
        Ok(())
    })
}

pub fn create_profile(app: &AppState, name: &str) -> Result<Value, String> {
    edit(app, |config| config.create_profile(name).map(|_| ()))
}

pub fn set_filter(app: &AppState, index: usize, on: bool) -> Result<Value, String> {
    edit(app, |config| {
        let flag = config.profile_mut().filters.get_mut(index).ok_or("Такой категории нет")?;
        *flag = on;
        Ok(())
    })
}

// Провайдер и протокол для текущего профиля; address — только для «Свой DNS»
pub fn set_server(app: &AppState, server: u8, protocol: &str, address: &str) -> Result<Value, String> {
    let protocol = Protocol::parse(protocol).ok_or("Неизвестный протокол DNS")?;
    if server != cfg::CUSTOM_SERVER && !cfg::supports(server, protocol) {
        return Err("Этот провайдер не поддерживает такой протокол".into());
    }
    // Адрес своего сервера проверяется до сохранения: normalize починил бы
    // неверный адрес молчаливой заменой провайдера, а здесь нужна ошибка
    cfg::parse_target(server, protocol, address.trim())?;
    edit(app, |config| {
        let profile = config.profile_mut();
        profile.server = server;
        profile.protocol = protocol;
        profile.address = address.trim().to_string();
        Ok(())
    })
}

pub fn set_rule(app: &AppState, domain: &str, mode: u8) -> Result<Value, String> {
    let domain = cfg::normalize_domain(domain).ok_or("Это не похоже на домен (например, example.com)")?;
    if mode > RULE_TEMP {
        return Err("Неизвестный режим правила".into());
    }
    edit(app, |config| {
        config.profile_mut().set_rule(&domain, mode, dnsengine::now_ms());
        Ok(())
    })
}

pub fn remove_rule(app: &AppState, domain: &str) -> Result<Value, String> {
    let domain = cfg::normalize_domain(domain).unwrap_or_else(|| domain.trim().to_lowercase());
    edit(app, |config| {
        config.profile_mut().remove_rule(&domain);
        Ok(())
    })
}

pub fn set_logging(app: &AppState, on: bool) -> Result<Value, String> {
    edit(app, |config| {
        config.logging = on;
        Ok(())
    })
}

// Истёкшие временные разрешения превращаются обратно в прежние правила
pub fn prune_rules(app: &AppState) -> Result<Value, String> {
    edit(app, |_| Ok(()))
}

// Тумблер «Защита» = adsBlock в настройках VPN (тот же, что на странице VPN).
// Возвращает true, если состояние изменилось — тогда нужно поднять или
// остановить резолвер (это делает вызывающий, в фоне: netsh занимает секунды).
// Замок общий с сохранением настроек VPN: две страницы не перетирают файл.
pub fn set_power(app: &AppState, on: bool) -> Result<bool, String> {
    let tools = app.tools();
    let _guard = app.vpn_store.lock().unwrap_or_else(|e| e.into_inner());
    let mut settings = store::load_vpn_settings(&tools).normalize();
    if settings.ads_block == Some(on) {
        return Ok(false);
    }
    settings.ads_block = Some(on);
    store::save_vpn_settings(&tools, &settings).map_err(|e| format!("Настройки не сохранены: {}", e))?;
    Ok(true)
}

// ---------- «Найти лучший DNS»: замер провайдеров ----------

const COMPARE_REQUESTS: usize = 100; // запросов на провайдера
const COMPARE_PARALLEL: usize = 8; // одновременно
const COMPARE_GIVEUP: usize = 6; // столько сбоев — провайдер не отвечает, дальше не ждём
const COMPARE_TIMEOUT: Duration = Duration::from_secs(3);
const COMPARE_DEADLINE: Duration = Duration::from_secs(15);

fn rounded(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

// Место в таблице: выше — надёжнее, при равенстве — быстрее
fn rank(row: &Value) -> (f64, f64) {
    (row["success"].as_f64().unwrap_or(0.0), -row["median"].as_f64().unwrap_or(f64::MAX))
}

// Один провайдер: COMPARE_REQUESTS запросов COMPARE_PARALLEL потоками по его
// первому шифрованному протоколу. Успех — ответ за время не дольше таймаута.
fn bench(ex: &Exchanger, provider: &cfg::Provider, protocol: Protocol, query: &[u8]) -> Value {
    let started = Instant::now();
    let failed = |error: String| {
        json!({"id": provider.id, "name": provider.name, "protocol": protocol.key().to_lowercase(),
            "ok": 0, "failed": 0, "success": 0, "min": 0, "median": 0, "p95": 0, "max": 0, "error": error})
    };
    let Ok(target) = cfg::parse_target(provider.id, protocol, "") else {
        return failed("адрес провайдера не разобран".into());
    };
    let upstream = Upstream {
        label: format!("{}:{}", protocol.key().to_lowercase(), target.host),
        transport: up::Transport::of(protocol),
        target,
        tier: 0,
    };
    let done = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let samples: Mutex<Vec<f64>> = Mutex::new(Vec::new());
    let errors: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let (ex, upstream, query) = (ex, &upstream, query);
    std::thread::scope(|scope| {
        for _ in 0..COMPARE_PARALLEL {
            let (done, stop, samples, errors) = (&done, &stop, &samples, &errors);
            scope.spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let left = COMPARE_DEADLINE.saturating_sub(started.elapsed());
                    if left.is_zero() || done.fetch_add(1, Ordering::Relaxed) >= COMPARE_REQUESTS {
                        return;
                    }
                    match ex.measure(&upstream, query, COMPARE_TIMEOUT.min(left)) {
                        Ok(elapsed) => samples.lock().unwrap_or_else(|e| e.into_inner()).push(elapsed.as_secs_f64() * 1000.0),
                        Err(error) => {
                            let mut errors = errors.lock().unwrap_or_else(|e| e.into_inner());
                            errors.push(error);
                            if errors.len() >= COMPARE_GIVEUP {
                                stop.store(true, Ordering::Relaxed);
                            }
                        }
                    }
                }
            });
        }
    });
    let mut ms = samples.into_inner().unwrap_or_else(|e| e.into_inner());
    ms.sort_by(|a, b| a.total_cmp(b));
    let errors = errors.into_inner().unwrap_or_else(|e| e.into_inner());
    let pick = |share: f64| ms.get(((ms.len().max(1) - 1) as f64 * share).round() as usize).copied().unwrap_or(0.0);
    let success = if ms.is_empty() { 0.0 } else { rounded(ms.len() as f64 * 100.0 / COMPARE_REQUESTS as f64) };
    json!({
        "id": provider.id,
        "name": provider.name,
        "protocol": protocol.key().to_lowercase(),
        "ok": ms.len(),
        "failed": errors.len(),
        // доля успешных от планового числа запросов, %
        "success": rounded(success),
        "min": rounded(pick(0.0)),
        "median": rounded(pick(0.5)),
        "p95": rounded(pick(0.95)),
        "max": rounded(pick(1.0)),
        "error": errors.first().cloned().unwrap_or_default(),
    })
}

// Все провайдеры параллельно; в таблице первыми идут самые надёжные, при
// равенстве — с меньшей медианной задержкой. Mullvad и Quad9 не предлагают
// DoH (HTTP/2) — для них берётся DoT.
pub fn compare() -> Value {
    let query = up::build_query(0x5eed, "example.com", 1);
    let ex = Exchanger::with_pool(COMPARE_PARALLEL + 2);
    let rows = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for provider in PROVIDERS {
            let protocol = provider.protocols.iter().copied().find(|p| p.encrypted()).unwrap_or(Protocol::Dns);
            let (rows, ex, query) = (&rows, &ex, &query);
            scope.spawn(move || rows.lock().unwrap_or_else(|e| e.into_inner()).push(bench(ex, &provider, protocol, query)));
        }
    });
    let mut rows = rows.into_inner().unwrap_or_else(|e| e.into_inner());
    rows.sort_by(|a, b| rank(b).partial_cmp(&rank(a)).unwrap_or(std::cmp::Ordering::Equal));
    json!({"rows": rows, "requests": COMPARE_REQUESTS, "parallel": COMPARE_PARALLEL})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsconfig::{CUSTOM_SERVER, RULE_BLOCK};

    // AppState с каталогом tools во временном папке: ничего не заденет в D:\NetTools
    fn app(tag: &str) -> AppState {
        let dir = std::env::temp_dir()
            .join(format!("sentor-dns-tab-{}-{}-{}", tag, std::process::id(), uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let app = AppState::new();
        app.tools_dir.set(dir).unwrap();
        app
    }

    #[test]
    fn state_describes_profiles_filters_and_power() {
        let app = app("state");
        let state = state_of(&app);
        assert_eq!((state["power"].as_bool(), state["running"].as_bool(), state["starting"].as_bool()), (Some(false), Some(false), Some(false)));
        assert_eq!(state["active"], 0);
        assert_eq!(state["profiles"].as_array().unwrap().len(), 5);
        assert_eq!(state["profiles"][0]["name"], "Privacy");
        assert_eq!(state["profiles"][0]["protocol"], "doh");
        assert!(state["link"].is_null(), "без резолвера канал неизвестен");
        let providers = state["providers"].as_array().unwrap();
        assert_eq!(providers.len(), PROVIDERS.len() + 1, "семь провайдеров и «Свой DNS»");
        assert_eq!(state["providers"][2]["protocols"], json!(["dns", "dot"]));
        assert_eq!(
            (state["providers"][7]["name"].as_str().unwrap(), state["providers"][7]["id"].as_u64().unwrap()),
            ("Свой DNS", cfg::CUSTOM_SERVER as u64)
        );
        assert_eq!(state["providers"][7]["protocols"], json!(["dns", "doh", "dot"]));
        assert_eq!(state["protocols"][1], json!({"key": "doh", "label": "DNS-over-HTTPS",
            "note": "DNS-запросы передаются по защищённому соединению HTTPS.", "placeholder": "https://dns.example/dns-query"}));
        assert_eq!(state["always"]["name"], "«Блокировать всегда» из настроек VPN");
        assert!(state["always"]["size"].is_null(), "число доменов знает только резолвер");
        let filters = state["filters"].as_array().unwrap();
        assert_eq!(filters.len(), cfg::CATEGORY_COUNT);
        assert_eq!((filters[0]["name"].as_str().unwrap(), filters[0]["on"].as_bool().unwrap()), ("Реклама", true));
        assert_eq!((filters[4]["on"].as_bool().unwrap(), filters[5]["on"].as_bool().unwrap()), (false, true));
        assert_eq!((filters[0]["loaded"].as_bool().unwrap(), filters[0]["size"].as_u64().unwrap()), (false, 0));
        assert_eq!(state["ranges"], json!(["1h", "24h", "7d", "30d"]));
    }

    #[test]
    fn edits_are_validated_and_saved() {
        let app = app("edit");
        let tools = app.tools();
        assert!(select_profile(&app, 9).is_err());
        assert!(set_filter(&app, 6, true).is_err());
        assert!(set_rule(&app, "не домен", RULE_BLOCK).is_err());
        assert!(set_rule(&app, "example.com", 7).is_err());
        assert!(set_server(&app, 2, "doh", "").is_err(), "Quad9 не отдаёт DoH по HTTP/1.1");
        assert!(set_server(&app, 8, "doh", "").is_err(), "нет такого провайдера");
        assert!(set_server(&app, 0, "quic", "").is_err(), "нет такого протокола");
        assert!(set_server(&app, CUSTOM_SERVER, "doh", "http://dns.example/q").is_err());
        assert!(create_profile(&app, "  ").is_err());
        assert_eq!(DnsConfig::load(&tools), DnsConfig::default(), "неудачные правки ничего не пишут");

        let state = select_profile(&app, 1).unwrap();
        assert_eq!(state["active"], 1);
        assert_eq!(DnsConfig::load(&tools).active, 1);
        let state = set_filter(&app, 0, true).unwrap();
        assert_eq!(state["filters"][0]["on"], true, "Gaming: реклама включена");
        let state = set_rule(&app, " Example.COM ", RULE_BLOCK).unwrap();
        let rules = &state["profiles"][1]["rules"];
        assert_eq!((rules.as_array().unwrap().len(), rules[0]["domain"].as_str().unwrap()), (1, "example.com"));
        let state = remove_rule(&app, "example.com").unwrap();
        assert!(state["profiles"][1]["rules"].as_array().unwrap().is_empty());
        let state = set_server(&app, 4, "dot", "").unwrap();
        assert_eq!((state["profiles"][1]["server"].as_u64(), state["profiles"][1]["protocol"].as_str()), (Some(4), Some("dot")));
        let state = set_server(&app, CUSTOM_SERVER, "doh", "https://Dns.Example/dns-query").unwrap();
        assert_eq!(state["profiles"][1]["address"], "https://Dns.Example/dns-query");
        let state = set_logging(&app, false).unwrap();
        assert_eq!(state["logging"], false);
        let state = create_profile(&app, " Работа ").unwrap();
        assert_eq!((state["active"].as_u64(), state["profiles"].as_array().unwrap().len()), (Some(5), 6));
        assert_eq!(state["profiles"][5]["name"], "Работа");
        assert_eq!(DnsConfig::load(&tools).profile().name, "Работа", "изменения в файле");
    }

    #[test]
    fn power_switch_follows_the_vpn_setting() {
        let app = app("power");
        let tools = app.tools();
        assert_eq!(store::load_vpn_settings(&tools).ads_block.unwrap_or(false), false);
        assert!(set_power(&app, true).unwrap(), "включение меняет настройку");
        assert_eq!(store::load_vpn_settings(&tools).ads_block, Some(true));
        assert!(!set_power(&app, true).unwrap(), "повторное включение ничего не меняет");
        assert!(set_power(&app, false).unwrap());
        assert_eq!(store::load_vpn_settings(&tools).ads_block, Some(false));
        let state = state_of(&app);
        assert_eq!((state["power"].as_bool(), state["starting"].as_bool()), (Some(false), Some(false)));
    }

    #[test]
    fn a_stalled_protection_reports_the_reason_instead_of_starting() {
        let app = app("stalled");
        let tools = app.tools();
        set_power(&app, true).unwrap();
        // тумблер ещё работает в фоне — резолвер поднимается
        power_action_started();
        let state = state_of(&app);
        assert_eq!((state["power"].as_bool(), state["running"].as_bool(), state["starting"].as_bool()), (Some(true), Some(false), Some(true)));
        assert!(state["error"].is_null());
        // действие кончилось, а резолвера нет: причина — из файла резолвера
        // (он пишет её, когда не смог стартовать)
        power_action_finished();
        let state = state_of(&app);
        assert_eq!((state["starting"].as_bool(), state["error"].as_str()), (Some(false), None), "причина неизвестна");
        std::fs::write(crate::paths::adsdns_last_error_file(&tools), "2026-12-18 22:34:47 порт 53 занят другим процессом\n").unwrap();
        assert_eq!(state_of(&app)["error"], "2026-12-18 22:34:47 порт 53 занят другим процессом");
        // защита выключена: отсутствие резолвера — не сбой
        set_power(&app, false).unwrap();
        let state = state_of(&app);
        assert_eq!((state["starting"].as_bool(), state["error"].as_str()), (Some(false), None));
        assert_eq!(power_action_in_flight(), false, "за маркером действия тест не оставляет хвоста");
    }

    #[test]
    fn a_live_resolver_without_switched_dns_is_not_shown_as_protection() {
        let app = app("unswitched");
        let tools = app.tools();
        set_power(&app, true).unwrap();
        // свежий heartbeat без канала управления: резолвер считается работающим
        let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        std::fs::write(crate::paths::adsdns_state_file(&tools), serde_json::to_vec(&json!({"pid": 1, "at": at})).unwrap()).unwrap();
        let foreign = crate::adsdns::foreign_dns();
        power_action_started();
        let state = state_of(&app);
        assert_eq!((state["running"].as_bool(), state["error"].is_null()), (Some(true), true));
        assert_eq!(state["starting"].as_bool(), Some(foreign.is_some()), "пока тумблер работает, резолвер без переключённого DNS — ещё «запускается»");
        power_action_finished();
        let state = state_of(&app);
        assert_eq!(state["starting"], false);
        match foreign {
            // на машине есть адаптер с чужим DNS: вкладка называет его вместо «Защита активна»
            Some(left) => assert_eq!(state["error"], format!("DNS адаптеров не переключён: {}", left)),
            None => assert!(state["error"].is_null()),
        }
    }

    #[test]
    fn journal_and_chart_survive_a_stopped_resolver() {
        let app = app("chart");
        let tools = app.tools();
        let page = journal(&tools, 50, 1);
        assert_eq!((page["reset"].as_bool(), page["rows"].as_array().unwrap().len(), page["pid"].as_u64()), (Some(true), 0, Some(0)));
        assert!(chart(&tools, "2h").is_err());
        let chart = chart(&tools, "7d").unwrap();
        assert_eq!(chart["points"].as_array().unwrap().len(), 168);
        assert_eq!(chart["total"], 0);
        assert_eq!(clear_journal(&tools)["ok"], false, "резолвер не запущен");
        assert!(recent_events(&tools).is_empty());
    }

    // Живая сеть: запускается только явно — `cargo test dns_compare_live -- --ignored`
    #[test]
    #[ignore]
    fn compare_live() {
        let started = Instant::now();
        let result = compare();
        eprintln!("compare took {:?}\n{}", started.elapsed(), serde_json::to_string_pretty(&result).unwrap());
        let rows = result["rows"].as_array().unwrap();
        assert_eq!(rows.len(), PROVIDERS.len());
        for pair in rows.windows(2) {
            let (a, b) = (rank(&pair[0]), rank(&pair[1]));
            assert!(a >= b, "{:?} должен стоять не позже {:?}", pair[0], pair[1]);
        }
    }
}
