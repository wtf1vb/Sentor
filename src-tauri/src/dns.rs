// Sentor DNS — сторона основного процесса: состояние для интерфейса, правки
// конфига профилей (dns.json), журнал/график/события из резолвера по каналу
// управления (dnsengine) и замер провайдеров «Найти лучший DNS».
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::dnsconfig::{self as cfg, CATEGORIES, DnsConfig, Protocol, PROVIDERS, RULE_ALLOW, RULE_TEMP};
use crate::dnsengine;
use crate::dnsupstream::{self as up, Exchanger, Upstream};
use crate::logging::log_add;
use crate::state::AppState;
use crate::store;

pub const RANGES: [&str; 4] = ["1h", "24h", "7d", "30d"];

// Замок на файл dns.json для всего процесса: правки из интерфейса и со страницы
// блокировки (мост перехватчика, без AppState) не перетирают друг друга
static DNS_FILE: Mutex<()> = Mutex::new(());

// Замок на dns.json между процессами: резолвер (отдельный процесс) тоже правит
// файл. Это лок-файл рядом, открытый на Windows без совместного доступа. Если
// его не удалось взять за LOCK_WAIT, правку НЕ выполняем: иначе два
// read-modify-write шли бы параллельно и последний писатель терял бы изменения
// другого (правило «Разрешить» или сохранённый профиль исчезали бы молча).
const LOCK_WAIT: Duration = Duration::from_secs(2);

pub(crate) struct DnsFileGuard {
    // порядок полей = порядок освобождения: сначала файл, потом процессный замок,
    // иначе между ними другой поток увидел бы замок занятым самим собой
    _file: Option<std::fs::File>,
    _process: std::sync::MutexGuard<'static, ()>,
}

pub(crate) fn lock_dns_file(tools: &Path) -> Result<DnsFileGuard, String> {
    let process = DNS_FILE.lock().unwrap_or_else(|e| e.into_inner());
    let file = lock_across_processes(tools)?;
    Ok(DnsFileGuard { _process: process, _file: file })
}

#[cfg(windows)]
fn lock_across_processes(tools: &Path) -> Result<Option<std::fs::File>, String> {
    use std::os::windows::fs::OpenOptionsExt;
    // рядом с dns.json: dns.json → dns.lock
    let path = crate::paths::dns_config_path(tools).with_extension("lock");
    let started = Instant::now();
    loop {
        match std::fs::OpenOptions::new().create(true).read(true).write(true).share_mode(0).open(&path) {
            Ok(file) => return Ok(Some(file)),
            Err(_) if started.elapsed() < LOCK_WAIT => std::thread::sleep(Duration::from_millis(20)),
            Err(error) => {
                let message = format!(
                    "межпроцессный замок {} не получен за {:?}: {} — правка отменена, чтобы не потерять чужие изменения",
                    path.display(), LOCK_WAIT, error
                );
                log_add("adsdns", &message);
                return Err(message);
            }
        }
    }
}

#[cfg(not(windows))]
fn lock_across_processes(_tools: &Path) -> Result<Option<std::fs::File>, String> {
    Ok(None)
}

// ---------- события резолвера → общий журнал ----------

// (pid резолвера, id последнего перенесённого события) — ровно то, что ждёт
// Ring::after: «since = последний увиденный id», а не следующий
static EVENT_CURSOR: Mutex<(u64, u64)> = Mutex::new((0, 0));

// Резолвер — отдельный процесс: его сообщения приходят по каналу управления и
// попадают в общий журнал, чтобы быть видными в панели «Логи»
pub fn import_events(tools: &Path) {
    // Курсор читается и обновляется под замком, а сетевой запрос к резолверу
    // идёт БЕЗ него: иначе каждый опрос вкладки (на неотвечающем резолвере это
    // секунды) выстраивал бы остальные опросы в очередь на этом мьютексе.
    let (pid, since) = *EVENT_CURSOR.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(page) = dnsengine::request(tools, "log", &[("pid", json!(pid)), ("since", json!(since))]) else {
        return;
    };
    let new_pid = page["pid"].as_u64().unwrap_or(pid);
    let next = page["next"].as_u64().unwrap_or(since + 1);
    let same = new_pid == pid;
    let mut cursor = EVENT_CURSOR.lock().unwrap_or_else(|e| e.into_inner());
    // Пока шёл запрос, другой опрос уже перенёс эти строки: не дублируем
    if *cursor != (pid, since) {
        return;
    }
    let mut texts = Vec::new();
    if let Some(rows) = page["rows"].as_array() {
        for row in rows {
            let id = row["id"].as_u64().unwrap_or(0);
            // после reset сервер отдаёт и уже перенесённые строки
            if same && since != 0 && id <= since {
                continue;
            }
            if let Some(text) = row["text"].as_str() {
                texts.push(text.to_string());
            }
        }
    }
    // next от сервера — следующий свободный id; курсор хранит последний перенесённый
    *cursor = (new_pid, next.saturating_sub(1).max(if same { since } else { 0 }));
    drop(cursor);
    // Запись в журнал (диск) тоже без замка курсора
    for text in texts {
        log_add("adsdns", &text);
    }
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
    let mut action = POWER_ACTION.lock().unwrap_or_else(|e| e.into_inner());
    match action.as_ref().map(|at| at.elapsed()) {
        Some(elapsed) if elapsed < POWER_ACTION_MAX => true,
        Some(_) => {
            // истёкший маркер снимаем: иначе он висел бы до следующего действия
            *action = None;
            false
        }
        None => false,
    }
}

// foreign_dns() перечисляет адаптеры и читает реестр/netsh синхронно на каждый
// опрос вкладки; короткий кэш убирает лишние обращения, не скрывая смену DNS
static FOREIGN_DNS: Mutex<Option<(Instant, Option<String>)>> = Mutex::new(None);
const FOREIGN_DNS_TTL: Duration = Duration::from_secs(3);

fn foreign_dns_cached() -> Option<String> {
    // Проверка кэша под коротким замком; перечисление адаптеров и чтение
    // реестра (foreign_dns) идут БЕЗ него, иначе все опросы вкладки ждали бы
    // один медленный обход системы
    {
        let cache = FOREIGN_DNS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, value)) = cache.as_ref() {
            if at.elapsed() < FOREIGN_DNS_TTL {
                return value.clone();
            }
        }
    }
    let value = crate::adsdns::foreign_dns();
    *FOREIGN_DNS.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), value.clone()));
    value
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
        "custom": true,
    })
}

// Именованный свой сервер: адрес берётся из карточки dns.json
fn custom_server_json(server: &cfg::CustomServer) -> Value {
    json!({
        "id": server.id,
        "name": server.name,
        "desc": server.address,
        "color": "#abaec5",
        "logo": "+",
        "protocols": ["dns", "doh", "dot"],
        "ips": Vec::<&str>::new(),
        "custom": true,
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
                // список не распаковался: категория включена, но пуста
                "failed": list.and_then(|l| l["failed"].as_bool()).unwrap_or(false),
            })
        })
        .collect();
    let protocols: Vec<Value> = [Protocol::Dns, Protocol::Doh, Protocol::Dot].map(protocol_json).to_vec();
    // резолвер жив, а DNS адаптеров смотрит мимо него (переключить не удалось,
    // адаптер поднялся заново с чужим DNS): защита ничего не перехватывает
    let unswitched =
        running.then(|| foreign_dns_cached().map(|left| format!("DNS адаптеров не переключён: {}", left))).flatten();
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
        // встроенные провайдеры, «Свой DNS» (7) и именованные свои серверы по id
        "providers": PROVIDERS.iter().map(provider_json)
            .chain([custom_provider_json()])
            .chain(config.custom.iter().map(custom_server_json))
            .collect::<Vec<_>>(),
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
        let _guard = lock_dns_file(&tools)?;
        let mut config = DnsConfig::load(&tools);
        config.prune_rules(dnsengine::now_ms());
        change(&mut config)?;
        config.normalize();
        config.save(&tools)?;
    }
    // Перезагрузка может грузить списки (до 30 с): после сохранения и вне замка,
    // иначе другие правки и второй процесс ждали бы её.
    if let Err(error) = dnsengine::request(&tools, "reload", &[]) {
        if crate::adsdns::adsdns_running(&tools) {
            log_add("adsdns", &format!("резолвер не подтвердил применение правил: {}", error));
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

pub fn rename_profile(app: &AppState, index: usize, name: &str) -> Result<Value, String> {
    edit(app, |config| config.rename_profile(index, name))
}

pub fn delete_profile(app: &AppState, index: usize) -> Result<Value, String> {
    edit(app, |config| config.delete_profile(index))
}

pub fn set_filter(app: &AppState, index: usize, on: bool) -> Result<Value, String> {
    edit(app, |config| {
        let flag = config.profile_mut().filters.get_mut(index).ok_or("Такой категории нет")?;
        *flag = on;
        Ok(())
    })
}

// Провайдер и протокол для текущего профиля; address — только для своих серверов
pub fn set_server(app: &AppState, server: u8, protocol: &str, address: &str) -> Result<Value, String> {
    edit(app, |config| {
        let mut protocol = Protocol::parse(protocol).ok_or("Неизвестный протокол DNS")?;
        let mut address = address.trim().to_string();
        if server >= cfg::CUSTOM_BASE {
            // Выбор карточки без адреса: берём адрес и протокол из неё же
            let card = config.custom_server(server).ok_or("Такого DNS-сервера нет")?.clone();
            if address.is_empty() {
                protocol = card.protocol;
                address = card.address;
            }
        } else if server != cfg::CUSTOM_SERVER && !cfg::supports(server, protocol) {
            return Err("Этот провайдер не поддерживает такой протокол".into());
        }
        // Адрес своего сервера проверяется до сохранения: normalize починил бы
        // неверный адрес молчаливой заменой провайдера, а здесь нужна ошибка
        cfg::parse_target(server, protocol, &address)?;
        let profile = config.profile_mut();
        profile.server = server;
        profile.protocol = protocol;
        profile.address = address;
        Ok(())
    })
}

// Карточки своих DNS-серверов: те же проверки и сохранение, что у профилей
pub fn custom_add(app: &AppState, name: &str, protocol: &str, address: &str) -> Result<Value, String> {
    let protocol = Protocol::parse(protocol).ok_or("Неизвестный протокол DNS")?;
    edit(app, |config| config.add_custom(name, protocol, address).map(|_| ()))
}

pub fn custom_update(app: &AppState, id: u8, name: &str, protocol: &str, address: &str) -> Result<Value, String> {
    let protocol = Protocol::parse(protocol).ok_or("Неизвестный протокол DNS")?;
    edit(app, |config| config.update_custom(id, name, protocol, address))
}

pub fn custom_remove(app: &AppState, id: u8) -> Result<Value, String> {
    edit(app, |config| config.remove_custom(id))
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
    // Та же нормализация, что при вставке: иначе сырая строка не совпала бы с
    // сохранённым правилом и удаление молча ничего не сделало бы
    let domain = cfg::normalize_domain(domain).ok_or("Это не похоже на домен (например, example.com)")?;
    edit(app, |config| {
        if config.profile_mut().remove_rule(&domain) {
            Ok(())
        } else {
            Err(format!("Правила для {} нет", domain))
        }
    })
}

// «Разрешить» со страницы блокировки: тот же путь, что edit(), но AppState здесь
// нет — вызывается из моста перехватчика HTTPS. mode — RULE_ALLOW (пока единственный)
pub fn allow_domain(tools: &Path, domain: &str, mode: u8) -> Result<(), String> {
    if mode != RULE_ALLOW {
        return Err("Со страницы можно только разрешить домен".into());
    }
    let domain = cfg::normalize_domain(domain).ok_or("Это не похоже на домен (например, example.com)")?;
    {
        let _guard = lock_dns_file(tools)?;
        let mut config = DnsConfig::load(tools);
        config.prune_rules(dnsengine::now_ms());
        config.profile_mut().set_rule(&domain, RULE_ALLOW, dnsengine::now_ms());
        config.normalize();
        config.save(tools)?;
    }
    // Перезагрузка может грузить списки: после сохранения и вне замка
    if let Err(error) = dnsengine::request(tools, "reload", &[]) {
        if crate::adsdns::adsdns_running(tools) {
            log_add("adsdns", &format!("резолвер не подтвердил применение правил: {}", error));
        }
    }
    Ok(())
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
// Проверка одного сервера короче: хватает понять, отвечает ли он
const CHECK_REQUESTS: usize = 12; // запросов
const CHECK_PARALLEL: usize = 3; // одновременно
const CHECK_TIMEOUT: Duration = Duration::from_secs(2); // на попытку
const CHECK_DEADLINE: Duration = Duration::from_secs(5); // на весь замер

fn rounded(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

// Доля успешных от фактически выполненных запросов, %: дедлайн мог остановить
// замер раньше плана, и делить на план тогда нечестно
fn success_share(ok: usize, failed: usize) -> f64 {
    let attempts = ok + failed;
    if attempts == 0 {
        0.0
    } else {
        rounded(ok as f64 * 100.0 / attempts as f64)
    }
}

// Место в таблице: выше — надёжнее, при равенстве — быстрее
fn rank(row: &Value) -> (f64, f64) {
    (row["success"].as_f64().unwrap_or(0.0), -row["median"].as_f64().unwrap_or(f64::MAX))
}

// Строка сбоя в том же формате, что и удачный замер: интерфейс разбирает их одинаково
fn failed_row(id: u8, name: &str, protocol: &str, error: String) -> Value {
    json!({"id": id, "name": name, "protocol": protocol,
        "ok": 0, "failed": 0, "success": 0, "min": 0, "median": 0, "p95": 0, "max": 0, "error": error})
}

// Общий замер цели: requests запросов parallel потоками, каждая попытка не
// дольше timeout, весь замер не дольше deadline. Формат строки — как у DnsCompare.
fn bench_target(
    ex: &Exchanger,
    id: u8,
    name: &str,
    protocol: Protocol,
    target: cfg::Target,
    query: &[u8],
    requests: usize,
    parallel: usize,
    deadline: Duration,
    timeout: Duration,
) -> Value {
    let started = Instant::now();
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
        for _ in 0..parallel.max(1) {
            let (done, stop, samples, errors) = (&done, &stop, &samples, &errors);
            scope.spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let left = deadline.saturating_sub(started.elapsed());
                    if left.is_zero() || done.fetch_add(1, Ordering::Relaxed) >= requests {
                        return;
                    }
                    match ex.measure(&upstream, query, timeout.min(left)) {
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
    let success = success_share(ms.len(), errors.len());
    json!({
        "id": id,
        "name": name,
        "protocol": protocol.key().to_lowercase(),
        "ok": ms.len(),
        "failed": errors.len(),
        // доля успешных от фактически выполненных запросов, %
        "success": rounded(success),
        "min": rounded(pick(0.0)),
        "median": rounded(pick(0.5)),
        "p95": rounded(pick(0.95)),
        "max": rounded(pick(1.0)),
        "error": errors.first().cloned().unwrap_or_default(),
    })
}

// Задача сравнения: встроенный провайдер или «Свой DNS» активного профиля
struct CompareJob {
    id: u8,
    name: String,
    protocol: Protocol,
    target: cfg::Target,
}

// Что сравнивает «Найти лучший DNS»: все провайдеры таблицы, «Свой DNS»
// активного профиля и все именованные свои серверы. Mullvad и Quad9 не
// предлагают DoH (HTTP/2) — для них берётся DoT.
fn compare_targets(config: &DnsConfig) -> Vec<CompareJob> {
    let mut jobs = Vec::with_capacity(PROVIDERS.len() + 1 + config.custom.len());
    for provider in PROVIDERS {
        let protocol = provider.protocols.iter().copied().find(|p| p.encrypted()).unwrap_or(Protocol::Dns);
        if let Ok(target) = cfg::parse_target(provider.id, protocol, "") {
            jobs.push(CompareJob { id: provider.id, name: provider.name.to_string(), protocol, target });
        }
    }
    // Дедупликация по (протокол, адрес): одна и та же точка не меряется дважды —
    // ни между карточками, ни с «Своим DNS» активного профиля
    let mut seen: std::collections::HashSet<(&'static str, String)> = std::collections::HashSet::new();
    let profile = config.profile();
    if profile.server == cfg::CUSTOM_SERVER && !profile.address.trim().is_empty() {
        // Невалидный адрес не должен ломать сравнение провайдеров: просто пропускаем
        if let Ok(target) = cfg::parse_target(cfg::CUSTOM_SERVER, profile.protocol, &profile.address) {
            seen.insert((profile.protocol.key(), profile.address.trim().to_string()));
            jobs.push(CompareJob {
                id: cfg::CUSTOM_SERVER,
                name: format!("{} ({})", cfg::CUSTOM_PROVIDER_NAME, profile.address.trim()),
                protocol: profile.protocol,
                target,
            });
        }
    }
    for server in &config.custom {
        if let Ok(target) = cfg::parse_target(server.id, server.protocol, &server.address) {
            if seen.insert((server.protocol.key(), server.address.trim().to_string())) {
                jobs.push(CompareJob { id: server.id, name: server.name.clone(), protocol: server.protocol, target });
            }
        }
    }
    jobs
}

// Одна задача списка с параметрами «Найти лучший DNS»
fn bench(ex: &Exchanger, job: &CompareJob, query: &[u8]) -> Value {
    bench_target(ex, job.id, &job.name, job.protocol, job.target.clone(), query,
        COMPARE_REQUESTS, COMPARE_PARALLEL, COMPARE_DEADLINE, COMPARE_TIMEOUT)
}

// Проверка отдельного сервера из интерфейса: короткий замер в том же формате
// строки, что и «Найти лучший DNS». protocol приходит строкой, как из формы.
pub fn check_server(server: u8, protocol: &str, address: &str) -> Value {
    let name = if cfg::is_custom(server) {
        cfg::CUSTOM_PROVIDER_NAME.to_string()
    } else {
        cfg::provider(server).map(|p| p.name.to_string()).unwrap_or_else(|| "DNS".to_string())
    };
    let Some(parsed) = Protocol::parse(protocol) else {
        let unknown = protocol.trim().to_ascii_lowercase();
        return failed_row(server, &name, &unknown, "Неизвестный протокол DNS".into());
    };
    let target = match cfg::parse_target(server, parsed, address.trim()) {
        Ok(target) => target,
        Err(error) => return failed_row(server, &name, &parsed.key().to_lowercase(), error),
    };
    let query = up::build_query(0x5eed, "example.com", 1);
    let ex = Exchanger::with_pool(CHECK_PARALLEL + 1);
    bench_target(&ex, server, &name, parsed, target, &query,
        CHECK_REQUESTS, CHECK_PARALLEL, CHECK_DEADLINE, CHECK_TIMEOUT)
}

// Все задачи параллельно; в таблице первыми идут самые надёжные, при
// равенстве — с меньшей медианной задержкой.
pub fn compare() -> Value {
    let query = up::build_query(0x5eed, "example.com", 1);
    let ex = Exchanger::with_pool(COMPARE_PARALLEL + 2);
    // compare() не получает AppState: каталог и конфиг читаем сами, как dnsblock
    let tools = crate::paths::find_tools_dir();
    let jobs = compare_targets(&DnsConfig::load(&tools));
    let rows = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for job in &jobs {
            let (rows, ex, query) = (&rows, &ex, &query);
            scope.spawn(move || rows.lock().unwrap_or_else(|e| e.into_inner()).push(bench(ex, job, query)));
        }
    });
    let mut rows = rows.into_inner().unwrap_or_else(|e| e.into_inner());
    rows.sort_by(|a, b| rank(b).partial_cmp(&rank(a)).unwrap_or(std::cmp::Ordering::Equal));
    json!({"rows": rows, "requests": COMPARE_REQUESTS, "parallel": COMPARE_PARALLEL})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsconfig::{CustomServer, CUSTOM_BASE, CUSTOM_SERVER, RULE_BLOCK};

    // Маркер действия «тумблер защиты» глобальный: тесты, которые его ставят,
    // идут по очереди, иначе один видит хвост другого
    static POWER_TEST: Mutex<()> = Mutex::new(());

    fn power_test() -> std::sync::MutexGuard<'static, ()> {
        POWER_TEST.lock().unwrap_or_else(|e| e.into_inner())
    }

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
    fn removing_a_rule_needs_a_valid_existing_domain() {
        let app = app("remove");
        assert!(remove_rule(&app, "не домен").is_err(), "невалидный домен не удаляет сырую строку");
        assert!(remove_rule(&app, "missing.example").is_err(), "правила нет — это ошибка, а не тишина");
        set_rule(&app, "example.com", RULE_BLOCK).unwrap();
        assert!(remove_rule(&app, " Example.COM. ").is_ok(), "та же нормализация, что при вставке");
        assert!(DnsConfig::load(&app.tools()).profile().rules.is_empty());
    }

    #[test]
    fn success_share_counts_only_requests_actually_made() {
        assert_eq!(success_share(3, 1), 75.0);
        assert_eq!(success_share(1, 0), 100.0);
        assert_eq!(success_share(0, 0), 0.0);
    }

    #[test]
    fn the_config_lock_is_released_after_use() {
        let app = app("lock");
        let tools = app.tools();
        {
            let _guard = lock_dns_file(&tools).unwrap();
        }
        // Повторный захват того же файла не должен зависнуть
        let _guard = lock_dns_file(&tools).unwrap();
    }

    #[test]
    fn an_expired_power_marker_is_cleared_on_read() {
        let _power = power_test();
        let old = Instant::now().checked_sub(POWER_ACTION_MAX + Duration::from_secs(1)).unwrap();
        *POWER_ACTION.lock().unwrap() = Some(old);
        assert!(!power_action_in_flight());
        assert!(POWER_ACTION.lock().unwrap().is_none(), "истёкший маркер снят");
    }

    #[test]
    fn power_switch_follows_the_vpn_setting() {
        let _power = power_test();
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
        let _power = power_test();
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
        let _power = power_test();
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

    #[test]
    fn a_custom_profile_adds_its_server_to_the_compare_list() {
        // По умолчанию своего адреса нет: сравниваются только провайдеры таблицы
        let config = DnsConfig::default();
        assert_eq!(compare_targets(&config).len(), PROVIDERS.len());
        let mut config = DnsConfig::default();
        config.active = 4;
        let profile = config.profile_mut();
        profile.server = CUSTOM_SERVER;
        profile.protocol = Protocol::Doh;
        profile.address = "https://dns.example/dns-query".into();
        let jobs = compare_targets(&config);
        assert_eq!(jobs.len(), PROVIDERS.len() + 1);
        let custom = jobs.last().unwrap();
        assert_eq!((custom.id, custom.name.as_str(), custom.protocol), (CUSTOM_SERVER, "Свой DNS (https://dns.example/dns-query)", Protocol::Doh));
        assert_eq!((custom.target.host.as_str(), custom.target.port), ("dns.example", 443));
        // Невалидный или пустой адрес строку не добавляет, но и провайдеров не теряет
        config.profile_mut().address = "not a url".into();
        assert_eq!(compare_targets(&config).len(), PROVIDERS.len());
        config.profile_mut().address.clear();
        assert_eq!(compare_targets(&config).len(), PROVIDERS.len());
    }

    #[test]
    fn compare_includes_every_custom_server_and_deduplicates() {
        let mut config = DnsConfig::default();
        config.active = 4;
        config.custom = vec![
            CustomServer { id: CUSTOM_BASE, name: "Работа".into(), protocol: Protocol::Doh, address: "https://dns.example/dns-query".into() },
            CustomServer { id: CUSTOM_BASE + 1, name: "Дом".into(), protocol: Protocol::Dns, address: "192.0.2.53".into() },
            // Та же точка, что у id 7 активного профиля: вторая строка не нужна
            CustomServer { id: CUSTOM_BASE + 2, name: "Копия".into(), protocol: Protocol::Doh, address: "https://dns.example/dns-query".into() },
        ];
        let profile = config.profile_mut();
        profile.server = CUSTOM_SERVER;
        profile.protocol = Protocol::Doh;
        profile.address = "https://dns.example/dns-query".into();
        let jobs = compare_targets(&config);
        assert_eq!(jobs.len(), PROVIDERS.len() + 2, "id 7 и «Дом», дубли пропущены");
        let ids: Vec<u8> = jobs[PROVIDERS.len()..].iter().map(|job| job.id).collect();
        assert_eq!(ids, [CUSTOM_SERVER, CUSTOM_BASE + 1]);
        // Невалидная карточка не ломает список
        config.custom.push(CustomServer { id: CUSTOM_BASE + 3, name: "Плохая".into(), protocol: Protocol::Dns, address: "не адрес".into() });
        assert_eq!(compare_targets(&config).len(), PROVIDERS.len() + 2);
    }

    #[test]
    fn state_lists_custom_servers_after_the_builtin_and_id_seven() {
        let app = app("custom-state");
        let state = custom_add(&app, "Работа", "doh", "https://dns.example/dns-query").unwrap();
        let providers = state["providers"].as_array().unwrap();
        assert_eq!(providers.len(), PROVIDERS.len() + 2);
        assert_eq!(providers[7]["custom"], true, "id 7 тоже помечен как свой");
        let last = providers.last().unwrap();
        assert_eq!(
            (last["id"].as_u64().unwrap(), last["name"].as_str().unwrap()),
            (CUSTOM_BASE as u64, "Работа")
        );
        assert_eq!((last["desc"].as_str().unwrap(), last["custom"].as_bool().unwrap()), ("https://dns.example/dns-query", true));
        assert_eq!(last["protocols"], json!(["dns", "doh", "dot"]));
        assert_eq!(last["ips"], json!([]));
    }

    #[test]
    fn custom_server_commands_validate_and_save() {
        let app = app("custom-edit");
        let tools = app.tools();
        assert!(custom_add(&app, "", "dns", "192.0.2.1").is_err());
        assert!(custom_add(&app, "X", "quic", "192.0.2.1").is_err());
        assert!(custom_add(&app, "X", "dns", "не адрес").is_err());
        let state = custom_add(&app, "Работа", "doh", "https://dns.example/dns-query").unwrap();
        assert_eq!(state["providers"].as_array().unwrap().len(), PROVIDERS.len() + 2);
        assert!(custom_add(&app, "работа", "dns", "192.0.2.1").is_err(), "дубль имени без регистра");
        let id = DnsConfig::load(&tools).custom[0].id;
        // Выбор карточки без адреса копирует протокол и адрес в профиль
        let state = set_server(&app, id, "dns", "").unwrap();
        let profile = &state["profiles"][0];
        assert_eq!(
            (profile["server"].as_u64(), profile["protocol"].as_str(), profile["address"].as_str()),
            (Some(id as u64), Some("doh"), Some("https://dns.example/dns-query"))
        );
        // Карточки нет — понятная ошибка
        assert!(set_server(&app, id + 1, "dns", "").is_err());
        let state = custom_update(&app, id, "Дом", "dot", "dns.example").unwrap();
        assert_eq!(state["providers"].as_array().unwrap().last().unwrap()["name"], "Дом");
        let state = custom_remove(&app, id).unwrap();
        assert_eq!(state["providers"].as_array().unwrap().len(), PROVIDERS.len() + 1);
        // Профиль остался «Своим DNS» с прежним адресом
        assert_eq!(
            (state["profiles"][0]["server"].as_u64(), state["profiles"][0]["address"].as_str()),
            (Some(CUSTOM_SERVER as u64), Some("https://dns.example/dns-query"))
        );
    }

    #[test]
    fn check_server_rejects_bad_input_without_going_to_the_network() {
        let row = check_server(CUSTOM_SERVER, "quic", "dns.example");
        assert_eq!((row["id"].as_u64(), row["name"].as_str(), row["protocol"].as_str()), (Some(7), Some("Свой DNS"), Some("quic")));
        assert_eq!((row["ok"].as_u64(), row["success"].as_u64(), row["error"].as_str()), (Some(0), Some(0), Some("Неизвестный протокол DNS")));
        let row = check_server(CUSTOM_SERVER, "doh", "http://dns.example/q");
        assert_eq!(row["error"], "Адрес DoH начинается с https://");
        // Именованный свой сервер идёт по той же ветке parse_target
        let row = check_server(CUSTOM_BASE, "dns", "");
        assert_eq!((row["name"].as_str(), row["error"].as_str()), (Some("Свой DNS"), Some("Укажи адрес DNS-сервера")));
        let row = check_server(CUSTOM_BASE, "dns", "dns example");
        assert_eq!(row["error"], "В адресе не должно быть пробелов и служебных символов");
        let row = check_server(CUSTOM_BASE, "doh", "https://dns.example");
        assert_eq!(row["error"], "Укажи путь после имени, например /dns-query");
    }

    // Живая сеть: запускается только явно — `cargo test dns_compare_live -- --ignored`
    #[test]
    #[ignore]
    fn compare_live() {
        let started = Instant::now();
        let result = compare();
        eprintln!("compare took {:?}\n{}", started.elapsed(), serde_json::to_string_pretty(&result).unwrap());
        let rows = result["rows"].as_array().unwrap();
        // На боевой машине активный профиль может указывать на свой сервер
        let expected = compare_targets(&DnsConfig::load(&crate::paths::find_tools_dir())).len();
        assert_eq!(rows.len(), expected);
        for pair in rows.windows(2) {
            let (a, b) = (rank(&pair[0]), rank(&pair[1]));
            assert!(a >= b, "{:?} должен стоять не позже {:?}", pair[0], pair[1]);
        }
    }
}
