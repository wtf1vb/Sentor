// Sentor DNS — движок резолвера (тело процесса `sentor --adsdns`).
// Слушает 127.0.0.1/[::1]:53 и на каждый запрос решает: свои правила →
// включённые категории списков → «Блокировать всегда» из настроек VPN →
// цели CNAME в ответе апстрима. Остальное уходит в цепочку апстримов
// (dnsupstream). Журнал хранится только в памяти, на диск уходят одни счётчики
// для графика. Интерфейс общается с процессом через управляющий TCP-сокет на
// loopback: случайный порт и токен лежат в heartbeat-файле рядом с pid.
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::dnsconfig::{self as cfg, DnsConfig, Profile, ALWAYS_CATEGORY, RULES_CATEGORY};
use crate::dnsupstream::{self as up, Exchanger, Upstream};
use crate::logging::log_add;

const PORT: u16 = 53;
const JOURNAL_CAPACITY: usize = 2000;
// тестовый запрос приложения при включении защиты (adsdns::dns_probe): тот же
// идентификатор и имя. Резолвер узнаёт его по паре — в журнал и счётчики он
// не попадает: это проверка, что резолвер отвечает, а не запрос системы
pub const SELF_TEST_ID: u16 = 0x1234;
pub const SELF_TEST_NAME: &str = "google.com";
const EVENTS_CAPACITY: usize = 200;
const MAX_IN_FLIGHT: usize = 256;
const TICK: Duration = Duration::from_secs(2);
const PROBE_EVERY: Duration = Duration::from_secs(10);
const STATS_EVERY: Duration = Duration::from_secs(60);
const CONTROL_WAIT: Duration = Duration::from_secs(4);
// перезагрузка правил может грузить списки категорий — ждём её дольше
const CONTROL_RELOAD_WAIT: Duration = Duration::from_secs(30);
const CONTROL_LIMIT: u64 = 16 << 20;
const CONTROL_LINE: u64 = 64 << 10;

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

// ---------- вшитые списки категорий ----------

// Порядок как в dnsconfig::CATEGORIES[0..5]; «Мои правила» списка не имеют
pub const LIST_FILES: [&str; RULES_CATEGORY] = [
    "ads_multi_normal.lst.gz",
    "ads_multi_pro.lst.gz",
    "ads_tif.lst.gz",
    "ads_gambling.lst.gz",
    "ads_phishing.lst.gz",
];

pub struct DomainList {
    // арена: сами строки живут здесь, таблица хранит только ссылки на них
    #[allow(dead_code)]
    text: &'static str,
    set: HashSet<&'static str>,
}

impl DomainList {
    fn load(name: &'static str) -> DomainList {
        let data = crate::route_rules::embedded_list(name).unwrap_or_default();
        let raw: String = if name.ends_with(".gz") {
            let mut text = String::new();
            if flate2::read::GzDecoder::new(data).read_to_string(&mut text).is_err() {
                text.clear();
            }
            text
        } else {
            String::from_utf8_lossy(data).into_owned()
        };
        let text: &'static str = Box::leak(raw.into_boxed_str());
        DomainList { set: HashSet::from_iter(text.lines().filter(|line| !line.is_empty())), text }
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    // суффикс-матч: cdn.ads.example.com → ads.example.com → example.com
    pub fn contains(&self, host: &str) -> bool {
        let mut rest = host;
        loop {
            if self.set.contains(rest) {
                return true;
            }
            match rest.find('.') {
                Some(i) => rest = &rest[i + 1..],
                None => return false,
            }
        }
    }
}

static LISTS: [OnceLock<DomainList>; RULES_CATEGORY] =
    [OnceLock::new(), OnceLock::new(), OnceLock::new(), OnceLock::new(), OnceLock::new()];

// Список категории, если он уже загружен (грузится в фоне после старта сокетов)
pub fn category_list(category: usize) -> Option<&'static DomainList> {
    LISTS.get(category).and_then(|slot| slot.get())
}

pub fn load_category(category: usize) -> Option<&'static DomainList> {
    LISTS.get(category).map(|slot| slot.get_or_init(|| DomainList::load(LIST_FILES[category])))
}

// ---------- правила: профиль + «Блокировать всегда» + цепочка апстримов ----------

pub struct RuleSet {
    pub profile: Profile,
    pub logging: bool,
    pub upstreams: Vec<Upstream>,
    pub always: HashSet<String>,
}

impl RuleSet {
    pub fn build(tools: &Path) -> RuleSet {
        let config = DnsConfig::load(tools);
        let profile = config.profile().clone();
        // Исходные DNS адаптеров попадают в бэкап уже после старта резолвера —
        // поэтому набор правил пересобирается при изменении файлов
        let original = up::backup_dns(tools);
        RuleSet {
            upstreams: up::upstreams(&profile, &original),
            profile,
            logging: config.logging,
            always: always_list(tools),
        }
    }

    pub fn enabled(&self, category: usize) -> bool {
        self.profile.filters.get(category) == Some(&true)
    }

    // Загружает списки только включённых категорий
    fn preload(&self) {
        for category in 0..RULES_CATEGORY {
            if self.enabled(category) {
                load_category(category);
            }
        }
    }

    // Отличается ли новый набор от прежнего чем-то, кроме журналирования
    fn same(&self, other: &RuleSet) -> bool {
        self.profile == other.profile && self.always == other.always && self.upstreams == other.upstreams
    }

    // Категория, которой домен заблокирован: 0..4 — список, 5 — «Мои правила»,
    // 6 — «Блокировать всегда». None — пропускать.
    //
    // Своё правило точнее любого списка: «Разрешить» (в т.ч. временное)
    // открывает домен, который есть в списках и в «Блокировать всегда».
    // Список, ещё не загруженный после старта, считается пустым.
    pub fn decide(&self, host: &str, now: u64) -> Option<u8> {
        if self.enabled(RULES_CATEGORY) {
            if let Some(rule) = self.profile.rule_for(host, now) {
                let blocked = rule.mode != cfg::RULE_ALLOW && rule.mode != cfg::RULE_TEMP;
                return blocked.then_some(RULES_CATEGORY as u8);
            }
        }
        for category in 0..RULES_CATEGORY {
            if self.enabled(category) && category_list(category).is_some_and(|list| list.contains(host)) {
                return Some(category as u8);
            }
        }
        self.always_blocks(host).then_some(ALWAYS_CATEGORY)
    }

    fn always_blocks(&self, host: &str) -> bool {
        let mut rest = host;
        loop {
            if self.always.contains(rest) {
                return true;
            }
            match rest.find('.') {
                Some(i) => rest = &rest[i + 1..],
                None => return false,
            }
        }
    }
}

// «Блокировать всегда» из настроек VPN — тот же разбор строк, что и для
// маршрутизации: hosts-формат, «domain:», «*.», комментарии и CIDR отсеиваются
fn always_list(tools: &Path) -> HashSet<String> {
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase", default)]
    struct SettingsLite {
        route_block_custom: Option<String>,
    }
    let mut set = HashSet::new();
    let raw = std::fs::read_to_string(crate::paths::vpn_settings_path(tools)).unwrap_or_default();
    let Ok(settings) = serde_json::from_str::<SettingsLite>(&raw) else {
        return set;
    };
    for line in settings.route_block_custom.unwrap_or_default().lines() {
        let (domain, _) = crate::route_rules::route_parse_line(line);
        if !domain.is_empty() {
            set.insert(domain);
        }
    }
    set
}

// ---------- DNS-сообщения ----------

pub struct Question {
    pub domain: String,
    pub qend: usize, // конец секции Question в пакете (после QTYPE+QCLASS)
    pub qtype: u16,
}

// разбирает заголовок + первый вопрос; возвращает домен, qtype и смещение
// конца вопроса. Обрабатывает только запросы (QR=0) без сжатия в QNAME —
// у вопросов от Windows-резолвера его и не бывает.
pub fn parse_question(buf: &[u8]) -> Option<Question> {
    if buf.len() < 12 {
        return None;
    }
    let flags = ((buf[2] as u16) << 8) | buf[3] as u16;
    if flags & 0x8000 != 0 {
        return None; // QR=1 — это ответ, не запрос
    }
    let qd = ((buf[4] as u16) << 8) | buf[5] as u16;
    if qd == 0 {
        return None;
    }
    let mut i = 12;
    let mut labels: Vec<String> = Vec::new();
    loop {
        if i >= buf.len() || labels.len() > 12 {
            return None; // кривой пакет / петля
        }
        let len = buf[i] as usize;
        if len == 0 {
            i += 1;
            break;
        }
        if i + 1 + len > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[i + 1..i + 1 + len]).to_lowercase());
        i += 1 + len;
    }
    if i + 4 > buf.len() {
        return None;
    }
    let qtype = ((buf[i] as u16) << 8) | buf[i + 1] as u16;
    // i..i+2 = QTYPE, i+2..i+4 = QCLASS
    let domain = labels.join(".");
    if domain.is_empty() {
        return None;
    }
    Some(Question { domain, qend: i + 4, qtype })
}

// ответ на заблокированный домен: A → 0.0.0.0, AAAA → ::, остальное NXDOMAIN
pub fn blocked_response(req: &[u8], q: &Question) -> Vec<u8> {
    let rd = req[2] & 0x01;
    let is_a = q.qtype == 1;
    let is_aaaa = q.qtype == 28;
    let mut out = Vec::with_capacity(q.qend + 28);
    out.extend_from_slice(&req[0..2]); // ID
    out.push(0x80 | rd); // QR=1, RD из запроса
    if is_a || is_aaaa {
        out.push(0x80); // RA=1, RCODE=0
    } else {
        out.push(0x80 | 3); // RA=1, RCODE=3 (NXDOMAIN)
    }
    // полные 12 байт заголовка: QDCOUNT=1, AN/NS/AR=0. В прежнем блокировщике
    // поле ARCOUNT пропускалось: вопрос начинался на 2 байта раньше, а указатель
    // имени в ответе попадал в середину имени.
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&req[12..q.qend]); // вопрос целиком
    if is_a || is_aaaa {
        out[7] = 1; // ANCOUNT=1
        out.extend_from_slice(&[0xC0, 0x0C]); // указатель на имя из вопроса
        if is_a {
            out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 0, 0, 0, 0]);
        } else {
            out.extend_from_slice(&[0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
            out.extend_from_slice(&[0u8; 16]);
        }
    }
    out
}

// ---------- кольцевые буферы: журнал и события ----------

#[derive(Debug)]
pub struct Ring<T> {
    pub rows: VecDeque<T>,
    pub next: u64,
    capacity: usize,
}

impl<T> Ring<T> {
    fn new(capacity: usize) -> Self {
        Ring { rows: VecDeque::with_capacity(capacity), next: 1, capacity }
    }

    // id растут подряд; вытесненные строки видно по разрыву между id
    fn push_with(&mut self, make: impl FnOnce(u64) -> T) {
        let id = self.next;
        self.next += 1;
        if self.rows.len() == self.capacity {
            self.rows.pop_front();
        }
        self.rows.push_back(make(id));
    }

    fn clear(&mut self) {
        self.rows.clear();
    }
}

impl<T: Clone> Ring<T> {
    // id первого элемента = next − сколько помещается
    fn first(&self) -> u64 {
        self.next - self.rows.len() as u64
    }

    // Строки после since; reset = клиент отстал больше, чем вмещает буфер,
    // и ему нужно заменить всё, что он показывал
    fn after(&self, since: u64) -> (Vec<T>, bool) {
        if self.rows.is_empty() || since == 0 || since < self.first().saturating_sub(1) {
            return (self.rows.iter().cloned().collect(), true);
        }
        // строки упорядочены по id — хвост после since
        let skip = since.saturating_add(1).saturating_sub(self.first()).min(self.rows.len() as u64) as usize;
        (self.rows.iter().skip(skip).cloned().collect(), false)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Entry {
    pub id: u64,
    pub at: u64, // unix ms
    pub domain: String,
    pub qtype: String,
    pub blocked: bool,
    pub category: Option<u8>,
    pub ms: u32,
    // заблокирован по цели CNAME из ответа — здесь её имя
    pub via: Option<String>,
}

// Строка журнала процесса: резолвер — отдельный процесс, его log_add никто не
// видит, поэтому события уходят в основной процесс через канал управления
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Event {
    pub id: u64,
    pub text: String,
}

// ---------- счётчики для графика ----------

const MINUTE_MS: u64 = 60_000;
const MINUTE_KEEP: usize = 60; // закрытых минут для графика «1 час»
const QUARTER_KEEP: u64 = 4 * 48; // четвертей часа (48 часов)
const HOUR_KEEP: u64 = 24 * 32; // часов (32 дня)

// Суммы [всего, заблокировано] по четвертям часа и по часам; единственное,
// что пишется на диск (dns_stats.json) — доменов там нет
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Buckets {
    #[serde(default)]
    pub quarter: BTreeMap<u64, [u64; 2]>,
    #[serde(default)]
    pub hour: BTreeMap<u64, [u64; 2]>,
}

pub struct Stats {
    minute: u64, // текущая (незакрытая) минута, unix; 0 = запросов ещё не было
    cur: [u64; 2],
    minutes: VecDeque<(u64, [u64; 2])>,
    buckets: Buckets,
    dirty: bool,
    saved: Instant,
}

pub struct Series {
    pub range: String,
    // [всего, заблокировано] на каждый столбец, слева самый старый
    pub points: Vec<[u64; 2]>,
    pub total: u64,
    pub blocked: u64,
}

fn sum(a: [u64; 2], b: [u64; 2]) -> [u64; 2] {
    [a[0] + b[0], a[1] + b[1]]
}

impl Stats {
    fn new() -> Self {
        Stats { minute: 0, cur: [0, 0], minutes: VecDeque::new(), buckets: Buckets::default(), dirty: false, saved: Instant::now() }
    }

    fn load(path: &Path) -> Stats {
        let mut stats = Stats::new();
        if let Ok(data) = std::fs::read(path) {
            if let Ok(buckets) = serde_json::from_slice::<Buckets>(&data) {
                stats.buckets = buckets;
                stats.prune(now_ms() / MINUTE_MS);
            }
        }
        stats
    }

    fn add(&mut self, minute: u64, blocked: bool) {
        if self.minute != minute {
            self.close(minute);
        }
        self.cur[0] += 1;
        if blocked {
            self.cur[1] += 1;
        }
        self.dirty = true;
    }

    // Минута закончилась: её счётчик уходит в график «1 час» и сворачивается
    // в четверть и час
    fn close(&mut self, minute: u64) {
        if self.minute != 0 {
            self.minutes.push_back((self.minute, self.cur));
            if self.minutes.len() > MINUTE_KEEP {
                self.minutes.pop_front();
            }
            let quarter = self.buckets.quarter.entry(self.minute / 15).or_default();
            *quarter = sum(*quarter, self.cur);
            let hour = self.buckets.hour.entry(self.minute / 60).or_default();
            *hour = sum(*hour, self.cur);
        }
        self.prune(minute);
        self.minute = minute;
        self.cur = [0, 0];
    }

    fn prune(&mut self, minute: u64) {
        let quarter = minute / 15;
        self.buckets.quarter.retain(|key, _| key + QUARTER_KEEP > quarter);
        let hour = minute / 60;
        self.buckets.hour.retain(|key, _| key + HOUR_KEEP > hour);
    }

    fn at_minute(&self, minute: u64) -> [u64; 2] {
        if minute == self.minute {
            return self.cur;
        }
        self.minutes.iter().rev().find(|(key, _)| *key == minute).map(|(_, value)| *value).unwrap_or([0, 0])
    }

    fn at_quarter(&self, quarter: u64) -> [u64; 2] {
        let mut value = self.buckets.quarter.get(&quarter).copied().unwrap_or([0, 0]);
        if self.minute / 15 == quarter {
            value = sum(value, self.cur);
        }
        value
    }

    fn at_hour(&self, hour: u64) -> [u64; 2] {
        let mut value = self.buckets.hour.get(&hour).copied().unwrap_or([0, 0]);
        if self.minute / 60 == hour {
            value = sum(value, self.cur);
        }
        value
    }

    // Точки для графика: «1h» — 60 минут, «24h» — 96 четвертей, «7d» — 168 часов,
    // «30d» — 30 дней; последний столбец — текущий, ещё неполный
    pub fn series(&self, range: &str, now_minute: u64) -> Result<Series, String> {
        let points: Vec<[u64; 2]> = match range {
            "1h" => (now_minute.saturating_sub(59)..=now_minute).map(|m| self.at_minute(m)).collect(),
            "24h" => ((now_minute / 15).saturating_sub(95)..=now_minute / 15).map(|q| self.at_quarter(q)).collect(),
            "7d" => ((now_minute / 60).saturating_sub(167)..=now_minute / 60).map(|h| self.at_hour(h)).collect(),
            "30d" => ((now_minute / 1440).saturating_sub(29)..=now_minute / 1440)
                .map(|day| (day * 24..day * 24 + 24).fold([0, 0], |acc, hour| sum(acc, self.at_hour(hour))))
                .collect(),
            _ => return Err("неизвестный диапазон графика".into()),
        };
        let total = points.iter().map(|point| point[0]).sum();
        let blocked = points.iter().map(|point| point[1]).sum();
        Ok(Series { range: range.to_string(), points, total, blocked })
    }

    fn save(&mut self, path: &Path, force: bool) {
        if !self.dirty || (!force && self.saved.elapsed() < STATS_EVERY) {
            return;
        }
        self.prune(self.minute.max(1));
        match crate::store::atomic_write_json(path, &self.buckets) {
            Ok(()) => {
                self.dirty = false;
                self.saved = Instant::now();
            }
            Err(error) => log_add("adsdns", &format!("счётчики графика не записаны: {}", error)),
        }
    }
}

// ---------- состояние канала к апстриму ----------

// Какой апстрим ответил на последний запрос: secure — выбранный шифрованный,
// plain — выбранный обычный, degraded — резервный (выбранный не ответил)
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Link {
    pub mode: &'static str,
    tier: u8,
    upstream: String,
    ms: u32,
    at: u64, // unix ms последнего запроса
}

impl Link {
    fn after(rules: &RuleSet, outcome: &up::Outcome) -> Link {
        let upstream = rules.upstreams.get(outcome.index);
        let tier = upstream.map(|u| u.tier).unwrap_or(0);
        let mode = match (tier, rules.profile.protocol.encrypted()) {
            (0, true) => "secure",
            (0, false) => "plain",
            _ => "degraded",
        };
        Link {
            mode,
            tier,
            upstream: upstream.map(|u| u.label.clone()).unwrap_or_default(),
            ms: outcome.elapsed.as_millis().min(u32::MAX as u128) as u32,
            at: now_ms(),
        }
    }
}

// ---------- движок ----------

struct InFlight<'a>(&'a AtomicUsize);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

// (время изменения, размер) трёх файлов, из которых собираются правила
type Stamp = (Option<(u64, u64)>, Option<(u64, u64)>, Option<(u64, u64)>);

// Время изменения — в наносекундах: два сохранения подряд различаются и тогда,
// когда размер файла не изменился (NTFS различает 100 нс)
fn file_stamp(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    let nanos = modified.as_secs() * 1_000_000_000 + modified.subsec_nanos() as u64;
    Some((nanos, meta.len()))
}

pub struct Engine {
    tools: PathBuf,
    stats_path: PathBuf,
    ex: Exchanger,
    rules: RwLock<Arc<RuleSet>>,
    journal: Mutex<Ring<Entry>>,
    events: Mutex<Ring<Event>>,
    stats: Mutex<Stats>,
    link: RwLock<Link>,
    logging: AtomicBool,
    ready: AtomicBool, // списки включённых категорий загружены
    stamp: Mutex<Stamp>,
    reload_lock: Mutex<()>,
    probing: AtomicBool,
    in_flight: AtomicUsize,
    // проверять новый сервер при применении правил; включается в теле процесса
    // резолвера — тесты работают без сети
    warm_up_on_reload: AtomicBool,
}

impl Engine {
    pub fn new(tools: PathBuf) -> Engine {
        let stats_path = crate::paths::dns_stats_path(&tools);
        // Конфиг и «Блокировать всегда» читаются сразу (миллисекунды), списки
        // категорий грузятся в фоне — сокеты должны начать слушать как можно раньше
        let rules = RuleSet::build(&tools);
        let logging = rules.logging;
        Engine {
            rules: RwLock::new(Arc::new(rules)),
            stats: Mutex::new(Stats::load(&stats_path)),
            stats_path,
            ex: Exchanger::new(),
            journal: Mutex::new(Ring::new(JOURNAL_CAPACITY)),
            events: Mutex::new(Ring::new(EVENTS_CAPACITY)),
            link: RwLock::new(Link::default()),
            logging: AtomicBool::new(logging),
            ready: AtomicBool::new(false),
            stamp: Mutex::new((None, None, None)),
            reload_lock: Mutex::new(()),
            probing: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            warm_up_on_reload: AtomicBool::new(false),
            tools,
        }
    }

    fn event(&self, text: &str) {
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        let line = format!("{} {}", chrono::Local::now().format("%H:%M:%S"), text);
        self.events.lock().unwrap_or_else(|e| e.into_inner()).push_with(|id| Event { id, text: line.clone() });
        log_add("adsdns", text);
    }

    fn set_logging(&self, on: bool) {
        self.logging.store(on, Ordering::Relaxed);
        if !on {
            // Выключенный журнал не хранит ничего: уже набранное стирается
            self.journal.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }

    // Подмена набора правил: конфиг + «Блокировать всегда» + цепочка апстримов
    fn install(&self, rules: Arc<RuleSet>) {
        *self.rules.write().unwrap_or_else(|e| e.into_inner()) = rules;
    }

    fn stamp_of_files(&self) -> Stamp {
        (
            file_stamp(&crate::paths::dns_config_path(&self.tools)),
            file_stamp(&crate::paths::vpn_settings_path(&self.tools)),
            file_stamp(&crate::paths::adsdns_backup_file(&self.tools)),
        )
    }

    // Пересобрать правила и загрузить списки включённых категорий. try_only:
    // идёт чужая перезагрузка — не ждём, в следующий раз попробуем снова
    fn reload(&self, force: bool, try_only: bool) -> bool {
        let guard = if try_only { self.reload_lock.try_lock().ok() } else { Some(self.reload_lock.lock().unwrap_or_else(|e| e.into_inner())) };
        let Some(_guard) = guard else { return false };
        let stamp = self.stamp_of_files();
        if !force && stamp == *self.stamp.lock().unwrap_or_else(|e| e.into_inner()) {
            return false;
        }
        let started = Instant::now();
        let fresh = Arc::new(RuleSet::build(&self.tools));
        fresh.preload();
        let previous = self.rules.read().unwrap_or_else(|e| e.into_inner()).clone();
        self.set_logging(fresh.logging);
        self.install(Arc::clone(&fresh));
        // Другая цепочка апстримов: состояние канала относилось к прежней —
        // вкладка покажет «—», пока через новый сервер не пройдёт запрос
        self.ready.store(true, Ordering::Release);
        *self.stamp.lock().unwrap_or_else(|e| e.into_inner()) = stamp;
        let lists = (0..RULES_CATEGORY).filter(|c| fresh.enabled(*c)).count();
        if force || !fresh.same(&previous) {
            let always = format!("{} в «Блокировать всегда»", plural(fresh.always.len(), "домен", "домена", "доменов"));
            self.event(&format!(
                "правила применены: профиль «{}», {}, {}, {} ({})",
                fresh.profile.name,
                plural(lists, "список", "списка", "списков"),
                always,
                plural(fresh.upstreams.len(), "апстрим", "апстрима", "апстримов"),
                elapsed_ms(started)
            ));
        }
        // Другая цепочка апстримов: состояние канала относилось к прежней —
        // пока через новый сервер не пройдёт запрос, вкладка покажет «—»
        if fresh.upstreams != previous.upstreams {
            *self.link.write().unwrap_or_else(|e| e.into_inner()) = Link::default();
            if self.warm_up_on_reload.load(Ordering::Relaxed) {
                self.warm_up(&fresh);
            }
        }
        true
    }

    // Сбои апстримов из обменов — в события
    fn take_notes(&self) {
        for note in self.ex.take_notes() {
            self.event(&note);
        }
    }

    // Новый сервер проверяется сразу при применении, а не первым же запросом
    // пользователя: неработающий попадает под предохранитель, соединение с
    // работающим прогревается, вкладка получает состояние канала с ответом.
    // Только выбранный сервер и его обычный DNS: на все резервы ушло бы время,
    // когда сети нет вовсе.
    fn warm_up(&self, rules: &RuleSet) {
        let head: Vec<Upstream> = rules.upstreams.iter().filter(|u| u.tier <= 1).cloned().collect();
        if head.is_empty() {
            return;
        }
        let outcome = self.ex.exchange(&head, &up::build_query(0x5eed, "example.com", 1));
        self.take_notes();
        if let Some(outcome) = outcome {
            self.note_link(rules, &outcome);
        }
    }

    // tick основного потока резолвера: подмеченные изменения файлов, фоновая
    // проверка пропущенных апстримов, запись счётчиков. Heartbeat живёт в
    // своём потоке — перезагрузка больших списков его не задерживает.
    fn tick_loop(self: Arc<Self>) -> ! {
        let mut probed = Instant::now() - PROBE_EVERY;
        loop {
            self.reload(false, true);
            if probed.elapsed() >= PROBE_EVERY && !self.probing.swap(true, Ordering::Relaxed) {
                probed = Instant::now();
                let penalized = self.ex.penalized();
                let pending: Vec<Upstream> = self.rules.read().unwrap_or_else(|e| e.into_inner())
                    .upstreams.iter().filter(|u| penalized.contains(&u.key())).cloned().collect();
                if pending.is_empty() {
                    self.probing.store(false, Ordering::Relaxed);
                } else {
                    let engine = self.clone();
                    std::thread::spawn(move || {
                        for up in pending {
                            engine.ex.probe(&up);
                        }
                        engine.take_notes();
                        engine.probing.store(false, Ordering::Relaxed);
                    });
                }
            }
            if let Ok(mut stats) = self.stats.try_lock() {
                stats.save(&self.stats_path, false);
            }
            self.take_notes();
            std::thread::sleep(TICK);
        }
    }

    // Один запрос: ответ или None (некуда переслать / пакет битый / перегрузка)
    pub fn handle(&self, req: &[u8]) -> Option<Vec<u8>> {
        let q = parse_question(req)?;
        if self.in_flight.fetch_add(1, Ordering::Relaxed) >= MAX_IN_FLIGHT {
            self.in_flight.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        let _guard = InFlight(&self.in_flight);
        let started = Instant::now();
        let now = now_ms();
        let rules = self.rules.read().unwrap_or_else(|e| e.into_inner()).clone();
        let (response, category, via) = match rules.decide(&q.domain, now) {
            Some(category) => (blocked_response(req, &q), Some(category), None),
            None => {
                let outcome = self.ex.exchange(&rules.upstreams, req)?;
                self.take_notes();
                self.note_link(&rules, &outcome);
                // Списки новых версий рассчитаны на блокировку цели CNAME
                let hit = up::cname_targets(&outcome.response)
                    .into_iter()
                    .find_map(|target| rules.decide(&target, now).map(|category| (category, target)));
                match hit {
                    Some((category, target)) => (blocked_response(req, &q), Some(category), Some(target)),
                    None => (outcome.response, None, None),
                }
            }
        };
        let ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
        // собственная проверка приложения — не запрос системы
        if up::query_id(req) == Some(SELF_TEST_ID) && q.domain == SELF_TEST_NAME {
            return Some(response);
        }
        self.record(&q, category, via, ms);
        Some(response)
    }

    // Куда ушёл последний запрос; смена режима попадает в события один раз.
    // Возврат на выбранный сервер — событие только после сбоя: первый запрос
    // только что запущенного резолвера не «возвращение»
    fn note_link(&self, rules: &RuleSet, outcome: &up::Outcome) {
        let next = Link::after(rules, outcome);
        let mut link = self.link.write().unwrap_or_else(|e| e.into_inner());
        if next.mode != link.mode {
            match (next.mode, link.mode) {
                // причина сбоя написана строкой выше — сообщением самого обмена
                ("degraded", _) => self.event(&format!(
                    "{} не отвечает — запросы временно идут через {}",
                    if rules.profile.protocol.encrypted() { "шифрованный DNS" } else { "выбранный DNS-сервер" },
                    next.upstream
                )),
                ("secure", "degraded") => self.event("выбранный шифрованный DNS снова отвечает"),
                ("plain", "degraded") => self.event("выбранный DNS-сервер снова отвечает"),
                _ => {}
            }
        }
        *link = next;
    }

    fn record(&self, q: &Question, category: Option<u8>, via: Option<String>, ms: u32) {
        let now = now_ms();
        self.stats.lock().unwrap_or_else(|e| e.into_inner()).add(now / MINUTE_MS, category.is_some());
        if self.logging.load(Ordering::Relaxed) {
            self.journal.lock().unwrap_or_else(|e| e.into_inner()).push_with(|id| Entry {
                id,
                at: now,
                domain: q.domain.clone(),
                qtype: up::qtype_name(q.qtype),
                blocked: category.is_some(),
                category,
                ms,
                via,
            });
        }
    }

    fn snapshot(&self) -> Value {
        let rules = self.rules.read().unwrap_or_else(|e| e.into_inner()).clone();
        let penalized = self.ex.penalized();
        let lists = (0..RULES_CATEGORY)
            .map(|category| json!({
                "enabled": rules.enabled(category),
                "loaded": category_list(category).is_some(),
                "size": category_list(category).map(DomainList::len).unwrap_or(0),
            }))
            .collect::<Vec<_>>();
        let upstreams = rules.upstreams
            .iter()
            .map(|u| json!({
                "label": u.label,
                "tier": u.tier,
                "transport": format!("{:?}", u.transport).to_lowercase(),
                "penalized": penalized.contains(&u.key()),
            }))
            .collect::<Vec<_>>();
        let journal = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        json!({
            "ok": true,
            "pid": std::process::id(),
            "logging": self.logging.load(Ordering::Relaxed),
            "ready": self.ready.load(Ordering::Acquire),
            "link": *self.link.read().unwrap_or_else(|e| e.into_inner()),
            "lists": lists,
            "always": rules.always.len(),
            "upstreams": upstreams,
            "journal": {"count": journal.rows.len(), "next": journal.next},
        })
    }

    // Курсор клиента действует, только пока это тот же процесс: у нового id
    // начинаются с 1, и клиент получает всё заново
    fn cursor(&self, request: &Value) -> u64 {
        let same = request.get("pid").and_then(Value::as_u64) == Some(std::process::id() as u64);
        if same {
            request.get("since").and_then(Value::as_u64).unwrap_or(0)
        } else {
            0
        }
    }

    // Управляющий сокет: одна команда — JSON в одной строке, ответ так же
    fn control(&self, request: &Value, token: &str) -> Value {
        if request.get("token").and_then(Value::as_str) != Some(token) {
            return json!({"ok": false, "error": "неверный токен"});
        }
        match request.get("cmd").and_then(Value::as_str).unwrap_or("") {
            "state" => self.snapshot(),
            "journal" => {
                let since = self.cursor(request);
                let journal = self.journal.lock().unwrap_or_else(|e| e.into_inner());
                let (rows, reset) = journal.after(since);
                json!({"ok": true, "reset": reset, "rows": rows, "next": journal.next, "pid": std::process::id()})
            }
            "log" => {
                let since = self.cursor(request);
                let events = self.events.lock().unwrap_or_else(|e| e.into_inner());
                let (rows, _) = events.after(since);
                json!({"ok": true, "rows": rows, "next": events.next, "pid": std::process::id()})
            }
            "clear" => {
                self.journal.lock().unwrap_or_else(|e| e.into_inner()).clear();
                json!({"ok": true})
            }
            "chart" => {
                let range = request.get("range").and_then(Value::as_str).unwrap_or("1h");
                match self.stats.lock().unwrap_or_else(|e| e.into_inner()).series(range, now_ms() / MINUTE_MS) {
                    Ok(series) => json!({
                        "ok": true, "range": series.range, "points": series.points,
                        "total": series.total, "blocked": series.blocked,
                    }),
                    Err(error) => json!({"ok": false, "error": error}),
                }
            }
            "reload" => {
                self.reload(true, false);
                self.snapshot()
            }
            "logging" => {
                let on = request.get("on").and_then(Value::as_bool).unwrap_or(false);
                self.set_logging(on);
                json!({"ok": true, "logging": on})
            }
            other => json!({"ok": false, "error": format!("неизвестная команда {}", other)}),
        }
    }
}

fn elapsed_ms(from: Instant) -> u128 {
    from.elapsed().as_millis()
}

// «1 список, 2 списка, 5 списков» для строк журнала
fn plural(count: usize, one: &str, few: &str, many: &str) -> String {
    let (tail, hundred) = (count % 10, count % 100);
    let word = if tail == 1 && hundred != 11 {
        one
    } else if (2..=4).contains(&tail) && !(12..=14).contains(&hundred) {
        few
    } else {
        many
    };
    format!("{} {}", count, word)
}

// ---------- серверы ----------

fn serve_udp(sock: UdpSocket, engine: Arc<Engine>) {
    let sock = Arc::new(sock);
    let mut buf = [0u8; 4096];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf) else { continue };
        if n < 12 {
            continue;
        }
        // каждый запрос в своём потоке: медленный апстрим не задерживает
        // остальные запросы (обмен — до нескольких секунд на всю цепочку)
        let req = buf[..n].to_vec();
        let engine = engine.clone();
        let sock = sock.clone();
        std::thread::spawn(move || {
            if let Some(resp) = engine.handle(&req) {
                let _ = sock.send_to(&resp, peer);
            }
        });
    }
}

// DNS over TCP (Windows-резолвер ретраит по TCP при TC-флаге: без этого
// «большие» ответы отваливались бы)
fn serve_tcp(listener: TcpListener, engine: Arc<Engine>) {
    for stream in listener.incoming().flatten() {
        let engine = engine.clone();
        std::thread::spawn(move || {
            let mut s = stream;
            let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(4)));
            let mut len2 = [0u8; 2];
            if s.read_exact(&mut len2).is_err() {
                return;
            }
            let n = ((len2[0] as usize) << 8) | len2[1] as usize;
            if n == 0 || n > 8192 {
                return;
            }
            let mut req = vec![0u8; n];
            if s.read_exact(&mut req).is_err() {
                return;
            }
            let Some(resp) = engine.handle(&req) else { return };
            if resp.len() > 0xFFFF {
                return;
            }
            let mut out = Vec::with_capacity(resp.len() + 2);
            out.push((resp.len() >> 8) as u8);
            out.push(resp.len() as u8);
            out.extend_from_slice(&resp);
            let _ = s.write_all(&out);
        });
    }
}

fn control_loop(listener: TcpListener, engine: Arc<Engine>, token: String) {
    for stream in listener.incoming().flatten() {
        let engine = engine.clone();
        let token = token.clone();
        std::thread::spawn(move || {
            let mut stream = stream;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let answer = match read_line(&stream) {
                Some(line) => match serde_json::from_str::<Value>(&line) {
                    Ok(request) => engine.control(&request, &token),
                    Err(_) => json!({"ok": false, "error": "ожидается одна строка JSON"}),
                },
                None => json!({"ok": false, "error": "пустой запрос"}),
            };
            let _ = writeln!(stream, "{}", answer);
        });
    }
}

// Одна строка команды; длиннее CONTROL_LINE байт не читаем
fn read_line(stream: &TcpStream) -> Option<String> {
    let mut reader = BufReader::new(stream.try_clone().ok()?).take(CONTROL_LINE + 1);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    (line.ends_with('\n') && line.len() as u64 <= CONTROL_LINE).then_some(line)
}

// ---------- клиент канала управления (основной процесс) ----------

// График без работающего резолвера — по счётчикам на диске: защита выключена,
// а история за часы и дни всё равно показывается (текущие четверть и час —
// только то, что успело сохраниться)
pub fn stored_chart(tools: &Path, range: &str) -> Result<Value, String> {
    let series = Stats::load(&crate::paths::dns_stats_path(tools)).series(range, now_ms() / MINUTE_MS)?;
    Ok(json!({"range": series.range, "points": series.points, "total": series.total, "blocked": series.blocked}))
}

// Запрос к резолверу: порт и токен берутся из его heartbeat-файла
pub fn request(tools: &Path, command: &str, args: &[(&str, Value)]) -> Result<Value, String> {
    let (port, token) = crate::adsdns::control_endpoint(tools).ok_or("DNS-резолвер не запущен")?;
    request_at(port, &token, command, args)
}

pub fn request_at(port: u16, token: &str, command: &str, args: &[(&str, Value)]) -> Result<Value, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("DNS-резолвер не отвечает: {}", e))?;
    let wait = if command == "reload" { CONTROL_RELOAD_WAIT } else { CONTROL_WAIT };
    stream.set_read_timeout(Some(wait)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(wait)).map_err(|e| e.to_string())?;
    let mut request = json!({"token": token, "cmd": command});
    for (key, value) in args {
        request[key] = value.clone();
    }
    writeln!(stream, "{}", request).map_err(|e| format!("DNS-резолвер не отвечает: {}", e))?;
    let mut line = String::new();
    BufReader::new(stream)
        .take(CONTROL_LIMIT)
        .read_line(&mut line)
        .map_err(|e| format!("DNS-резолвер не ответил: {}", e))?;
    let value: Value =
        serde_json::from_str(line.trim()).map_err(|e| format!("ответ DNS-резолвера не разобран: {}", e))?;
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        return Ok(value);
    }
    Err(value.get("error").and_then(Value::as_str).unwrap_or("DNS-резолвер вернул ошибку").to_string())
}

// ---------- тело процесса sentor.exe --adsdns <toolsDir> ----------

// Причина, по которой резолвер не смог стартовать, — в файл: из уже мёртвого
// процесса её иначе не узнать. None — старт удался, заметка стирается.
fn note_startup(tools: &Path, text: Option<&str>) {
    let path = crate::paths::adsdns_last_error_file(tools);
    match text {
        Some(text) => {
            let line = format!("{} {}\n", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"), text);
            let _ = std::fs::write(&path, line);
        }
        None => {
            let _ = std::fs::remove_file(&path);
        }
    }
}

pub fn run(tools: PathBuf) {
    // Управляющий сокет — первым: порт и токен нужны в каждом heartbeat
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(listener) => listener,
        Err(e) => {
            note_startup(&tools, Some(&format!("управляющий сокет не открыт: {}", e)));
            return;
        }
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let token = uuid::Uuid::new_v4().simple().to_string();

    let engine = Arc::new(Engine::new(tools.clone()));
    engine.warm_up_on_reload.store(true, Ordering::Relaxed);
    let mut udp = Vec::new();
    match UdpSocket::bind(("127.0.0.1", PORT)) {
        Ok(s) => udp.push(s),
        Err(e) => engine.event(&format!("127.0.0.1:53 не занять: {}", e)),
    }
    match UdpSocket::bind(("[::1]", PORT)) {
        Ok(s) => udp.push(s),
        Err(e) => engine.event(&format!("[::1]:53 не занять: {}", e)),
    }
    if udp.is_empty() {
        let reason = "порт 53 на 127.0.0.1 и [::1] занят другим процессом (своя DNS-программа или второй запущенный Sentor)";
        engine.event(&format!("{} — резолвер не поднялся", reason));
        note_startup(&tools, Some(reason));
        return;
    }
    note_startup(&tools, None);
    {
        let engine = engine.clone();
        let control = token.clone();
        std::thread::spawn(move || control_loop(listener, engine, control));
    }
    for addr in ["127.0.0.1:53", "[::1]:53"] {
        match TcpListener::bind(addr) {
            Ok(l) => {
                let engine = engine.clone();
                std::thread::spawn(move || serve_tcp(l, engine));
            }
            Err(e) => engine.event(&format!("TCP {}: {}", addr, e)),
        }
    }
    {
        let heartbeat = tools.clone();
        std::thread::spawn(move || loop {
            crate::adsdns::write_heartbeat(&heartbeat, port, &token);
            std::thread::sleep(TICK);
        });
    }
    // Списки грузятся в фоне: запросы уже обслуживаются, категория, которая
    // ещё не загрузилась, пока считается пустой
    {
        let loader = engine.clone();
        std::thread::spawn(move || loader.reload(true, false));
    }
    for s in udp {
        let engine = engine.clone();
        std::thread::spawn(move || serve_udp(s, engine));
    }
    engine.event(&format!(
        "DNS-резолвер запущен: порт 53 на 127.0.0.1 и [::1], управление на 127.0.0.1:{}",
        port
    ));
    engine.tick_loop();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsconfig::{Rule, RULE_ALLOW, RULE_BLOCK, RULE_TEMP};
    use std::net::{IpAddr, Ipv4Addr};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("sentor-dns-engine-{}-{}-{}", tag, std::process::id(), uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // Ответ локального «сервера»: тот же вопрос и адрес 192.0.2.1
    fn address_reply(query: &[u8]) -> Vec<u8> {
        let mut packet = query.to_vec();
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[7] = 1;
        packet.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        packet
    }

    // Ответ с перенаправлением: любое имя → CNAME bad.target.example
    fn cname_reply(query: &[u8]) -> Vec<u8> {
        let mut packet = query.to_vec();
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[7] = 1;
        let target = b"\x03bad\x06target\x07example\x00";
        let mut record = vec![0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 30, 0, target.len() as u8];
        record.extend_from_slice(target);
        packet.extend_from_slice(&record);
        packet
    }

    fn dns_server(reply: fn(&[u8]) -> Vec<u8>) -> (SocketAddr, std::thread::JoinHandle<()>) {
        dns_server_on("127.0.0.1:0", reply)
    }

    fn dns_server_on(bind: &str, reply: fn(&[u8]) -> Vec<u8>) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let sock = UdpSocket::bind(bind).unwrap();
        let addr = sock.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut buffer = [0u8; 1500];
            while let Ok((n, peer)) = sock.recv_from(&mut buffer) {
                if n >= 12 {
                    let _ = sock.send_to(&reply(&buffer[..n]), peer);
                }
            }
        });
        (addr, handle)
    }

    // Порт, на котором никто не слушает
    fn closed_port() -> u16 {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    }

    fn local(addr: SocketAddr, label: &str) -> Upstream {
        Upstream {
            label: label.into(),
            transport: up::Transport::Plain,
            target: cfg::Target { host: addr.ip().to_string(), port: addr.port(), path: None, ips: vec![addr.ip()] },
            tier: 0,
        }
    }

    fn rule(domain: &str, mode: u8, until: u64) -> Rule {
        Rule { domain: domain.into(), mode, until, previous: None }
    }

    // Набор правил без списков категорий: только «Мои правила» и «Блокировать всегда»
    fn ruleset(upstreams: Vec<Upstream>, rules: Vec<Rule>, always: &[&str]) -> RuleSet {
        let mut filters = vec![false; cfg::CATEGORY_COUNT];
        filters[RULES_CATEGORY] = true;
        RuleSet {
            profile: Profile { filters, rules, ..Profile::default() },
            logging: true,
            upstreams,
            always: always.iter().map(|d| d.to_string()).collect(),
        }
    }

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        up::build_query(0x4242, name, qtype)
    }

    fn engine_with(rules: RuleSet, tag: &str) -> Arc<Engine> {
        let engine = Arc::new(Engine::new(temp_dir(tag)));
        engine.install(Arc::new(rules));
        engine.set_logging(true);
        engine
    }

    fn journal(engine: &Engine) -> Vec<Entry> {
        engine.journal.lock().unwrap().after(0).0
    }

    #[test]
    fn embedded_category_lists_load_completely() {
        // (файл, строк, первая строка, последняя строка) — сверка с исходниками списков
        let expected: [(&str, usize, &str, &str); RULES_CATEGORY] = [
            ("ads_multi_normal.lst.gz", 177_837, "0--d.com", "zzzmxvoxooaat.site"),
            ("ads_multi_pro.lst.gz", 236_496, "0--4.com", "zzzoraclecloudsupportp07e10-img-enh-cdn.eloquademos.com"),
            ("ads_tif.lst.gz", 848_300, "0-0-0-0-0-0-0-0-0-0-0-0-0-1-0-0-0-0-0-0-0-0-0-0-0-0-0.info", "zzzzubkova.ru"),
            ("ads_gambling.lst.gz", 720_629, "0-10-7.casino", "zzzzz7777.com"),
            ("ads_phishing.lst.gz", 151_070, "0-ilxrc-w285.p9bckp.sbs", "zzzea2.wallperfect.pl"),
        ];
        assert_eq!(LIST_FILES.len(), expected.len());
        for (category, (file, count, first, last)) in expected.iter().enumerate() {
            assert_eq!(LIST_FILES[category], *file);
            let list = load_category(category).unwrap();
            assert_eq!(list.len(), *count, "{}: число доменов", file);
            assert!(list.contains(first) && list.contains(last), "{}: крайние строки", file);
            assert!(list.contains(&format!("cdn.{last}")), "{}: поддомен из списка тоже блокируется", file);
            assert!(!list.contains("example.com") && !list.contains("wikipedia.org"), "{}: обычные домены", file);
        }
        assert!(category_list(0).is_some());
        assert!(category_list(RULES_CATEGORY).is_none(), "у «Моих правил» списка нет");
        // Суффикс-матч не цепляет «похожее» имя: notexample.com ≠ example.com
        let probe = DomainList { text: "", set: HashSet::from_iter(["example.com"]) };
        assert!(probe.contains("a.example.com") && probe.contains("example.com"));
        assert!(!probe.contains("notexample.com") && !probe.contains("xexample.com") && !probe.contains("com"));
    }

    #[test]
    fn question_is_parsed_and_blocked_answers_depend_on_type() {
        let req = query("Ads.Example.COM", 1);
        let q = parse_question(&req).unwrap();
        assert_eq!((q.domain.as_str(), q.qtype, q.qend), ("ads.example.com", 1, req.len()));
        let a = blocked_response(&req, &q);
        assert_eq!(&a[..4], &[0x42, 0x42, 0x81, 0x80], "ID, QR=1 RD=1, RA=1, NOERROR");
        assert_eq!(&a[4..8], &[0, 1, 0, 1]);
        assert_eq!(&a[12..q.qend], &req[12..], "вопрос скопирован");
        assert_eq!(up::address_answers(&a), vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]);
        let aaaa_req = query("ads.example.com", 28);
        let aaaa = blocked_response(&aaaa_req, &parse_question(&aaaa_req).unwrap());
        assert_eq!(up::address_answers(&aaaa), vec![IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)]);
        let https = query("ads.example.com", 65);
        let nxdomain = blocked_response(&https, &parse_question(&https).unwrap());
        assert_eq!(nxdomain[3] & 0x0F, 3, "NXDOMAIN для остальных типов");
        assert_eq!(nxdomain[7], 0, "без записей в ответе");
        assert_eq!(nxdomain.len(), https.len());
        // RD копируется из запроса
        let mut no_rd = query("ads.example.com", 1);
        no_rd[2] = 0;
        assert_eq!(blocked_response(&no_rd, &parse_question(&no_rd).unwrap())[2], 0x80);
        // Не запрос — не обрабатываем
        assert!(parse_question(&address_reply(&req)).is_none(), "ответ (QR=1)");
        let mut no_question = req.clone();
        no_question[5] = 0;
        assert!(parse_question(&no_question).is_none(), "нет вопроса");
        assert!(parse_question(&req[..11]).is_none(), "короче заголовка");
        assert!(parse_question(&req[..req.len() - 1]).is_none(), "обрезанный QTYPE/QCLASS");
        let mut huge = req.clone();
        huge[12] = 200;
        assert!(parse_question(&huge).is_none(), "метка длиннее пакета");
        assert_eq!(qtype_of(&query("a.example", 28)), 28);
    }

    fn qtype_of(packet: &[u8]) -> u16 {
        parse_question(packet).unwrap().qtype
    }

    #[test]
    fn decide_checks_rules_then_lists_then_always() {
        let (addr, _server) = dns_server(address_reply);
        let rules = ruleset(
            vec![local(addr, "dns:local")],
            vec![
                rule("allowed.blocked.example", RULE_ALLOW, 0),
                rule("temp.blocked.example", RULE_TEMP, 5_000),
                rule("mine.example", RULE_BLOCK, 0),
            ],
            &["blocked.example", "always.example"],
        );
        assert_eq!(rules.decide("ads.blocked.example", 1), Some(ALWAYS_CATEGORY));
        assert_eq!(rules.decide("blocked.example", 1), Some(ALWAYS_CATEGORY));
        assert_eq!(rules.decide("deep.always.example", 1), Some(ALWAYS_CATEGORY));
        assert_eq!(rules.decide("example", 1), None, "родительское имя не блокируется");
        assert_eq!(rules.decide("notblocked.example", 1), None);
        // Своё правило точнее списка: «Разрешить» и временное разрешение открывают домен
        assert_eq!(rules.decide("allowed.blocked.example", 1), None);
        assert_eq!(rules.decide("x.allowed.blocked.example", 1), None);
        assert_eq!(rules.decide("temp.blocked.example", 1), None);
        assert_eq!(rules.decide("temp.blocked.example", 5_000), Some(ALWAYS_CATEGORY), "временное истекло");
        assert_eq!(rules.decide("sub.mine.example", 1), Some(RULES_CATEGORY as u8));
        assert_eq!(rules.decide("mine.example", 1), Some(RULES_CATEGORY as u8));
        // Категория «Мои правила» выключена — правила не действуют, остальное на месте
        let mut off = rules;
        off.profile.filters[RULES_CATEGORY] = false;
        assert_eq!(off.decide("allowed.blocked.example", 1), Some(ALWAYS_CATEGORY));
        assert_eq!(off.decide("mine.example", 1), None);
    }

    #[test]
    fn enabled_category_blocks_its_domains_only() {
        load_category(0);
        let (addr, _server) = dns_server(address_reply);
        let mut rules = ruleset(vec![local(addr, "dns:local")], vec![], &[]);
        rules.profile.filters[0] = true;
        rules.profile.filters[RULES_CATEGORY] = false;
        assert_eq!(rules.decide("0--d.com", 1), Some(0));
        assert_eq!(rules.decide("www.0--d.com", 1), Some(0), "домен из списка — вместе с поддоменами");
        assert_eq!(rules.decide("example.com", 1), None);
        rules.profile.filters[0] = false;
        assert_eq!(rules.decide("www.0--d.com", 1), None, "выключенная категория не блокирует");
        // Своё разрешение открывает домен из включённого списка
        rules.profile.filters[0] = true;
        rules.profile.filters[RULES_CATEGORY] = true;
        rules.profile.set_rule("0--d.com", RULE_ALLOW, 1);
        assert_eq!(rules.decide("www.0--d.com", 1), None);
    }

    #[test]
    fn ring_reports_new_rows_and_a_reset_when_the_reader_lagged() {
        let mut ring: Ring<u64> = Ring::new(3);
        assert_eq!(ring.after(0), (vec![], true), "пустой буфер");
        assert_eq!(ring.after(7), (vec![], true));
        for _ in 1..=5 {
            ring.push_with(|id| id * 10);
        }
        let rows = |ring: &Ring<u64>| ring.rows.iter().copied().collect::<Vec<_>>();
        assert_eq!(rows(&ring), vec![30, 40, 50]);
        assert_eq!(ring.next, 6);
        assert_eq!(ring.after(0), (vec![30, 40, 50], true), "без курсора — всё, что есть");
        assert_eq!(ring.after(4), (vec![50], false));
        assert_eq!(ring.after(5), (vec![], false));
        assert_eq!(ring.after(u64::MAX), (vec![], false));
        assert_eq!(ring.after(3), (vec![40, 50], false), "клиент видел все вытесненные строки");
        assert_eq!(ring.after(2), (vec![30, 40, 50], false), "пропущенных строк нет — дописать хвост");
        assert_eq!(ring.after(1), (vec![30, 40, 50], true), "клиент пропустил вытесненную строку");
        ring.clear();
        assert_eq!(ring.after(0), (vec![], true));
        ring.push_with(|id| id);
        assert_eq!(ring.next, 7, "id продолжает расти после очистки");
    }

    #[test]
    fn stats_build_series_for_every_range() {
        let mut stats = Stats::new();
        assert_eq!(stats.series("1h", 1_000).unwrap().total, 0, "запросов ещё не было");
        // Очень старые запросы уходят за пределы хранения
        for blocked in [true, true, false] {
            stats.add(100_000, blocked);
        }
        // 20 тысяч минут назад (≈14 дней) — один запрос
        stats.add(180_000, false);
        // 70 минут подряд: по два запроса, один заблокирован
        for minute in 200_000..200_070 {
            stats.add(minute, true);
            stats.add(minute, false);
        }
        let now = 200_069;
        assert_eq!(stats.minute, now);
        let hour = stats.series("1h", now).unwrap();
        assert_eq!(hour.points.len(), 60);
        assert_eq!((hour.total, hour.blocked), (120, 60));
        assert_eq!(hour.points[59], [2, 1], "текущая, ещё не закрытая минута");
        assert_eq!(hour.points[0], [2, 1]);
        let day = stats.series("24h", now).unwrap();
        assert_eq!(day.points.len(), 96);
        assert_eq!((day.total, day.blocked), (140, 70));
        assert_eq!(day.points[95], [30, 15], "неполная четверть: 14 закрытых минут + текущая");
        let week = stats.series("7d", now).unwrap();
        assert_eq!(week.points.len(), 168);
        assert_eq!((week.total, week.blocked), (140, 70), "запросы двухнедельной давности вне недели");
        // 40 минут в одном часу, 29 закрытых + текущая — в следующем
        assert_eq!(week.points[166], [80, 40]);
        assert_eq!(week.points[167], [60, 30]);
        let month = stats.series("30d", now).unwrap();
        assert_eq!(month.points.len(), 30);
        assert_eq!((month.total, month.blocked), (141, 70));
        assert_eq!(month.points[16], [1, 0], "запрос 14 дней назад");
        assert_eq!(month.points[29], [140, 70]);
        assert!(stats.series("2h", now).is_err());
        // Четверти хранятся 48 часов, часы — 32 дня
        assert!(stats.buckets.quarter.len() <= 5);
        assert_eq!(stats.buckets.hour.len(), 3);
    }

    #[test]
    fn stats_survive_restart_through_counters_only() {
        let dir = temp_dir("stats");
        let path = dir.join("dns_stats.json");
        let mut stats = Stats::new();
        stats.add(5, true);
        stats.save(&path, false);
        assert!(!path.exists(), "без forced запись не чаще раза в минуту");
        stats.save(&path, true);
        assert!(path.exists());
        // В файле только счётчики: ни доменов, ни чего-либо ещё кроме имён двух полей
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.replace("quarter", "").replace("hour", "").chars().filter(|c| c.is_ascii_alphabetic()).count(), 0, "{:?}", text);

        let base = now_ms() / MINUTE_MS - 120; // два часа назад
        let mut stats = Stats::new();
        for minute in base..base + 30 {
            stats.add(minute, minute % 3 == 0);
        }
        // последний запрос закрывает тридцатую минуту
        stats.add(base + 100, false);
        stats.save(&path, true);
        let loaded = Stats::load(&path);
        assert!(!loaded.dirty);
        assert_eq!(loaded.buckets.quarter.values().map(|v| v[0]).sum::<u64>(), 30);
        assert_eq!(loaded.buckets.hour.values().map(|v| v[1]).sum::<u64>(), 10);
        let day = loaded.series("24h", base + 100).unwrap();
        assert_eq!((day.total, day.blocked), (30, 10), "незакрытая минута в файл не попадает");
        // битый файл не мешает
        std::fs::write(&path, b"{broken").unwrap();
        assert_eq!(Stats::load(&path).series("24h", base + 100).unwrap().total, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn engine_blocks_forwards_and_blocks_cname_targets() {
        let (plain_addr, _plain) = dns_server(address_reply);
        let (cname_addr, _cname) = dns_server(cname_reply);
        let allowed = rule("open.blocked.example", RULE_ALLOW, 0);
        let engine = engine_with(
            ruleset(vec![local(plain_addr, "dns:plain")], vec![allowed], &["blocked.example"]),
            "handle",
        );
        // «Блокировать всегда»: без обращения к апстриму
        let response = engine.handle(&query("ads.blocked.example", 1)).unwrap();
        assert_eq!(up::query_id(&response), Some(0x4242));
        assert_eq!(up::address_answers(&response), vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]);
        // Своё разрешение открывает домен из списка — ответ апстрима
        let response = engine.handle(&query("open.blocked.example", 1)).unwrap();
        assert_eq!(up::address_answers(&response), vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
        engine.handle(&query("example.com", 28)).unwrap();
        let rows = journal(&engine);
        let summary: Vec<(&str, bool, Option<u8>, &str)> =
            rows.iter().map(|r| (r.domain.as_str(), r.blocked, r.category, r.qtype.as_str())).collect();
        assert_eq!(
            summary,
            vec![
                ("ads.blocked.example", true, Some(ALWAYS_CATEGORY), "A"),
                ("open.blocked.example", false, None, "A"),
                ("example.com", false, None, "AAAA"),
            ]
        );
        assert!(rows.iter().all(|r| r.via.is_none() && r.id >= 1 && r.at > 0));
        {
            let link = engine.link.read().unwrap();
            assert_eq!((link.tier, link.upstream.as_str()), (0, "dns:plain"));
        }

        // Ответ апстрима указывает на заблокированный домен — клиент получает блок
        let engine = engine_with(ruleset(vec![local(cname_addr, "dns:cname")], vec![], &["bad.target.example"]), "cname");
        let response = engine.handle(&query("alias.example", 1)).unwrap();
        assert_eq!(up::address_answers(&response), vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]);
        let rows = journal(&engine);
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].domain.as_str(), rows[0].blocked, rows[0].category), ("alias.example", true, Some(ALWAYS_CATEGORY)));
        assert_eq!(rows[0].via.as_deref(), Some("bad.target.example"));

        // Некуда переслать и битые пакеты — без ответа и без записи в журнале
        let empty = engine_with(ruleset(vec![], vec![], &[]), "empty");
        assert!(empty.handle(&query("example.com", 1)).is_none());
        assert!(empty.handle(&[0u8; 12]).is_none(), "нет вопроса");
        assert!(empty.handle(b"junk").is_none());
        assert!(empty.handle(&address_reply(&query("example.com", 1))).is_none(), "ответ, а не запрос");
        assert!(journal(&empty).is_empty());
        assert_eq!(empty.link.read().unwrap().mode, "");
    }

    #[test]
    fn the_app_self_test_stays_out_of_the_journal_and_the_counters() {
        let (addr, _server) = dns_server(address_reply);
        let engine = engine_with(ruleset(vec![local(addr, "dns:plain")], vec![], &[]), "self-test");
        // тот же пакет, что шлёт adsdns::dns_probe
        let response = engine.handle(&up::build_query(SELF_TEST_ID, SELF_TEST_NAME, 1)).unwrap();
        assert_eq!(up::address_answers(&response), vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))], "на проверку резолвер отвечает как на обычный запрос");
        assert!(journal(&engine).is_empty(), "проверка приложения — не запрос системы");
        let now = now_ms() / MINUTE_MS;
        assert_eq!(engine.stats.lock().unwrap().series("1h", now).unwrap().total, 0);
        // одно совпадение — не признак: имя от системы и чужой идентификатор с другим именем попадают в журнал
        engine.handle(&query(SELF_TEST_NAME, 1)).unwrap();
        engine.handle(&up::build_query(SELF_TEST_ID, "example.com", 1)).unwrap();
        let rows = journal(&engine);
        assert_eq!(rows.iter().map(|r| r.domain.as_str()).collect::<Vec<_>>(), [SELF_TEST_NAME, "example.com"]);
        assert_eq!(engine.stats.lock().unwrap().series("1h", now).unwrap().total, 2);
    }

    #[test]
    fn link_state_reflects_the_fallback_and_logs_it_once() {
        let (addr, _server) = dns_server(address_reply);
        let dead = SocketAddr::from(([127, 0, 0, 1], closed_port()));
        let mut live = local(addr, "dns:live");
        live.tier = 1;
        let gone = local(dead, "dns:dead");
        let engine = engine_with(ruleset(vec![gone.clone(), live], vec![], &[]), "link");
        engine.handle(&query("example.com", 1)).unwrap();
        {
            let link = engine.link.read().unwrap();
            assert_eq!((link.mode, link.tier, link.upstream.as_str()), ("degraded", 1, "dns:live"), "tier ответившего резерва");
        }
        let events = engine.events.lock().unwrap().after(0).0;
        let texts: Vec<&str> = events.iter().map(|e| e.text.as_str()).collect();
        // строки событий начинаются со времени «ЧЧ:ММ:СС»
        assert_eq!(texts.iter().filter(|t| t.ends_with("шифрованный DNS не отвечает — запросы временно идут через dns:live")).count(), 1, "{:?}", texts);
        assert_eq!(texts.iter().filter(|t| t.contains("апстрим dns:dead не ответил")).count(), 1, "{:?}", texts);
        assert!(!texts.iter().any(|t| t.contains("снова отвечает")), "возврата ещё не было: {:?}", texts);
        // Второй запрос идёт мимо пропущенного апстрима и не повторяет сообщения
        let started = Instant::now();
        engine.handle(&query("example.com", 1)).unwrap();
        assert!(started.elapsed() < Duration::from_millis(900), "{:?}", started.elapsed());
        assert_eq!(engine.events.lock().unwrap().after(0).0.len(), events.len());
        assert_eq!(engine.ex.penalized(), vec![gone.key()]);

        // Сервер ожил: фоновая проверка снимает пропуск, следующий запрос
        // возвращается к нему — с одной строкой о возврате
        let (revived, _server) = dns_server_on(&format!("127.0.0.1:{}", dead.port()), address_reply);
        assert_eq!(revived, dead);
        assert!(engine.ex.probe(&gone), "теперь сервер отвечает");
        assert!(engine.ex.penalized().is_empty());
        engine.handle(&query("example.com", 1)).unwrap();
        assert_eq!(engine.link.read().unwrap().mode, "secure");
        let texts: Vec<String> = engine.events.lock().unwrap().after(0).0.into_iter().map(|e| e.text.clone()).collect();
        assert_eq!(texts.iter().filter(|t| t.ends_with("выбранный шифрованный DNS снова отвечает")).count(), 1, "{:?}", texts);
        engine.handle(&query("example.com", 1)).unwrap();
        assert_eq!(engine.events.lock().unwrap().after(0).0.len(), texts.len(), "о возврате — один раз");
    }

    #[test]
    fn counts_in_log_lines_decline_in_russian() {
        assert_eq!(plural(0, "список", "списка", "списков"), "0 списков");
        assert_eq!(plural(1, "список", "списка", "списков"), "1 список");
        assert_eq!(plural(2, "список", "списка", "списков"), "2 списка");
        assert_eq!(plural(5, "список", "списка", "списков"), "5 списков");
        assert_eq!(plural(11, "домен", "домена", "доменов"), "11 доменов");
        assert_eq!(plural(21, "апстрим", "апстрима", "апстримов"), "21 апстрим");
        assert_eq!(plural(112, "домен", "домена", "доменов"), "112 доменов");
    }

    #[test]
    fn control_socket_requires_the_token_and_serves_commands() {
        let engine = engine_with(ruleset(vec![], vec![], &[]), "control");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        {
            let engine = engine.clone();
            std::thread::spawn(move || control_loop(listener, engine, "secret".to_string()));
        }
        assert_eq!(request_at(port, "wrong", "state", &[]), Err("неверный токен".to_string()));
        assert_eq!(request_at(port, "secret", "nope", &[]), Err("неизвестная команда nope".to_string()));
        let state = request_at(port, "secret", "state", &[]).unwrap();
        assert_eq!(state["ok"], true);
        assert_eq!(state["pid"], std::process::id() as u64);
        assert_eq!(state["logging"], true);
        assert_eq!(state["ready"], false, "списки ещё не грузились");
        assert_eq!(state["link"]["mode"], "");
        assert_eq!(state["journal"]["count"], 0);
        assert_eq!(state["lists"].as_array().unwrap().len(), RULES_CATEGORY);
        assert_eq!(state["upstreams"].as_array().unwrap().len(), 0);
        engine.record(&parse_question(&query("x.example", 1)).unwrap(), None, None, 3);
        let me = json!(std::process::id());
        let page = request_at(port, "secret", "journal", &[("since", json!(0)), ("pid", me.clone())]).unwrap();
        assert_eq!(
            (page["reset"].as_bool(), page["rows"].as_array().unwrap().len(), page["next"].as_u64(), page["pid"].as_u64()),
            (Some(true), 1, Some(2), Some(std::process::id() as u64))
        );
        let page = request_at(port, "secret", "journal", &[("since", json!(1)), ("pid", me.clone())]).unwrap();
        assert_eq!((page["reset"].as_bool(), page["rows"].as_array().unwrap().len()), (Some(false), 0));
        // курсор другого процесса не действует — строки отдаются заново
        let page = request_at(port, "secret", "journal", &[("since", json!(1)), ("pid", json!(1))]).unwrap();
        assert_eq!((page["reset"].as_bool(), page["rows"].as_array().unwrap().len()), (Some(true), 1));
        let chart = request_at(port, "secret", "chart", &[("range", json!("1h"))]).unwrap();
        assert_eq!(chart["points"].as_array().unwrap().len(), 60);
        assert_eq!(chart["total"], 1);
        assert_eq!(
            request_at(port, "secret", "chart", &[("range", json!("2h"))]),
            Err("неизвестный диапазон графика".to_string())
        );
        let off = request_at(port, "secret", "logging", &[("on", json!(false))]).unwrap();
        assert_eq!(off["logging"], false);
        assert!(engine.journal.lock().unwrap().rows.is_empty(), "выключенный журнал стирается");
        assert_eq!(engine.logging.load(Ordering::Relaxed), false);
        engine.set_logging(true);
        engine.record(&parse_question(&query("z.example", 1)).unwrap(), None, None, 3);
        assert_eq!(engine.journal.lock().unwrap().rows.len(), 1);
        request_at(port, "secret", "clear", &[]).unwrap();
        assert!(engine.journal.lock().unwrap().rows.is_empty(), "очистка журнала");
        engine.record(&parse_question(&query("y.example", 1)).unwrap(), Some(0), None, 3);
        assert_eq!(engine.journal.lock().unwrap().rows.len(), 1, "после очистки журнал продолжает запись");
        let log = request_at(port, "secret", "log", &[("since", json!(0))]).unwrap();
        assert_eq!(log["rows"].as_array().unwrap().len(), 0);
        // закрытый порт и не-JSON
        assert!(request_at(closed_port(), "secret", "state", &[]).unwrap_err().contains("не отвечает"));
        let mut raw = TcpStream::connect(("127.0.0.1", port)).unwrap();
        raw.write_all(b"garbage\n").unwrap();
        let mut line = String::new();
        BufReader::new(raw).read_line(&mut line).unwrap();
        assert!(line.contains("ожидается одна строка JSON"), "{}", line);
    }

    #[test]
    fn reload_picks_up_config_and_always_list_changes() {
        let dir = temp_dir("reload");
        std::fs::create_dir_all(dir.join("vpn")).unwrap();
        let engine = Arc::new(Engine::new(dir.clone()));
        let mut config = DnsConfig::load(&dir);
        config.active = 1; // Gaming
        config.save(&dir).unwrap();
        let settings = json!({"routeBlockCustom": "# комментарий\n*.Always.Example\n1.2.3.4/32\n0.0.0.0\n", "adsBlock": true});
        crate::store::atomic_write_json(&crate::paths::vpn_settings_path(&dir), &settings).unwrap();
        assert!(engine.reload(true, false));
        {
            let rules = engine.rules.read().unwrap();
            assert_eq!(rules.profile.name, "Gaming");
            assert_eq!(rules.always.len(), 1, "комментарий и адреса отсеяны: {:?}", rules.always);
            assert_eq!(rules.decide("x.always.example", 1), Some(ALWAYS_CATEGORY));
            assert_eq!(rules.decide("always.example", 1), Some(ALWAYS_CATEGORY));
            assert!(engine.ready.load(Ordering::Acquire));
        }
        assert!(!engine.reload(false, false), "файлы не менялись");
        *engine.link.write().unwrap() = Link { mode: "plain", tier: 0, upstream: "dns:cloudflare-dns.com".into(), ms: 12, at: 1 };
        config.active = 2; // Family
        config.save(&dir).unwrap();
        assert!(engine.reload(false, false), "конфиг пересохранился с тем же размером");
        assert_eq!(engine.rules.read().unwrap().profile.name, "Family");
        assert_eq!(engine.link.read().unwrap().mode, "", "другой сервер: состояние канала относилось к прежнему");
        *engine.link.write().unwrap() = Link { mode: "secure", tier: 0, upstream: "dot:dns.adguard-dns.com".into(), ms: 12, at: 1 };
        let settings = json!({"routeBlockCustom": "always.example\nanother.example\n"});
        crate::store::atomic_write_json(&crate::paths::vpn_settings_path(&dir), &settings).unwrap();
        assert!(engine.reload(false, false));
        assert_eq!(engine.rules.read().unwrap().always.len(), 2);
        assert_eq!(engine.link.read().unwrap().mode, "secure", "цепочка апстримов та же — состояние канала остаётся");
        let texts: Vec<String> = engine.events.lock().unwrap().after(0).0.into_iter().map(|e| e.text).collect();
        assert_eq!(texts.iter().filter(|t| t.contains("правила применены")).count(), 3, "{:?}", texts);
        assert!(texts.iter().all(|t| t.contains("profile") || t.contains("профиль")), "{:?}", texts);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Конфиг с одним своим сервером обычного DNS по петлевому адресу
    fn custom_dns_config(address: &str) -> DnsConfig {
        let mut config = DnsConfig::default();
        let profile = &mut config.profiles[0];
        profile.server = cfg::CUSTOM_SERVER;
        profile.protocol = cfg::Protocol::Dns;
        profile.address = address.into();
        config
    }

    #[test]
    fn reload_checks_the_new_server_before_the_first_query() {
        let dir = temp_dir("warm");
        std::fs::create_dir_all(dir.join("vpn")).unwrap();
        let (first, _first) = dns_server(address_reply);
        let (second, _second) = dns_server(address_reply);
        let gone = SocketAddr::from(([127, 0, 0, 1], closed_port()));
        let address = |addr: SocketAddr| format!("127.0.0.1:{}", addr.port());
        custom_dns_config(&address(gone)).save(&dir).unwrap();
        let engine = Arc::new(Engine::new(dir.clone()));
        engine.warm_up_on_reload.store(true, Ordering::Relaxed);
        assert!(engine.reload(true, false));
        assert_eq!(engine.link.read().unwrap().mode, "", "сервер не менялся — проверки не было");

        // Рабочий сервер: состояние канала известно сразу, без запроса пользователя
        custom_dns_config(&address(first)).save(&dir).unwrap();
        assert!(engine.reload(true, false));
        {
            let link = engine.link.read().unwrap();
            assert_eq!((link.mode, link.tier, link.upstream.as_str()), ("plain", 0, "dns:127.0.0.1"));
        }
        // Сервер не отвечает: сбой описан, сервер пропущен, состояние канала сброшено
        custom_dns_config(&address(gone)).save(&dir).unwrap();
        assert!(engine.reload(true, false));
        assert_eq!(engine.link.read().unwrap().mode, "");
        let failed = engine.rules.read().unwrap().upstreams[0].key();
        assert_eq!(engine.ex.penalized(), vec![failed.clone()]);
        let texts: Vec<String> = engine.events.lock().unwrap().after(0).0.into_iter().map(|e| e.text).collect();
        assert_eq!(texts.iter().filter(|t| t.contains("апстрим dns:127.0.0.1 не ответил")).count(), 1, "{:?}", texts);
        assert!(texts.iter().any(|t| t.contains("3 апстрима")), "{:?}", texts);

        // Другой порт того же сервера не наследует пропуск
        let started = Instant::now();
        custom_dns_config(&address(second)).save(&dir).unwrap();
        assert!(engine.reload(true, false));
        assert!(started.elapsed() < Duration::from_millis(2500), "{:?}", started.elapsed());
        assert_eq!(engine.link.read().unwrap().upstream, "dns:127.0.0.1");
        assert_eq!(engine.link.read().unwrap().mode, "plain");
        assert_eq!(engine.ex.penalized(), vec![failed], "неудача остаётся при прежнем порту");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
