//! Persistent traffic reports and rules. The collectors feed byte deltas here;
//! no part of collection or rule evaluation depends on an open webview.
use chrono::{Local, TimeZone, Timelike};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RETAIN_DAYS: i64 = 62;
const MAX_EVENTS: usize = 1000;
const MAX_BUCKETS: usize = 250_000;
const MAX_KNOWN_APPS: usize = 20_000; // имён приложений в базе «известных»
// Полная запись истории дорога (клонирование всех вёдер под мьютексом), поэтому
// между полными снапшотами изменения вёдер дописываются в журнал, а снапшот
// делается редко: смена правил/событий, размер журнала или этот интервал.
const JOURNAL_MAX: u64 = 16 * 1024 * 1024;
const COMPACT_EVERY: Duration = Duration::from_secs(1800);

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub fn app_key(name: &str) -> String {
    name.rsplit(['\\', '/']).next().unwrap_or(name).trim().to_lowercase().trim_end_matches(".exe").to_owned()
}

pub fn transport_app(name: &str) -> bool {
    matches!(app_key(name).as_str(), "sing-box" | "xray" | "sentorwarp" | "csqtt-client"
        | "wdtt-core" | "wdtt-wg" | "mitmdump" | "mitmproxy" | "mitmweb")
}

/// Дельта трафика за один тик сборщика. `down`/`up` — БАЙТЫ за тик (не
/// байт/с): скорость получается делением на фактическую длительность тика.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Delta {
    pub app: String,
    pub path: String,
    pub host: String,
    pub route: String,
    pub pid: u32,
    pub down: u64, // байты за тик
    pub up: u64,   // байты за тик
    pub connection: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Bucket {
    pub date: String,
    pub hour: Option<u32>,
    pub app: String,
    pub path: String,
    pub host: String,
    pub route: String,
    pub down: u64,
    pub up: u64,
    pub legacy: bool,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct Rule {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub app: String,
    pub source: String,
    pub threshold: f64,
    pub duration: u64,
    pub window: String,
    pub severity: String,
    pub cooldown: u64,
    pub enabled: bool,
}

impl Rule {
    fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() || self.name.len() > 240 {
            return Err("Укажи название правила длиной до 240 символов".into());
        }
        if !matches!(self.kind.as_str(), "speed" | "volume" | "new" | "route")
            || !matches!(self.source.as_str(), "all" | "vpn" | "direct")
            || !matches!(self.severity.as_str(), "info" | "warn" | "high")
            || !matches!(self.window.as_str(), "hour" | "day") {
            return Err("Неизвестный тип, маршрут или важность правила".into());
        }
        if !self.threshold.is_finite() || self.threshold <= 0.0 || self.threshold > 1e9
            || self.duration == 0 || self.duration > 86400 || self.cooldown > 86400
            || self.app.is_empty() || self.app.len() > 1024 {
            return Err("Проверь порог, длительность и интервал повторов".into());
        }
        if self.kind == "route" && self.source == "all" {
            return Err("Для правила маршрута выбери VPN или напрямую".into());
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Occurrence { pub time: u64, pub actual: f64 }

#[derive(Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub rule: Rule,
    pub app: String,
    pub path: String,
    pub pid: u32,
    pub host: String,
    pub source: String,
    pub time: u64,
    pub read: bool,
    pub snoozed_until: Option<u64>,
    pub actual: f64,
    pub duration: u64,
    pub count: u64,
    pub occurrences: Vec<Occurrence>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct Disk {
    version: u32,
    started_at: u64,
    imported: bool,
    buckets: Vec<Bucket>,
    rules: Vec<Rule>,
    events: Vec<Event>,
    paused: bool,
    known_apps: HashSet<String>,
    // Номер последней записи журнала, вошедшей в этот снапшот: строки журнала с
    // меньшим или равным номером при загрузке пропускаются (иначе устаревшая
    // строка журнала могла бы перезаписать более свежий снапшот).
    seq: u64,
}

impl Default for Disk {
    fn default() -> Self {
        let rule = |id: &str, name: &str, kind: &str, threshold, duration, severity: &str, enabled| Rule {
            id: id.into(), name: name.into(), kind: kind.into(), app: "all".into(),
            source: if kind == "route" { "direct".into() } else { "all".into() },
            threshold, duration, window: "day".into(), severity: severity.into(), cooldown: 300, enabled,
        };
        Self { version: 2, started_at: now(), imported: false, buckets: Vec::new(), events: Vec::new(),
            rules: vec![rule("speed", "Высокая скорость", "speed", 30.0, 30, "warn", true),
                rule("volume", "Дневной расход", "volume", 5.0, 1, "warn", true),
                rule("new", "Новое приложение в сети", "new", 1.0, 1, "info", true),
                rule("route", "Напрямую при включённом VPN", "route", 1.0, 1, "high", false)],
            paused: false, known_apps: HashSet::new(), seq: 0 }
    }
}

#[derive(Clone)]
struct Sample { t: u64, dt: u64, apps: Vec<Delta>, down: u64, up: u64 } // dt — секунд с прошлого сэмпла

struct Monitor {
    disk: Disk,
    buckets: HashMap<String, Bucket>,
    // Инкрементальные суммы (дата, час, приложение, маршрут) → байты: правило
    // volume не перебирает все вёдра каждую секунду. Пересобирается из buckets.
    totals: HashMap<(String, Option<u32>, String, String), u64>,
    samples: VecDeque<Sample>,
    sustained: HashMap<String, (u64, u64)>,
    route_seen: HashMap<String, HashSet<String>>,
    bootstrapped: bool,
    // Изменённые с прошлой записи вёдра (ключи) и признак изменений вне вёдер:
    // пока меняются только вёдра, пишем их в журнал, а не всю историю целиком.
    pending: HashSet<String>,
    meta_dirty: bool,
    seq: u64, // номер последней строки журнала
    journal: PathBuf,
    last_compaction: Option<Instant>,
    file: PathBuf,
    error: Option<String>,
    running: bool,
    vpn_active: bool,
    latest_new: HashSet<String>,
}

fn key(b: &Bucket) -> String {
    format!("{}\0{:?}\0{}\0{}\0{}", b.date, b.hour, app_key(&b.app), b.host, b.route)
}

fn date_hour(t: u64) -> (String, u32) {
    let local = Local.timestamp_opt(t as i64, 0).single().unwrap_or_else(Local::now);
    (local.format("%Y-%m-%d").to_string(), local.hour())
}

// Календарная дата N дней назад в ЛОКАЛЬНОМ поясе. Простое t - N*86400 неверно
// в дни перехода на летнее/зимнее время (сутки бывают 23/25 часов и один
// календарный день выпадает из недельной суммы).
pub(crate) fn local_date_days_ago(t: u64, days: u64) -> String {
    let local = Local.timestamp_opt(t as i64, 0).single().unwrap_or_else(Local::now);
    local
        .date_naive()
        .checked_sub_signed(chrono::TimeDelta::days(days as i64))
        .unwrap_or_else(|| local.date_naive())
        .format("%Y-%m-%d")
        .to_string()
}

/// Разбиение интервала одного сэмпла `(t - span, t]` по календарным вёдрам
/// графика: (индекс ведра, доля интервала). Тик сборщика может запаздывать и
/// покрывать больше секунды, поэтому его байты нельзя целиком приписывать
/// «секунде» с отметкой t — иначе график завышается пропорционально задержке.
pub(crate) fn bucket_shares(t: u64, span_ms: u64, width: u64, now_bucket: u64, npts: u64) -> Vec<(usize, f64)> {
    if width == 0 || npts == 0 {
        return Vec::new();
    }
    let covered = span_ms.div_ceil(1000).max(1);
    let share = 1.0 / covered as f64;
    let mut out: Vec<(usize, f64)> = Vec::new();
    // Начинаем не раньше окна графика: после долгой паузы (сон системы) тик
    // может покрывать часы, и незачем перебирать секунды за пределами окна.
    let window_start = now_bucket.saturating_sub(npts - 1) * width;
    for s in (t + 1).saturating_sub(covered).max(window_start)..=t {
        let b = s / width;
        if b > now_bucket || now_bucket - b >= npts {
            continue;
        }
        let idx = (npts - 1 - (now_bucket - b)) as usize;
        match out.last_mut() {
            Some(last) if last.0 == idx => last.1 += share,
            _ => out.push((idx, share)),
        }
    }
    out
}

/// Атомарная запись файла: временный файл рядом, sync, переименование.
/// Сбой посреди записи не оставляет битый JSON на месте истории.
pub(crate) fn write_atomic(file: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temp = file.with_extension("tmp");
    use std::io::Write;
    let mut target = std::fs::File::create(&temp)?;
    target.write_all(bytes)?;
    target.sync_all()?;
    drop(target);
    std::fs::rename(&temp, file)
}

impl Monitor {
    fn new(file: PathBuf) -> Self {
        let mut error = None;
        let disk = match std::fs::read_to_string(&file) {
            Ok(text) => match serde_json::from_str::<Disk>(&text) {
                Ok(mut disk) => {
                    // Частичный/старый файл: serde(default) даёт нули и пустые
                    // правила («1970»). Чиним только старую схему, не затирая
                    // осознанно удалённые правила в актуальном файле.
                    if disk.version < 2 {
                        let defaults = Disk::default();
                        if disk.started_at == 0 { disk.started_at = defaults.started_at; }
                        if disk.rules.is_empty() { disk.rules = defaults.rules; }
                        disk.version = 2;
                    }
                    // Битые правила (NaN-порог, переполнение cooldown*1000) не
                    // должны ломать оценку условий.
                    disk.rules.retain(|r| r.validate().is_ok());
                    disk
                }
                Err(e) => {
                    // Preserve an unreadable file before starting a fresh history.
                    let backup = file.with_extension(format!("unreadable-{}.json", now()));
                    let _ = std::fs::copy(&file, backup);
                    error = Some(format!("Не удалось прочитать историю трафика: {e}"));
                    Disk::default()
                }
            },
            Err(_) => Disk::default(),
        };
        let seq = disk.seq;
        let journal = file.with_extension("journal");
        let mut monitor = Self { disk, buckets: HashMap::new(), totals: HashMap::new(), samples: VecDeque::new(),
            sustained: HashMap::new(), route_seen: HashMap::new(), bootstrapped: false,
            pending: HashSet::new(), meta_dirty: false, seq, journal, last_compaction: None,
            file, error, running: false, vpn_active: false, latest_new: HashSet::new() };
        for bucket in std::mem::take(&mut monitor.disk.buckets) {
            monitor.buckets.insert(key(&bucket), bucket);
        }
        monitor.load_journal();
        monitor.prune(now());
        monitor.rebuild_totals();
        monitor
    }

    // Журнал между снапшотами: строки с номером больше seq снапшота (более
    // старые уже в снапшоте). Битая/недописанная строка пропускается.
    fn load_journal(&mut self) {
        let Ok(text) = std::fs::read_to_string(&self.journal) else { return; };
        let mut broken = 0usize;
        let mut entries: Vec<JournalLine> = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() { continue; }
            match serde_json::from_str::<JournalLine>(line) {
                Ok(entry) if entry.s > self.seq => entries.push(entry),
                Ok(_) => {}
                Err(_) => broken += 1,
            }
        }
        // Две порции могли дописаться в журнал не по порядку номеров (запись
        // идёт вне мьютекса монитора): применяем строго по возрастанию seq,
        // иначе более старая строка перезаписала бы свежую.
        entries.sort_by_key(|e| e.s);
        for entry in entries {
            self.seq = self.seq.max(entry.s);
            self.buckets.insert(key(&entry.b), entry.b);
        }
        if broken > 0 {
            crate::logging::log_add("traffic", &format!("журнал истории: пропущено битых строк: {broken}"));
        }
    }

    fn rebuild_totals(&mut self) {
        self.totals.clear();
        for b in self.buckets.values() {
            *self.totals.entry((b.date.clone(), b.hour, app_key(&b.app), b.route.clone())).or_default()
                += b.down.saturating_add(b.up);
        }
    }

    fn prune(&mut self, t: u64) {
        let oldest = local_date_days_ago(t, RETAIN_DAYS as u64);
        self.buckets.retain(|_, b| b.date >= oldest);
        self.totals.retain(|k, _| k.0.as_str() >= oldest.as_str());
        while self.samples.front().is_some_and(|s| t.saturating_sub(s.t) > 3600) { self.samples.pop_front(); }
        if self.disk.events.len() > MAX_EVENTS { self.disk.events.drain(..self.disk.events.len() - MAX_EVENTS); }
    }

    fn record(&mut self, t: u64, rows: Vec<Delta>, physical_down: u64, physical_up: u64, vpn_active: bool, running: bool) {
        self.running = running;
        self.vpn_active = vpn_active;
        let (date, hour) = date_hour(t);
        let mut apps: HashMap<(String, String, String, String), Delta> = HashMap::new();
        let mut new_apps = HashSet::new();
        // Нужна перезапись только при реальном изменении сохраняемого
        // состояния: строки от транспортных процессов и нулевые дельты не
        // должны каждые 15 с помечать всю историю «грязной».
        let events_before = self.disk.events.len();
        for delta in rows.into_iter().filter(|d| d.down + d.up > 0 && !transport_app(&d.app)) {
            let name = app_key(&delta.app);
            if !self.disk.known_apps.contains(&name) && self.disk.known_apps.len() >= MAX_KNOWN_APPS {
                // база «известных» ограничена по памяти; сброс пере-базирует её
                // (одноразово возможны повторные события «новое приложение»)
                self.disk.known_apps.clear();
                self.meta_dirty = true;
            }
            if self.disk.known_apps.insert(name.clone()) {
                self.meta_dirty = true;
                if self.bootstrapped { new_apps.insert(name.clone()); }
            }
            let mut bucket = Bucket { date: date.clone(), hour: Some(hour), app: delta.app.clone(), path: delta.path.clone(),
                host: delta.host.clone(), route: delta.route.clone(), down: 0, up: 0, legacy: false };
            let mut bucket_key = key(&bucket);
            if !self.buckets.contains_key(&bucket_key) {
                if self.buckets.len() >= MAX_BUCKETS {
                    bucket.host = "Другие назначения".into(); bucket_key = key(&bucket);
                }
                // Лимит мог остаться исчерпанным и после замены хоста: новое
                // ведро не создаём (дельту всё равно учтём в сэмпле ниже).
                if self.buckets.len() < MAX_BUCKETS || self.buckets.contains_key(&bucket_key) {
                    self.buckets.insert(bucket_key.clone(), bucket);
                }
            }
            if let Some(entry) = self.buckets.get_mut(&bucket_key) {
                entry.down = entry.down.saturating_add(delta.down); entry.up = entry.up.saturating_add(delta.up);
                if entry.path.is_empty() { entry.path = delta.path.clone(); }
                self.pending.insert(bucket_key.clone());
                *self.totals.entry((date.clone(), Some(hour), name.clone(), delta.route.clone())).or_default()
                    += delta.down.saturating_add(delta.up);
            }
            let e = apps.entry((name, delta.route.clone(), delta.host.clone(), delta.connection.clone())).or_insert_with(|| Delta { down: 0, up: 0, ..delta.clone() });
            e.down = e.down.saturating_add(delta.down); e.up = e.up.saturating_add(delta.up);
        }
        self.bootstrapped = self.bootstrapped || running;
        self.latest_new = new_apps.clone();
        // Фактический интервал с прошлого измерения: тики сборщика могут
        // запаздывать, и делить байты на «одну секунду» нельзя.
        let dt = self.samples.back().map(|s| t.saturating_sub(s.t)).unwrap_or(1).clamp(1, 60);
        let sample = Sample { t, dt, apps: apps.into_values().collect(), down: physical_down, up: physical_up };
        if !self.disk.paused && running { self.evaluate(&sample, &new_apps, vpn_active); }
        else { self.sustained.clear(); }
        self.samples.push_back(sample);
        self.meta_dirty = self.meta_dirty || self.disk.events.len() != events_before;
        self.prune(t);
    }

    fn volume(&self, rule: &Rule, t: u64) -> f64 {
        let (date, hour) = date_hour(t);
        let app = (rule.app != "all").then(|| app_key(&rule.app));
        // Инкрементальные суммы вместо обхода всех вёдер на каждый тик.
        self.totals
            .iter()
            .filter(|((d, h, a, route), _)| {
                d == &date
                    && (rule.window == "day" || h == &Some(hour))
                    && app.as_ref().is_none_or(|want| a == want)
                    && (rule.source == "all" || route == &rule.source)
            })
            .map(|(_, bytes)| *bytes as f64)
            .sum::<f64>()
            / 1e9
    }

    fn evaluate(&mut self, sample: &Sample, new_apps: &HashSet<String>, vpn_active: bool) {
        for rule in self.disk.rules.clone().into_iter().filter(|r| r.enabled) {
            let candidates: Vec<&Delta> = sample.apps.iter().filter(|d|
                (rule.app == "all" || app_key(&d.app) == app_key(&rule.app))
                && (rule.source == "all" || d.route == rule.source)).collect();
            let speed = candidates.iter().map(|d| d.down as f64).sum::<f64>() * 8.0 / sample.dt as f64 / 1e6;
            let mut duration = 1;
            let actual = match rule.kind.as_str() {
                "speed" if speed >= rule.threshold => {
                    let state = self.sustained.entry(rule.id.clone()).or_insert((sample.t, sample.t));
                    if sample.t.saturating_sub(state.1) > 3 { state.0 = sample.t; }
                    state.1 = sample.t; duration = sample.t.saturating_sub(state.0) + 1;
                    if duration < rule.duration { continue; }
                    speed
                }
                "volume" => { let volume = self.volume(&rule, sample.t); if volume < rule.threshold { continue; } volume }
                "new" => {
                    let mut emitted = HashSet::new();
                    for delta in candidates.iter().filter(|d| new_apps.contains(&app_key(&d.app))) {
                        if !emitted.insert(app_key(&delta.app)) { continue; }
                        self.emit(&rule, delta, sample.t, 1.0, 1);
                    }
                    continue;
                }
                "route" if vpn_active => {
                    for delta in candidates {
                        let seen = self.route_seen.entry(rule.id.clone()).or_default();
                        if seen.len() > 20_000 { seen.clear(); }
                        let connection = if delta.connection.is_empty() { format!("{}:{}:{}", delta.app, delta.host, delta.pid) } else { delta.connection.clone() };
                        if seen.insert(connection) { self.emit(&rule, delta, sample.t, 1.0, 1); }
                    }
                    continue;
                }
                _ => { self.sustained.remove(&rule.id); continue; }
            };
            if let Some(delta) = candidates.into_iter().max_by_key(|d| d.down + d.up) {
                let mut context = delta.clone();
                if rule.app == "all" && matches!(rule.kind.as_str(), "speed" | "volume") {
                    context.app = "Вся система".into(); context.path.clear(); context.pid = 0;
                    context.host.clear(); context.route = rule.source.clone();
                }
                self.emit(&rule, &context, sample.t, actual, duration);
            }
        }
    }

    fn emit(&mut self, rule: &Rule, delta: &Delta, t: u64, actual: f64, duration: u64) {
        let millis = t.saturating_mul(1000);
        if let Some(event) = self.disk.events.iter_mut().rev().find(|e| e.rule == *rule
            && app_key(&e.app) == app_key(&delta.app) && e.source == delta.route
            && millis.saturating_sub(e.time) <= rule.cooldown.saturating_mul(1000)) {
            // Continuous thresholds update at most once per ten seconds;
            // distinct new applications/connections always count.
            if matches!(rule.kind.as_str(), "speed" | "volume") && millis.saturating_sub(event.time) < 10_000 { return; }
            self.meta_dirty = true;
            event.time = millis; event.actual = actual; event.duration = duration; event.count += 1;
            if event.snoozed_until.is_none_or(|until| until <= millis) { event.read = false; }
            event.occurrences.push(Occurrence { time: millis, actual });
            if event.occurrences.len() > 80 { event.occurrences.remove(0); }
            return;
        }
        self.meta_dirty = true;
        self.disk.events.push(Event { id: uuid::Uuid::new_v4().to_string(), rule: rule.clone(), app: delta.app.clone(),
            path: delta.path.clone(), pid: delta.pid, host: delta.host.clone(), source: delta.route.clone(), time: millis,
            read: false, snoozed_until: None, actual, duration, count: 1,
            occurrences: vec![Occurrence { time: millis, actual }] });
    }

    fn export(&self) -> Disk {
        Disk { buckets: self.buckets.values().cloned().collect(), seq: self.seq, ..self.disk.clone() }
    }
}

/// Строка журнала: полное состояние одного ведра на момент записи.
#[derive(Serialize, Deserialize)]
struct JournalLine {
    s: u64,
    b: Bucket,
}

/// Подготовленная к записи порция истории.
struct Flush {
    file: PathBuf,
    journal: PathBuf,
    lines: Vec<JournalLine>,
    snapshot: Option<Disk>, // Some → полная запись и очистка журнала
    pending: HashSet<String>,
    meta: bool,
}

impl Flush {
    fn write(&self) -> Result<(), String> {
        let _write = write_lock();
        match &self.snapshot {
            Some(disk) => {
                write_snapshot(&self.file, disk)?;
                // Все строки журнала вошли в снапшот (seq); если удалить файл
                // не удалось, они всё равно будут пропущены при загрузке.
                let _ = std::fs::remove_file(&self.journal);
                Ok(())
            }
            None => append_journal(&self.journal, &self.lines),
        }
    }
}

fn write_lock() -> &'static Mutex<()> {
    static WRITE: Mutex<()> = Mutex::new(());
    &WRITE
}

fn append_journal(path: &std::path::Path, lines: &[JournalLine]) -> Result<(), String> {
    if lines.is_empty() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    if len > 0 {
        // Недописанная при сбое строка не должна склеиться с новой.
        f.seek(SeekFrom::Start(len - 1)).map_err(|e| e.to_string())?;
        let mut last = [0u8; 1];
        f.read_exact(&mut last).map_err(|e| e.to_string())?;
        if last[0] != b'\n' {
            f.write_all(b"\n").map_err(|e| e.to_string())?;
        }
    }
    let mut buf = String::new();
    for line in lines {
        buf.push_str(&serde_json::to_string(line).map_err(|e| e.to_string())?);
        buf.push('\n');
    }
    f.write_all(buf.as_bytes()).map_err(|e| e.to_string())?;
    f.sync_data().map_err(|e| e.to_string())
}

impl Monitor {
    /// Под мьютексом: решает, что писать — журнал дельт или полный снапшот.
    fn prepare_flush(&mut self) -> Option<Flush> {
        if self.pending.is_empty() && !self.meta_dirty {
            return None;
        }
        let journal_bytes = std::fs::metadata(&self.journal).map(|m| m.len()).unwrap_or(0);
        let compact = self.meta_dirty
            || self.last_compaction.map(|at| at.elapsed() >= COMPACT_EVERY).unwrap_or(true)
            || journal_bytes >= JOURNAL_MAX;
        let pending = std::mem::take(&mut self.pending);
        let meta = std::mem::replace(&mut self.meta_dirty, false);
        let mut lines = Vec::new();
        if compact {
            self.last_compaction = Some(Instant::now());
        } else {
            for k in &pending {
                if let Some(b) = self.buckets.get(k) {
                    self.seq += 1;
                    lines.push(JournalLine { s: self.seq, b: b.clone() });
                }
            }
            if lines.is_empty() {
                // Все изменённые вёдра уже обрезаны — писать нечего.
                return None;
            }
        }
        Some(Flush {
            file: self.file.clone(),
            journal: self.journal.clone(),
            lines,
            snapshot: compact.then(|| self.export()),
            pending,
            meta,
        })
    }

    fn restore_flush(&mut self, flush: &Flush) {
        self.pending.extend(flush.pending.iter().cloned());
        self.meta_dirty = self.meta_dirty || flush.meta;
    }
}

fn monitor() -> &'static Mutex<Monitor> {
    static MONITOR: OnceLock<Mutex<Monitor>> = OnceLock::new();
    MONITOR.get_or_init(|| {
        let dir = crate::paths::vpn_dir(&crate::paths::find_tools_dir());
        let mut g = Monitor::new(dir.join("traffic_monitor_v2.json"));
        if !g.disk.imported {
            // Legacy system tuples are (download, upload), VPN tuples are reversed.
            // Only import system totals: the old VPN history overlaps those bytes.
            if let Ok(text) = std::fs::read_to_string(dir.join("traffic_system.json")) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                    if let Some(days) = v.get("days").and_then(|v| v.as_object()) {
                        for (date, value) in days {
                            if let Some(apps) = value.get("apps").and_then(|v| v.as_object()) {
                                for (app, amounts) in apps {
                                    if transport_app(app) { continue; }
                                    let Some(amounts) = amounts.as_array().filter(|a| a.len() == 2) else { continue; };
                                    let bucket = Bucket { date: date.clone(), hour: None, app: app.clone(), path: String::new(),
                                        host: String::new(), route: "unknown".into(), down: amounts[0].as_u64().unwrap_or(0),
                                        up: amounts[1].as_u64().unwrap_or(0), legacy: true };
                                    g.disk.known_apps.insert(app_key(app)); g.buckets.insert(key(&bucket), bucket);
                                }
                            }
                        }
                    }
                }
            }
            g.disk.imported = true; g.meta_dirty = true;
            // totals строились до импорта старых вёдер.
            g.rebuild_totals();
        }
        Mutex::new(g)
    })
}

pub fn record(t: u64, rows: Vec<Delta>, down: u64, up: u64, vpn_active: bool, running: bool) {
    monitor().lock().unwrap_or_else(|e| e.into_inner()).record(t, rows, down, up, vpn_active, running);
}

pub fn persist() -> Result<(), String> {
    let flush = {
        let mut g = monitor().lock().unwrap_or_else(|e| e.into_inner());
        match g.prepare_flush() {
            Some(flush) => flush,
            None => return Ok(()),
        }
    };
    let result = flush.write();
    let mut g = monitor().lock().unwrap_or_else(|e| e.into_inner());
    match &result {
        Ok(()) => g.error = None,
        Err(e) => {
            g.restore_flush(&flush);
            g.error = Some(format!("История не сохранена: {e}"));
        }
    }
    result
}

// Для редких пользовательских действий (правило, оповещение): запись идёт под
// мьютексом монитора, поэтому параллельный record()/второй save_rule не могут
// потеряться при откате, а файл не перезаписывается конкурентной записью.
fn persist_locked(g: &mut Monitor) -> Result<(), String> {
    let Some(flush) = g.prepare_flush() else { return Ok(()) };
    match flush.write() {
        Ok(()) => {
            g.error = None;
            Ok(())
        }
        Err(e) => {
            g.restore_flush(&flush);
            g.error = Some(format!("История не сохранена: {e}"));
            Err(e)
        }
    }
}

fn write_snapshot(file: &std::path::Path, disk: &Disk) -> Result<(), String> {
    let bytes = serde_json::to_vec(disk).map_err(|e| e.to_string())?;
    write_atomic(file, &bytes).map_err(|e| e.to_string())
}

pub fn start() {
    let _ = monitor();
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_secs(15));
        if let Err(e) = persist() { crate::logging::log_add("traffic", &e); }
    });
}

#[derive(Serialize)]
pub struct Report { pub rows: Vec<Bucket>, pub started_at: u64, pub error: Option<String>, pub running: bool, pub today: String }

pub fn report(days: u32) -> Report {
    let days = days.clamp(1, 30);
    let t = now();
    // `days` календарных дней включая сегодня: раньше окно было вдвое шире
    // ((days*2-1) суток), а вычитание 86400 ломалось на переходах DST.
    let oldest = local_date_days_ago(t, days as u64 - 1);
    // Копируем нужные строки под локом, собираем ответ без него.
    let (rows, started_at, error, running) = {
        let g = monitor().lock().unwrap_or_else(|e| e.into_inner());
        (
            g.buckets.values().filter(|b| b.date >= oldest).cloned().collect(),
            g.disk.started_at,
            g.error.clone(),
            g.running,
        )
    };
    Report { rows, started_at, error, running, today: date_hour(t).0 }
}

#[derive(Serialize)]
pub struct ChartPoint { pub ts: u64, pub down: f64, pub up: f64, pub apps: HashMap<String, (f64, f64)>, pub hosts: Vec<ChartHost> }

#[derive(Serialize)]
pub struct ChartHost { pub app: String, pub host: String, pub route: String, pub pid: u32, pub down: f64, pub up: f64 }

pub fn chart(range: &str, source: &str) -> Vec<ChartPoint> {
    let span = match range { "15m" => 900u64, "1h" => 3600, _ => 300 };
    let width = span / 60;
    let t = now();
    // Календарные вёдра: тогда последнее (текущее) действительно неполное.
    let now_bucket = t / width;
    let mut points: Vec<ChartPoint> = (0..60u64).map(|i| ChartPoint {
        ts: now_bucket.saturating_sub(59 - i) * width, down: 0.0, up: 0.0, apps: HashMap::new(), hosts: Vec::new() }).collect();
    // Последнее ведро неполное: нормируем на реально прошедшие секунды.
    let widths: Vec<f64> = (0..60usize)
        .map(|i| (if i == 59 { (t % width + 1).max(1) } else { width }) as f64)
        .collect();
    // Короткий снимок под локом: дальше только чтение копии.
    let samples = {
        let g = monitor().lock().unwrap_or_else(|e| e.into_inner());
        g.samples.clone()
    };
    for sample in &samples {
        // Тик покрывает sample.dt секунд: его байты распределяем по вёдрам,
        // а не приписываем целиком секунде с отметкой t.
        let parts = bucket_shares(sample.t, sample.dt.saturating_mul(1000), width, now_bucket, 60);
        if parts.is_empty() { continue; }
        for delta in sample.apps.iter().filter(|d| source == "all" || d.route == source) {
            for (idx, share) in &parts {
                let factor = 8.0 / widths[*idx] / 1e6;
                let down = delta.down as f64 * share * factor;
                let up = delta.up as f64 * share * factor;
                let point = &mut points[*idx];
                let entry = point.apps.entry(delta.app.clone()).or_default();
                entry.0 += down; entry.1 += up;
                if let Some(host) = point.hosts.iter_mut().find(|h| h.app == delta.app && h.host == delta.host && h.route == delta.route) {
                    host.down += down; host.up += up;
                } else {
                    point.hosts.push(ChartHost { app: delta.app.clone(), host: delta.host.clone(), route: delta.route.clone(),
                        pid: delta.pid, down, up });
                }
                if source != "all" { point.down += down; point.up += up; }
            }
        }
        if source == "all" {
            for (idx, share) in &parts {
                let factor = 8.0 / widths[*idx] / 1e6;
                points[*idx].down += sample.down as f64 * share * factor;
                points[*idx].up += sample.up as f64 * share * factor;
            }
        }
    }
    points
}

#[derive(Serialize)]
pub struct Alerts { pub rules: Vec<Rule>, pub events: Vec<Event>, pub paused: bool, pub error: Option<String>, pub running: bool }

pub fn alerts() -> Alerts {
    let g = monitor().lock().unwrap_or_else(|e| e.into_inner());
    Alerts { rules: g.disk.rules.clone(), events: g.disk.events.clone(), paused: g.disk.paused, error: g.error.clone(), running: g.running }
}

pub fn save_rule(mut rule: Rule) -> Result<Alerts, String> {
    rule.validate()?;
    let mut g = monitor().lock().unwrap_or_else(|e| e.into_inner());
    // Запись и возможный откат идут под одним мьютексом: параллельный record()
    // или второй save_rule не теряются.
    let backup = (g.disk.clone(), g.sustained.clone(), g.route_seen.clone());
    if rule.id.is_empty() { rule.id = uuid::Uuid::new_v4().to_string(); }
    g.sustained.remove(&rule.id);
    g.route_seen.remove(&rule.id);
    if let Some(existing) = g.disk.rules.iter_mut().find(|r| r.id == rule.id) { *existing = rule; }
    else {
        if g.disk.rules.len() >= 100 { return Err("Можно сохранить до 100 правил".into()); }
        g.disk.rules.push(rule);
    }
    g.meta_dirty = true;
    match persist_locked(&mut g) {
        Ok(()) => { drop(g); Ok(alerts()) }
        Err(e) => {
            g.disk = backup.0;
            g.sustained = backup.1;
            g.route_seen = backup.2;
            Err(e)
        }
    }
}

pub fn alert_action(action: &str, ids: &[String], value: bool) -> Result<Alerts, String> {
    let mut g = monitor().lock().unwrap_or_else(|e| e.into_inner());
    let backup = (g.disk.clone(), g.sustained.clone(), g.route_seen.clone());
    match action {
        "pause" => { g.disk.paused = value; g.sustained.clear(); }
        "delete_rule" => {
            g.disk.rules.retain(|r| !ids.contains(&r.id));
            // события удалённого правила больше не нужны
            g.disk.events.retain(|e| !ids.contains(&e.rule.id));
            for id in ids { g.sustained.remove(id); g.route_seen.remove(id); }
        }
        "read" | "snooze" => {
            for event in g.disk.events.iter_mut().filter(|e| ids.contains(&e.id)) {
                if action == "read" { event.read = value; }
                else { event.snoozed_until = value.then(|| (now() + 3600) * 1000); if value { event.read = true; } }
            }
        }
        _ => return Err("Неизвестное действие с оповещениями".into()),
    }
    g.meta_dirty = true;
    match persist_locked(&mut g) {
        Ok(()) => { drop(g); Ok(alerts()) }
        Err(e) => {
            g.disk = backup.0;
            g.sustained = backup.1;
            g.route_seen = backup.2;
            Err(e)
        }
    }
}

pub fn check_rule(id: &str) -> Result<String, String> {
    let g = monitor().lock().unwrap_or_else(|e| e.into_inner());
    let rule = g.disk.rules.iter().find(|r| r.id == id).ok_or("Правило не найдено")?;
    if !g.running { return Ok("Системный сборщик недоступен. Проверить условие сейчас нельзя.".into()); }
    if !rule.enabled || g.disk.paused { return Ok("Правило сохранено и находится на паузе.".into()); }
    let sample = g.samples.back().ok_or("Ожидание первого измерения")?;
    if now().saturating_sub(sample.t) > 5 { return Ok("Нет свежих системных измерений. Ожидание сборщика.".into()); }
    match rule.kind.as_str() {
        "speed" => {
            let speed = sample.apps.iter().filter(|d| (rule.app == "all" || app_key(&rule.app) == app_key(&d.app))
                && (rule.source == "all" || d.route == rule.source)).map(|d| d.down as f64).sum::<f64>()
                * 8.0 / sample.dt as f64 / 1e6;
            let duration = g.sustained.get(id).map(|(start, _)| sample.t.saturating_sub(*start) + 1).unwrap_or(0);
            Ok(format!("Сейчас {:.2} Мбит/с; порог {:.2} Мбит/с. Выше порога {} из {} с.", speed, rule.threshold, duration, rule.duration))
        }
        "volume" => Ok(format!("Расход за текущий {}: {:.3} ГБ; порог {:.3} ГБ.", if rule.window == "hour" { "час" } else { "день" }, g.volume(rule, sample.t), rule.threshold)),
        "new" => {
            let count = g.latest_new.iter().filter(|app| (rule.app == "all" || **app == app_key(&rule.app))
                && sample.apps.iter().any(|d| app_key(&d.app) == **app && (rule.source == "all" || d.route == rule.source))).count();
            Ok(format!("В последнем измерении новых приложений по условию: {count}. Всего известных: {}.", g.disk.known_apps.len()))
        }
        _ => {
            let count = sample.apps.iter().filter(|d| (rule.app == "all" || app_key(&d.app) == app_key(&rule.app)) && d.route == rule.source)
                .map(|d| &d.connection).collect::<HashSet<_>>().len();
            Ok(if g.vpn_active { format!("VPN работает. В последнем измерении соединений по выбранному маршруту: {count}. Неопределённые маршруты пропущены.") }
                else { "VPN сейчас выключен; условие маршрута не выполняется.".into() })
        }
    }
}

#[cfg(test)]
#[path = "traffic_monitor_tests.rs"]
mod tests;
