//! Persistent traffic reports and rules. The collectors feed byte deltas here;
//! no part of collection or rule evaluation depends on an open webview.
use chrono::{Local, TimeZone, Timelike};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const RETAIN_DAYS: i64 = 62;
const MAX_EVENTS: usize = 1000;
const MAX_BUCKETS: usize = 250_000;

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

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Delta {
    pub app: String,
    pub path: String,
    pub host: String,
    pub route: String,
    pub pid: u32,
    pub down: u64,
    pub up: u64,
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
            paused: false, known_apps: HashSet::new() }
    }
}

#[derive(Clone)]
struct Sample { t: u64, apps: Vec<Delta>, down: u64, up: u64 }

struct Monitor {
    disk: Disk,
    buckets: HashMap<String, Bucket>,
    samples: VecDeque<Sample>,
    sustained: HashMap<String, (u64, u64)>,
    route_seen: HashMap<String, HashSet<String>>,
    bootstrapped: bool,
    dirty: bool,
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

impl Monitor {
    fn new(file: PathBuf) -> Self {
        let mut error = None;
        let disk = match std::fs::read_to_string(&file) {
            Ok(text) => match serde_json::from_str::<Disk>(&text) {
                Ok(disk) => disk,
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
        let mut monitor = Self { disk, buckets: HashMap::new(), samples: VecDeque::new(),
            sustained: HashMap::new(), route_seen: HashMap::new(), bootstrapped: false, dirty: false, file, error, running: false,
            vpn_active: false, latest_new: HashSet::new() };
        for bucket in std::mem::take(&mut monitor.disk.buckets) {
            monitor.buckets.insert(key(&bucket), bucket);
        }
        monitor.prune(now());
        monitor
    }

    fn prune(&mut self, t: u64) {
        let (oldest, _) = date_hour(t.saturating_sub(RETAIN_DAYS as u64 * 86400));
        self.buckets.retain(|_, b| b.date >= oldest);
        while self.samples.front().is_some_and(|s| t.saturating_sub(s.t) > 3600) { self.samples.pop_front(); }
        if self.disk.events.len() > MAX_EVENTS { self.disk.events.drain(..self.disk.events.len() - MAX_EVENTS); }
    }

    fn record(&mut self, t: u64, rows: Vec<Delta>, physical_down: u64, physical_up: u64, vpn_active: bool, running: bool) {
        self.running = running;
        self.vpn_active = vpn_active;
        let (date, hour) = date_hour(t);
        let mut apps: HashMap<(String, String, String, String), Delta> = HashMap::new();
        let mut new_apps = HashSet::new();
        for delta in rows.into_iter().filter(|d| d.down + d.up > 0 && !transport_app(&d.app)) {
            let name = app_key(&delta.app);
            if self.disk.known_apps.insert(name.clone()) && self.bootstrapped { new_apps.insert(name.clone()); }
            let mut bucket = Bucket { date: date.clone(), hour: Some(hour), app: delta.app.clone(), path: delta.path.clone(),
                host: delta.host.clone(), route: delta.route.clone(), down: 0, up: 0, legacy: false };
            let mut bucket_key = key(&bucket);
            if self.buckets.len() >= MAX_BUCKETS && !self.buckets.contains_key(&bucket_key) {
                bucket.host = "Другие назначения".into(); bucket_key = key(&bucket);
            }
            let entry = self.buckets.entry(bucket_key).or_insert(bucket);
            entry.down = entry.down.saturating_add(delta.down); entry.up = entry.up.saturating_add(delta.up);
            if entry.path.is_empty() { entry.path = delta.path.clone(); }
            let e = apps.entry((name, delta.route.clone(), delta.host.clone(), delta.connection.clone())).or_insert_with(|| Delta { down: 0, up: 0, ..delta.clone() });
            e.down = e.down.saturating_add(delta.down); e.up = e.up.saturating_add(delta.up);
        }
        self.bootstrapped = self.bootstrapped || running;
        self.latest_new = new_apps.clone();
        let sample = Sample { t, apps: apps.into_values().collect(), down: physical_down, up: physical_up };
        if !self.disk.paused && running { self.evaluate(&sample, &new_apps, vpn_active); }
        else { self.sustained.clear(); }
        self.samples.push_back(sample);
        self.dirty = true;
        self.prune(t);
    }

    fn volume(&self, rule: &Rule, t: u64) -> f64 {
        let (date, hour) = date_hour(t);
        self.buckets.values().filter(|b| b.date == date && (rule.window == "day" || b.hour == Some(hour))
            && (rule.app == "all" || app_key(&b.app) == app_key(&rule.app))
            && (rule.source == "all" || b.route == rule.source)).map(|b| (b.down + b.up) as f64).sum::<f64>() / 1e9
    }

    fn evaluate(&mut self, sample: &Sample, new_apps: &HashSet<String>, vpn_active: bool) {
        for rule in self.disk.rules.clone().into_iter().filter(|r| r.enabled) {
            let candidates: Vec<&Delta> = sample.apps.iter().filter(|d|
                (rule.app == "all" || app_key(&d.app) == app_key(&rule.app))
                && (rule.source == "all" || d.route == rule.source)).collect();
            let speed = candidates.iter().map(|d| d.down as f64 * 8.0 / 1e6).sum::<f64>();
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
            && millis.saturating_sub(e.time) <= rule.cooldown * 1000) {
            // Continuous thresholds update at most once per ten seconds;
            // distinct new applications/connections always count.
            if matches!(rule.kind.as_str(), "speed" | "volume") && millis.saturating_sub(event.time) < 10_000 { return; }
            event.time = millis; event.actual = actual; event.duration = duration; event.count += 1;
            if event.snoozed_until.is_none_or(|until| until <= millis) { event.read = false; }
            event.occurrences.push(Occurrence { time: millis, actual });
            if event.occurrences.len() > 80 { event.occurrences.remove(0); }
            return;
        }
        self.disk.events.push(Event { id: uuid::Uuid::new_v4().to_string(), rule: rule.clone(), app: delta.app.clone(),
            path: delta.path.clone(), pid: delta.pid, host: delta.host.clone(), source: delta.route.clone(), time: millis,
            read: false, snoozed_until: None, actual, duration, count: 1,
            occurrences: vec![Occurrence { time: millis, actual }] });
    }

    fn export(&self) -> Disk {
        Disk { buckets: self.buckets.values().cloned().collect(), ..self.disk.clone() }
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
            g.disk.imported = true; g.dirty = true;
        }
        Mutex::new(g)
    })
}

pub fn record(t: u64, rows: Vec<Delta>, down: u64, up: u64, vpn_active: bool, running: bool) {
    monitor().lock().unwrap_or_else(|e| e.into_inner()).record(t, rows, down, up, vpn_active, running);
}

pub fn persist() -> Result<(), String> {
    static WRITE: Mutex<()> = Mutex::new(());
    let _write = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let (file, disk) = {
        let mut g = monitor().lock().unwrap_or_else(|e| e.into_inner());
        if !g.dirty { return Ok(()); }
        g.dirty = false; (g.file.clone(), g.export())
    };
    let result = write_snapshot(&file, &disk);
    let mut g = monitor().lock().unwrap_or_else(|e| e.into_inner());
    match &result { Ok(()) => g.error = None, Err(e) => { g.dirty = true; g.error = Some(format!("История не сохранена: {e}")); } }
    result
}

fn write_snapshot(file: &std::path::Path, disk: &Disk) -> Result<(), String> {
        if let Some(parent) = file.parent() { std::fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
        let temp = file.with_extension("tmp");
        let bytes = serde_json::to_vec(&disk).map_err(|e| e.to_string())?;
        use std::io::Write;
        let mut target = std::fs::File::create(&temp).map_err(|e| e.to_string())?;
        target.write_all(&bytes).map_err(|e| e.to_string())?;
        target.sync_all().map_err(|e| e.to_string())?;
        drop(target);
        std::fs::rename(&temp, &file).map_err(|e| e.to_string())?;
        Ok(())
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
    let g = monitor().lock().unwrap_or_else(|e| e.into_inner());
    let days = days.clamp(1, 30);
    let (oldest, _) = date_hour(now().saturating_sub((days as u64 * 2 - 1) * 86400));
    Report { rows: g.buckets.values().filter(|b| b.date >= oldest).cloned().collect(), started_at: g.disk.started_at,
        error: g.error.clone(), running: g.running, today: date_hour(now()).0 }
}

#[derive(Serialize)]
pub struct ChartPoint { pub ts: u64, pub down: f64, pub up: f64, pub apps: HashMap<String, (f64, f64)>, pub hosts: Vec<ChartHost> }

#[derive(Serialize)]
pub struct ChartHost { pub app: String, pub host: String, pub route: String, pub pid: u32, pub down: f64, pub up: f64 }

pub fn chart(range: &str, source: &str) -> Vec<ChartPoint> {
    let span = match range { "15m" => 900, "1h" => 3600, _ => 300 };
    let width = span / 60;
    let t = now();
    let mut points: Vec<ChartPoint> = (0..60).map(|i| ChartPoint {
        ts: t.saturating_sub((59 - i) * width), down: 0.0, up: 0.0, apps: HashMap::new(), hosts: Vec::new() }).collect();
    let g = monitor().lock().unwrap_or_else(|e| e.into_inner());
    for sample in &g.samples {
        let age = t.saturating_sub(sample.t);
        if age >= span { continue; }
        let point = &mut points[(59 - age / width) as usize];
        let factor = 8.0 / width as f64 / 1e6;
        for delta in sample.apps.iter().filter(|d| source == "all" || d.route == source) {
            let entry = point.apps.entry(delta.app.clone()).or_default();
            entry.0 += delta.down as f64 * factor; entry.1 += delta.up as f64 * factor;
            if let Some(host) = point.hosts.iter_mut().find(|h| h.app == delta.app && h.host == delta.host && h.route == delta.route) {
                host.down += delta.down as f64 * factor; host.up += delta.up as f64 * factor;
            } else {
                point.hosts.push(ChartHost { app: delta.app.clone(), host: delta.host.clone(), route: delta.route.clone(),
                    pid: delta.pid, down: delta.down as f64 * factor, up: delta.up as f64 * factor });
            }
            if source != "all" { point.down += delta.down as f64 * factor; point.up += delta.up as f64 * factor; }
        }
        if source == "all" { point.down += sample.down as f64 * factor; point.up += sample.up as f64 * factor; }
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
    {
        let mut g = monitor().lock().unwrap_or_else(|e| e.into_inner());
        if rule.id.is_empty() { rule.id = uuid::Uuid::new_v4().to_string(); }
        g.sustained.remove(&rule.id);
        g.route_seen.remove(&rule.id);
        if let Some(existing) = g.disk.rules.iter_mut().find(|r| r.id == rule.id) { *existing = rule; }
        else {
            if g.disk.rules.len() >= 100 { return Err("Можно сохранить до 100 правил".into()); }
            g.disk.rules.push(rule);
        }
        g.dirty = true;
    }
    persist()?; Ok(alerts())
}

pub fn alert_action(action: &str, ids: &[String], value: bool) -> Result<Alerts, String> {
    {
        let mut g = monitor().lock().unwrap_or_else(|e| e.into_inner());
        match action {
            "pause" => { g.disk.paused = value; g.sustained.clear(); }
            "delete_rule" => { g.disk.rules.retain(|r| !ids.contains(&r.id)); for id in ids { g.sustained.remove(id); g.route_seen.remove(id); } }
            "read" | "snooze" => {
                for event in g.disk.events.iter_mut().filter(|e| ids.contains(&e.id)) {
                    if action == "read" { event.read = value; }
                    else { event.snoozed_until = value.then(|| (now() + 3600) * 1000); if value { event.read = true; } }
                }
            }
            _ => return Err("Неизвестное действие с оповещениями".into()),
        }
        g.dirty = true;
    }
    persist()?; Ok(alerts())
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
                && (rule.source == "all" || d.route == rule.source)).map(|d| d.down as f64 * 8.0 / 1e6).sum::<f64>();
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
