// traffic.rs — вкладка «Трафик»: живые соединения из clash-API sing-box.
// Раз в секунду опрашиваем GET /connections: по каждому соединению ядро
// отдаёт процесс, домен/IP, счётчики байт и цепочку (proxy/direct).
// Из дельт копим: кольцевой буфер скорости по приложениям (час посекундно),
// использование за сегодня (приложения/хосты) и историю по дням в файле.
use chrono::TimeZone;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_SECS: u64 = 3600; // секунды в буфере графика (1 час посекундно)
const SAVE_EVERY: Duration = Duration::from_secs(60);
const DAY_KEEP: usize = 14; // сколько дней хранить в файле истории

#[derive(Clone)]
struct Samp {
    t: u64,    // unix-секунды
    at: Instant, // момент записи: точная свежесть, а не целые секунды
    up: u64,
    down: u64,
} // дельта за секунду по приложению

#[derive(Clone)]
struct ConnRow {
    id: String,
    app: String,
    host: String,
    addr: String,
    path: String,
    up: u64,
    down: u64,
    chain: String,
    pid: u32,
    lport: u16,
    rport: u16,
    tcp: bool,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct DayUsage {
    apps: HashMap<String, (u64, u64)>,
    hosts: HashMap<String, (u64, u64)>,
}

struct St {
    samples: HashMap<String, VecDeque<Samp>>,
    prev: HashMap<String, (u64, u64)>, // id → суммарные (up,down) с прошлой секунды
    conns: Vec<ConnRow>,               // последний снапшот
    apps: Vec<(String, u64, u64, usize, String)>, // app → up, down, соединений, путь (снапшот)
    total_down: u64,
    total_up: u64,
    running: bool, // успешный опрос clash-API (ядро sing-box живо)
    day: String,
    usage_apps: HashMap<String, (u64, u64)>, // за сегодня
    usage_hosts: HashMap<String, (u64, u64)>,
    days: HashMap<String, DayUsage>, // прошлые дни
    last_save: Instant,
    last_merge: Option<Instant>, // прошлый опрос clash-API (для нормализации скорости)
    file: PathBuf,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// Сутки и подписи графика — в ЛОКАЛЬНОМ часовом поясе: Windows-приложение
// показывает пользователю местное время, а не UTC.
fn date_str(secs: u64) -> String {
    chrono::Local
        .timestamp_opt(secs as i64, 0)
        .single()
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

fn hhmm(secs: u64) -> String {
    chrono::Local
        .timestamp_opt(secs as i64, 0)
        .single()
        .map(|d| d.format("%H:%M").to_string())
        .unwrap_or_default()
}

fn st_cell() -> &'static Mutex<St> {
    static ST: OnceLock<Mutex<St>> = OnceLock::new();
    ST.get_or_init(|| {
        let tools = crate::paths::find_tools_dir();
        let file = crate::paths::vpn_dir(&tools).join("traffic_usage.json");
        let mut st = St {
            samples: HashMap::new(),
            prev: HashMap::new(),
            conns: Vec::new(),
            apps: Vec::new(),
            total_down: 0,
            total_up: 0,
            running: false,
            day: date_str(now()),
            usage_apps: HashMap::new(),
            usage_hosts: HashMap::new(),
            days: HashMap::new(),
            last_save: Instant::now(),
            last_merge: None,
            file,
        };
        st.load();
        Mutex::new(st)
    })
}

fn client() -> &'static reqwest::blocking::Client {
    static C: OnceLock<reqwest::blocking::Client> = OnceLock::new();
    C.get_or_init(|| {
        reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap_or_else(|_| reqwest::blocking::Client::new())
    })
}

fn fetch() -> Option<serde_json::Value> {
    let url = format!("http://127.0.0.1:{}/connections", crate::conn::vpn_api());
    let resp = client().get(&url).send().ok()?;
    if resp.status().as_u16() != 200 {
        return None;
    }
    resp.json::<serde_json::Value>().ok()
}

// svchost и прочие системные хвосты собираем в «Windows», пустое — «Прочее»
fn norm_app(p: &str) -> String {
    let p = p.trim();
    if p.is_empty() {
        return "Прочее".into();
    }
    let lower = p.to_lowercase();
    if lower.contains("svchost") {
        return "Windows".into();
    }
    let name = if lower.ends_with(".exe") {
        p[..p.len() - 4].to_string()
    } else {
        p.to_string()
    };
    if name.is_empty() {
        "Прочее".into()
    } else {
        name
    }
}

// Возвращает готовую к записи историю, если она изменилась (смена суток):
// запись на диск выполняется вызывающим уже БЕЗ мьютекса.
fn merge(g: &mut St, v: &serde_json::Value) -> Option<(PathBuf, Vec<u8>)> {
    let t = now();
    let mut pending = None;
    // Фактический интервал с прошлого опроса: HTTP-запрос к clash-API занимает
    // время, поэтому «одна секунда» — только номинал. В буфер скорости кладём
    // байты в пересчёте на секунду, а расход за день остаётся сырым.
    let elapsed = g.last_merge.map(|i| i.elapsed().as_secs_f64()).unwrap_or(1.0).clamp(1.0, 10.0);
    g.last_merge = Some(Instant::now());
    // смена суток: вчерашний день — в файл, счётчики сегодня — с нуля
    let today = date_str(t);
    if today != g.day {
        let old_day = std::mem::replace(&mut g.day, today);
        g.days.insert(
            old_day,
            DayUsage {
                apps: std::mem::take(&mut g.usage_apps),
                hosts: std::mem::take(&mut g.usage_hosts),
            },
        );
        pending = Some(prepare_save(g));
    }
    g.total_down = v.get("downloadTotal").and_then(|x| x.as_u64()).unwrap_or(g.total_down);
    g.total_up = v.get("uploadTotal").and_then(|x| x.as_u64()).unwrap_or(g.total_up);
    let empty = Vec::new();
    let conns = v
        .get("connections")
        .and_then(|x| x.as_array())
        .unwrap_or(&empty);
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut rows: Vec<ConnRow> = Vec::with_capacity(conns.len());
    let mut dapp: HashMap<String, (u64, u64)> = HashMap::new();
    let mut dhost: HashMap<String, (u64, u64)> = HashMap::new();
    for c in conns {
        let id = c.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if id.is_empty() {
            continue;
        }
        seen.insert(id.clone());
        let up = c.get("upload").and_then(|x| x.as_u64()).unwrap_or(0);
        let down = c.get("download").and_then(|x| x.as_u64()).unwrap_or(0);
        let m = c.get("metadata");
        // sing-box 1.14 отдаёт только processPath (полный путь к exe) — короткого
        // поля process в ответе нет; имя приложения берём из базового имени пути
        let proc_field = m
            .and_then(|x| x.get("process"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim();
        let proc_path = m
            .and_then(|x| x.get("processPath"))
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let proc_name = if !proc_field.is_empty() {
            proc_field.to_string()
        } else {
            proc_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        };
        let app = norm_app(&proc_name);
        let host_raw = m
            .and_then(|x| x.get("host"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let host = if host_raw.is_empty() {
            m.and_then(|x| x.get("destinationIP"))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string()
        } else {
            host_raw
        };
        let addr = m
            .and_then(|x| x.get("destinationIP"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let chains: Vec<String> = c
            .get("chains")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|y| y.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let chain = if chains.iter().any(|x| x == "direct") {
            "direct"
        } else {
            "vpn"
        }
        .to_string();
        // новое соединение даёт нулевую дельту (его прошлые байты не в этом тике) —
        // график остаётся ровным, дальше всё считается инкрементально
        let (du, dd) = match g.prev.get(&id) {
            Some((pu, pd)) => (up.saturating_sub(*pu), down.saturating_sub(*pd)),
            None => (0, 0),
        };
        g.prev.insert(id.clone(), (up, down));
        rows.push(ConnRow {
            id,
            app: app.clone(),
            host: host.clone(),
            addr,
            path: proc_path.trim().to_string(),
            up,
            down,
            chain,
            pid: m.and_then(|x| x.get("processID").or_else(|| x.get("pid"))).and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            lport: metadata_port(m, "sourcePort"),
            rport: metadata_port(m, "destinationPort"),
            tcp: m.and_then(|x| x.get("network")).and_then(|x| x.as_str()).unwrap_or("tcp") != "udp",
        });
        if du + dd > 0 {
            let e = dapp.entry(app).or_insert((0, 0));
            e.0 += du;
            e.1 += dd;
            if !host.is_empty() {
                let e = dhost.entry(host).or_insert((0, 0));
                e.0 += du;
                e.1 += dd;
            }
        }
    }
    g.prev.retain(|id, _| seen.contains(id));
    // снапшот соединений и агрегат по приложениям
    let mut agg: HashMap<String, (u64, u64, usize, String)> = HashMap::new();
    for r in &rows {
        let e = agg
            .entry(r.app.clone())
            .or_insert_with(|| (0, 0, 0, String::new()));
        e.0 += r.up;
        e.1 += r.down;
        e.2 += 1;
        // путь берём у первого соединения, где он вообще есть
        if e.3.is_empty() {
            e.3 = r.path.clone();
        }
    }
    let mut apps: Vec<(String, u64, u64, usize, String)> =
        agg.into_iter().map(|(k, (u, d, c, p))| (k, u, d, c, p)).collect();
    // По числу соединений, затем по суммарному объёму — явно и предсказуемо.
    apps.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| (b.1 + b.2).cmp(&(a.1 + a.2))));
    g.apps = apps;
    g.conns = rows;
    // дельты → кольцевой буфер графика + использование
    for (app, (du, dd)) in dapp {
        // для графика/скорости — байт в секунду по фактическому интервалу
        let su = (du as f64 / elapsed) as u64;
        let sd = (dd as f64 / elapsed) as u64;
        let dq = g.samples.entry(app.clone()).or_insert_with(VecDeque::new);
        if dq.back().map(|s| s.t) == Some(t) {
            let b = dq.back_mut().unwrap();
            b.at = Instant::now();
            b.up += su;
            b.down += sd;
        } else {
            dq.push_back(Samp { t, at: Instant::now(), up: su, down: sd });
        }
        while dq
            .front()
            .map(|s| t.saturating_sub(s.t) > MAX_SECS)
            .unwrap_or(false)
        {
            dq.pop_front();
        }
        let e = g.usage_apps.entry(app).or_insert((0, 0));
        e.0 += du;
        e.1 += dd;
    }
    for (host, (du, dd)) in dhost {
        let e = g.usage_hosts.entry(host).or_insert((0, 0));
        e.0 += du;
        e.1 += dd;
    }
    pending
}

fn metadata_port(metadata: Option<&serde_json::Value>, name: &str) -> u16 {
    metadata.and_then(|m| m.get(name)).and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
        .and_then(|v| u16::try_from(v).ok()).unwrap_or(0)
}

/// Route association requires the local port, remote port, transport and owner.
/// An IP alone is shared by many applications and never proves a VPN route.
pub fn flow_route(pid: u32, app: &str, tcp: bool, lport: u16, rport: u16, remote: &str, host: &str, vpn_active: bool) -> String {
    let g = st_cell().lock().unwrap_or_else(|e| e.into_inner());
    if g.running {
        let matches: Vec<&ConnRow> = g.conns.iter().filter(|c| c.lport != 0 && c.lport == lport && c.rport == rport && c.tcp == tcp
            && (c.addr == remote || (!host.is_empty() && c.host.eq_ignore_ascii_case(host)))
            && if c.pid != 0 { c.pid == pid } else {
                crate::traffic_monitor::app_key(&c.path) == crate::traffic_monitor::app_key(app)
                    || (c.app == "Windows" && crate::traffic_monitor::app_key(app) == "svchost")
                    || crate::traffic_monitor::app_key(&c.app) == crate::traffic_monitor::app_key(app)
            }).collect();
        if matches.len() == 1 || (matches.len() > 1 && matches.iter().all(|c| c.addr == remote && c.chain == matches[0].chain)) {
            return matches[0].chain.clone();
        }
    }
    if vpn_active { "unknown".into() } else { "direct".into() }
}

// Подготовка истории к записи под мьютексом (только память); сама запись на
// диск делается снаружи, чтобы не блокировать UI и сборщик.
fn prepare_save(g: &mut St) -> (PathBuf, Vec<u8>) {
    g.last_save = Instant::now();
    let mut days = g.days.clone();
    days.insert(
        g.day.clone(),
        DayUsage {
            apps: g.usage_apps.clone(),
            hosts: g.usage_hosts.clone(),
        },
    );
    let mut keys: Vec<String> = days.keys().cloned().collect();
    keys.sort();
    let keep = keys.len().saturating_sub(DAY_KEEP);
    for k in keys.into_iter().take(keep) {
        days.remove(&k);
    }
    (g.file.clone(), json!({"days": days}).to_string().into_bytes())
}

fn write_save(file: PathBuf, bytes: Vec<u8>) {
    if let Err(e) = crate::traffic_monitor::write_atomic(&file, &bytes) {
        crate::logging::log_add("traffic", &format!("файл истории не записан: {}", e));
    }
}

impl St {
    fn load(&mut self) {
        let Ok(txt) = std::fs::read_to_string(&self.file) else {
            return;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) else {
            // Битый JSON (например, оборванная запись): сохраняем его рядом, а
            // не молча выбрасываем всю историю без следов.
            let backup = self.file.with_extension(format!("unreadable-{}.json", now()));
            let _ = std::fs::copy(&self.file, &backup);
            crate::logging::log_add(
                "traffic",
                &format!("файл истории повреждён, копия сохранена: {}", backup.display()),
            );
            return;
        };
        let Some(days) = v.get("days").and_then(|x| x.as_object()) else {
            return;
        };
        for (k, val) in days {
            let empty = HashMap::new();
            let apps: HashMap<String, (u64, u64)> = val
                .get("apps")
                .and_then(|x| serde_json::from_value(x.clone()).ok())
                .unwrap_or(empty);
            let hosts: HashMap<String, (u64, u64)> = val
                .get("hosts")
                .and_then(|x| serde_json::from_value(x.clone()).ok())
                .unwrap_or_default();
            if *k == self.day {
                self.usage_apps = apps;
                self.usage_hosts = hosts;
            } else {
                self.days.insert(k.clone(), DayUsage { apps, hosts });
            }
        }
    }
}

// ---------- поток-сборщик: запускается один раз при старте приложения ----------
pub fn start_collector() {
    let st = st_cell();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        if !crate::conn::vpn_core_alive() {
            if let Ok(mut g) = st.try_lock() {
                if g.running {
                    g.running = false;
                }
            }
            continue;
        }
        let snap = fetch();
        let mut pending = None;
        if let Ok(mut g) = st.try_lock() {
            match snap {
                Some(v) => {
                    pending = merge(&mut g, &v);
                    g.running = true;
                    if g.last_save.elapsed() >= SAVE_EVERY {
                        pending = Some(prepare_save(&mut g));
                    }
                }
                None => g.running = false,
            }
        }
        // Запись на диск — вне мьютекса: медленный диск не блокирует UI.
        if let Some((file, bytes)) = pending {
            write_save(file, bytes);
        }
    }
}

// ---------- DTO для команд ----------
/// Живое соединение sing-box. `up`/`down` и `TrafficApp`-поля — накопленные
/// БАЙТЫ по соединению (не скорость).
#[derive(Serialize)]
pub struct TrafficConn {
    pub id: String,
    pub app: String,
    pub host: String,
    pub addr: String,
    pub path: String,
    pub up: u64,   // байты, отдано
    pub down: u64, // байты, принято
    pub chain: String,
    pub pid: u32,
    pub lport: u16,
    pub rport: u16,
    pub tcp: bool,
}

/// Агрегат по приложению. `up`/`down` — накопленные БАЙТЫ по всем его связям.
#[derive(Serialize)]
pub struct TrafficApp {
    pub name: String,
    pub up: u64,   // байты
    pub down: u64, // байты
    pub conns: usize,
    pub path: String,
}

/// Сводка вкладки «Трафик». Единицы РАЗНЫЕ у полей:
/// `down_rate`/`up_rate` — Мбит/с, `total_down`/`total_up` — БАЙТЫ.
#[derive(Serialize)]
pub struct TrafficStateInfo {
    pub available: bool,
    pub down_rate: f64, // Мбит/с сейчас
    pub up_rate: f64,   // Мбит/с сейчас
    pub total_down: u64, // байты с запуска ядра
    pub total_up: u64,   // байты с запуска ядра
    pub conns: Vec<TrafficConn>,
    pub apps: Vec<TrafficApp>,
}

// Скорость по свежим сэмплам: знаменатель каждого приложения — реально
// покрытый сэмплами интервал (newest - oldest + 1), а не «сейчас - самый
// старый». Между слияниями (раз в секунду) в окне 2 с обычно ровно один свежий
// сэмпл: деление на 2 занижало скорость вдвое половину времени.
fn rates(samples: &HashMap<String, VecDeque<Samp>>) -> (f64, f64) {
    let fresh = Duration::from_secs(2);
    let (mut down, mut up) = (0.0f64, 0.0f64);
    for dq in samples.values() {
        let (mut a_up, mut a_down) = (0u64, 0u64);
        let (mut oldest, mut newest) = (None::<u64>, 0u64);
        for s in dq.iter().rev() {
            // Свежесть по фактическому времени: сэмпл возрастом 1.9 с не
            // должен оставаться «свежим» ещё целую секунду из-за целых t.
            if s.at.elapsed() >= fresh {
                break;
            }
            a_up += s.up;
            a_down += s.down;
            oldest = Some(oldest.map_or(s.t, |o| o.min(s.t)));
            newest = newest.max(s.t);
        }
        if let Some(o) = oldest {
            let span = (newest.saturating_sub(o) + 1).clamp(1, 2) as f64;
            down += a_down as f64 / span;
            up += a_up as f64 / span;
        }
    }
    (down * 8.0 / 1e6, up * 8.0 / 1e6)
}

pub fn state_info() -> TrafficStateInfo {
    // Короткий снимок под локом: скорости и копии списков. DTO собираем уже
    // без блокировки фонового сборщика.
    let (down_rate, up_rate, total_down, total_up, conns, apps) = {
        let g = st_cell().lock().unwrap_or_else(|e| e.into_inner());
        if !g.running {
            return TrafficStateInfo {
                available: false,
                down_rate: 0.0,
                up_rate: 0.0,
                total_down: 0,
                total_up: 0,
                conns: Vec::new(),
                apps: Vec::new(),
            };
        }
        let (down_rate, up_rate) = rates(&g.samples);
        (
            down_rate,
            up_rate,
            g.total_down,
            g.total_up,
            g.conns.clone(),
            g.apps.clone(),
        )
    };
    TrafficStateInfo {
        available: true,
        down_rate,
        up_rate,
        total_down,
        total_up,
        conns: conns
            .iter()
            .map(|r| TrafficConn {
                id: r.id.clone(),
                app: r.app.clone(),
                host: r.host.clone(),
                addr: r.addr.clone(),
                path: r.path.clone(),
                up: r.up,
                down: r.down,
                chain: r.chain.clone(),
                pid: r.pid,
                lport: r.lport,
                rport: r.rport,
                tcp: r.tcp,
            })
            .collect(),
        apps: apps
            .iter()
            .map(|(n, u, d, c, p)| TrafficApp {
                name: n.clone(),
                up: *u,
                down: *d,
                conns: *c,
                path: p.clone(),
            })
            .collect(),
    }
}

#[derive(Serialize)]
pub struct TrafficPoint {
    pub t: String, // «ЧЧ:ММ» ведра в ЛОКАЛЬНОМ времени
    pub apps: HashMap<String, f64>, // Мбит/с по приложениям
}

// диапазон: 5m → 60 ведёр по 5 с, 15m → по 15 с, 1h → по 60 с
pub fn chart(range: &str) -> Vec<TrafficPoint> {
    let (bucket, span) = match range {
        "15m" => (15u64, 900u64),
        "1h" => (60, 3600),
        _ => (5, 300),
    };
    let npts = (span / bucket) as usize;
    let t = now();
    // Вёдра привязаны к календарным границам (t / bucket), а не к «сейчас»:
    // только тогда последнее ведро действительно неполное и его нужно
    // нормировать на прошедшую часть.
    let now_bucket = t / bucket;
    let mut acc: HashMap<String, Vec<u64>> = HashMap::new();
    {
        // короткий снимок: агрегация по ведрам идёт уже без лока сборщика
        let samples = {
            let g = st_cell().lock().unwrap_or_else(|e| e.into_inner());
            g.samples.clone()
        };
        for (app, dq) in &samples {
            for s in dq.iter() {
                let b = s.t / bucket;
                if b > now_bucket || now_bucket - b >= npts as u64 {
                    continue;
                }
                let idx = (npts as u64 - 1 - (now_bucket - b)) as usize;
                let v = acc
                    .entry(app.clone())
                    .or_insert_with(|| vec![0u64; npts]);
                v[idx] += s.down;
            }
        }
    }
    let names: Vec<String> = acc.keys().cloned().collect();
    let mut out = Vec::with_capacity(npts);
    for i in 0..npts {
        let mut apps = HashMap::new();
        let start = now_bucket.saturating_sub(npts as u64 - 1 - i as u64) * bucket;
        // последнее ведро ещё не заполнилось: делим на прошедшую часть
        let width = if i + 1 == npts { (t % bucket + 1).max(1) } else { bucket };
        for n in &names {
            let bytes = acc.get(n).unwrap()[i];
            if bytes > 0 {
                apps.insert(n.clone(), bytes as f64 * 8.0 / width as f64 / 1e6);
            }
        }
        out.push(TrafficPoint {
            t: hhmm((start + bucket - 1).min(t)),
            apps,
        });
    }
    out
}

/// Расход за день. `apps`/`hosts`/`week_apps` — пары (отдано, принято) в
/// БАЙТАХ; `week` — ГБ (f64) за последние 7 дней.
#[derive(Serialize)]
pub struct TrafficUsageInfo {
    pub day: String,
    pub apps: HashMap<String, (u64, u64)>,  // (up, down) байты
    pub hosts: HashMap<String, (u64, u64)>, // (up, down) байты
    pub week: f64,                         // ГБ за последние 7 дней
    pub week_apps: HashMap<String, (u64, u64)>,
}

pub fn usage_info() -> TrafficUsageInfo {
    let t = now();
    // Короткий снимок под локом: копии карт, а расчёт недели — уже без него.
    let (day, usage_apps, usage_hosts, days) = {
        let g = st_cell().lock().unwrap_or_else(|e| e.into_inner());
        (g.day.clone(), g.usage_apps.clone(), g.usage_hosts.clone(), g.days.clone())
    };
    let mut week_bytes = usage_apps.values().map(|(u, d)| u + d).sum::<u64>();
    let mut week_apps: HashMap<String, (u64, u64)> = usage_apps.clone();
    for i in 1..7 {
        // Календарные дни, а не t - 86400: переход на летнее время делает
        // сутки короче/длиннее и один день выпадал из недельной суммы.
        let k = crate::traffic_monitor::local_date_days_ago(t, i as u64);
        if let Some(d) = days.get(&k) {
            week_bytes += d.apps.values().map(|(u, dn)| u + dn).sum::<u64>();
            for (n, (u, dn)) in &d.apps {
                let e = week_apps.entry(n.clone()).or_insert((0, 0));
                e.0 += u;
                e.1 += dn;
            }
        }
    }
    TrafficUsageInfo {
        day,
        apps: usage_apps,
        hosts: usage_hosts,
        week: week_bytes as f64 / 1e9,
        week_apps,
    }
}

// ---------- иконки exe: настоящая иконка через PowerShell (System.Drawing),
// PNG кэшируется в vpn/icons/<hash>.png; фронт превращает байты в data-URL ----------
fn icons_dir() -> PathBuf {
    let tools = crate::paths::find_tools_dir();
    let d = crate::paths::vpn_dir(&tools).join("icons");
    let _ = std::fs::create_dir_all(&d);
    d
}

const ICONS_MAX: usize = 512; // сколько иконок держим в памяти и на диске
const ICON_FILE_MAX: u64 = 512 * 1024; // PNG больше этого не читаем и не кэшируем
const ICON_FAIL_TTL: Duration = Duration::from_secs(600); // не повторять неудачу сразу
const ICON_PRUNE_EVERY: Duration = Duration::from_secs(300);

fn small_icon(b: Vec<u8>) -> Option<Vec<u8>> {
    (!b.is_empty() && b.len() as u64 <= ICON_FILE_MAX).then_some(b)
}

// Дешёвые проверки строки до обращения к файловой системе.
fn plausible_exe(key: &str) -> bool {
    !key.is_empty()
        && key.to_lowercase().ends_with(".exe")
        && !key.starts_with("\\\\")
        && !key.starts_with("//")
        && std::path::Path::new(key).is_absolute()
}

// Ограничение каталога иконок на диске: ICONS_MAX обещает лимит и в памяти,
// и на диске, иначе каталог растёт безгранично.
fn prune_icons(dir: &std::path::Path, max: usize) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    {
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| t.elapsed() < ICON_PRUNE_EVERY) {
            return;
        }
        *last = Some(Instant::now());
    }
    prune_icons_now(dir, max);
}

fn prune_icons_now(dir: &std::path::Path, max: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(SystemTime, PathBuf)> = entries
        .filter_map(|e| {
            let e = e.ok()?;
            let meta = e.metadata().ok()?;
            meta.is_file().then(|| (meta.modified().unwrap_or(UNIX_EPOCH), e.path()))
        })
        .collect();
    if files.len() <= max {
        return;
    }
    files.sort_by_key(|(m, _)| *m);
    let remove = files.len() - max;
    for (_, path) in files.into_iter().take(remove) {
        let _ = std::fs::remove_file(path);
    }
}

pub fn icons_for(paths: Vec<String>) -> HashMap<String, Vec<u8>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();
    // single-flight: два одновременных запроса не запускают PowerShell на один
    // и тот же путь дважды.
    static INFLIGHT: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    // Негативный кэш: если иконку извлечь не удалось, не запускаем PowerShell
    // заново при каждом обновлении UI.
    static FAILED: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let inflight = INFLIGHT.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
    let failed = FAILED.get_or_init(|| Mutex::new(HashMap::new()));
    let mut out: HashMap<String, Vec<u8>> = HashMap::new();
    let mut candidates: Vec<String> = Vec::new();
    // Под мьютексом кэша — только память, без обращений к файловой системе.
    {
        let g = cache.lock().unwrap_or_else(|e| e.into_inner());
        for p in paths.iter().take(ICONS_MAX) {
            let key = p.trim().to_string();
            if !plausible_exe(&key) {
                continue;
            }
            match g.get(&key) {
                Some(v) if !v.is_empty() => { out.insert(key, v.clone()); }
                _ => candidates.push(key),
            }
        }
    }
    // Негативный кэш и существование файла проверяем без удержания мьютексов:
    // is_file() на подключённом сетевом диске не должен подвешивать все вызовы.
    let not_failed: Vec<String> = {
        let f = failed.lock().unwrap_or_else(|e| e.into_inner());
        let t = Instant::now();
        candidates
            .into_iter()
            .filter(|k| f.get(k).map(|at| t.saturating_duration_since(*at) >= ICON_FAIL_TTL).unwrap_or(true))
            .collect()
    };
    let existing: Vec<String> = not_failed
        .into_iter()
        .filter(|k| std::path::Path::new(k).is_file())
        .collect();
    let mut fresh: Vec<String> = Vec::new();
    {
        let mut busy = inflight.lock().unwrap_or_else(|e| e.into_inner());
        for key in existing {
            if busy.insert(key.clone()) {
                fresh.push(key);
            }
        }
    }
    let dir = icons_dir();
    let mut written = false;
    for p in fresh {
        use std::hash::{Hash, Hasher};
        let mut hh = std::collections::hash_map::DefaultHasher::new();
        p.hash(&mut hh);
        let file = dir.join(format!("{:016x}.png", hh.finish()));
        let mut bytes: Option<Vec<u8>> = match std::fs::metadata(&file) {
            Ok(meta) if meta.len() > 0 && meta.len() <= ICON_FILE_MAX => std::fs::read(&file).ok().and_then(small_icon),
            _ => {
                let ps = format!(
                    "Add-Type -AssemblyName System.Drawing; $i=[System.Drawing.Icon]::ExtractAssociatedIcon('{}'); if($i){{ $b=$i.ToBitmap(); try{{ $b.Save('{}',[System.Drawing.Imaging.ImageFormat]::Png) }}finally{{ $b.Dispose(); $i.Dispose() }} }}",
                    p.replace('\'', "''"),
                    file.to_string_lossy().replace('\'', "''")
                );
                // run_hidden сам ограничивает запуск таймаутом (30 с).
                let ok = crate::tools::run_hidden("powershell", &["-NoProfile", "-NonInteractive", "-Command", &ps]).is_ok();
                if ok {
                    std::fs::read(&file).ok().and_then(small_icon)
                } else {
                    None
                }
            }
        };
        inflight.lock().unwrap_or_else(|e| e.into_inner()).remove(&p);
        let stored = bytes.take().unwrap_or_default();
        if !stored.is_empty() {
            failed.lock().unwrap_or_else(|e| e.into_inner()).remove(&p);
            out.insert(p.clone(), stored.clone());
            let mut c = cache.lock().unwrap_or_else(|e| e.into_inner());
            if c.len() >= ICONS_MAX {
                if let Some(k) = c.keys().next().cloned() {
                    c.remove(&k);
                }
            }
            c.insert(p, stored);
            written = true;
        } else {
            let mut f = failed.lock().unwrap_or_else(|e| e.into_inner());
            if f.len() >= ICONS_MAX * 8 {
                f.clear();
            }
            f.insert(p, Instant::now());
        }
    }
    if written {
        prune_icons(&dir, ICONS_MAX);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samp(t: u64, at: Instant, up: u64, down: u64) -> Samp {
        Samp { t, at, up, down }
    }

    #[test]
    fn rate_denominator_is_the_covered_interval() {
        let mut samples: HashMap<String, VecDeque<Samp>> = HashMap::new();
        // Один свежий секундный сэмпл: деление на «сейчас - t + 1» занижало вдвое.
        samples.insert("a".into(), VecDeque::from(vec![samp(100, Instant::now(), 0, 1_000_000)]));
        let (down, up) = rates(&samples);
        assert!((down - 8.0).abs() < 1e-6, "1 МБ/с = 8 Мбит/с, получено {down}");
        assert_eq!(up, 0.0);
        // Два последовательных сэмпла: среднее по покрытым двум секундам.
        samples.get_mut("a").unwrap().push_back(samp(101, Instant::now(), 0, 1_000_000));
        assert!((rates(&samples).0 - 8.0).abs() < 1e-6);
        // Устаревший сэмпл не должен попадать в сумму.
        let old = samp(50, Instant::now() - Duration::from_secs(5), 0, 999_999_999);
        samples.get_mut("a").unwrap().push_front(old);
        assert!((rates(&samples).0 - 8.0).abs() < 1e-6);
    }

    #[test]
    fn icon_path_checks_reject_unc_and_non_exe() {
        assert!(plausible_exe(r"C:\Windows\explorer.exe"));
        assert!(plausible_exe(r"D:\apps\APP.EXE"));
        assert!(!plausible_exe(r"\\server\share\a.exe"));
        assert!(!plausible_exe("//server/share/a.exe"));
        assert!(!plausible_exe("relative.exe"));
        assert!(!plausible_exe(r"C:\Windows\notepad.dll"));
        assert!(!plausible_exe(""));
    }

    #[test]
    fn icon_dir_is_capped_on_disk() {
        let dir = std::env::temp_dir().join(format!("sentor-icons-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..6 {
            std::fs::write(dir.join(format!("{i}.png")), b"x").unwrap();
        }
        prune_icons_now(&dir, 3);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
