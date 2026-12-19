// traffic.rs — вкладка «Трафик»: живые соединения из clash-API sing-box.
// Раз в секунду опрашиваем GET /connections: по каждому соединению ядро
// отдаёт процесс, домен/IP, счётчики байт и цепочку (proxy/direct).
// Из дельт копим: кольцевой буфер скорости по приложениям (час посекундно),
// использование за сегодня (приложения/хосты) и историю по дням в файле.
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
    t: u64, // unix-секунды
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
    file: PathBuf,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// дни с эпохи → «YYYY-MM-DD» (алгоритм Хиннанта, без внешних крейтов)
fn date_str(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}", y, m, d)
}

fn hhmm(secs: u64) -> String {
    let s = secs % 86400;
    format!("{:02}:{:02}", s / 3600, s % 3600 / 60)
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

fn merge(g: &mut St, v: &serde_json::Value) {
    let t = now();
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
        save(g);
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
    // снапшот соединений и агрегат по приложениям (сортировка по отдаче)
    let mut agg: HashMap<String, (u64, u64, usize, String)> = HashMap::new();
    for r in &rows {
        let e = agg
            .entry(r.app.clone())
            .or_insert_with(|| (0, 0, 0, r.path.clone()));
        e.0 += r.up;
        e.1 += r.down;
        e.2 += 1;
    }
    let mut apps: Vec<(String, u64, u64, usize, String)> =
        agg.into_iter().map(|(k, (u, d, c, p))| (k, u, d, c, p)).collect();
    apps.sort_by(|a, b| b.2.cmp(&a.2));
    g.apps = apps;
    g.conns = rows;
    // дельты → кольцевой буфер графика + использование
    for (app, (du, dd)) in dapp {
        let dq = g.samples.entry(app.clone()).or_insert_with(VecDeque::new);
        if dq.back().map(|s| s.t) == Some(t) {
            let b = dq.back_mut().unwrap();
            b.up += du;
            b.down += dd;
        } else {
            dq.push_back(Samp { t, up: du, down: dd });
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

fn save(g: &mut St) {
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
    if let Some(dir) = g.file.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::write(&g.file, json!({"days": days}).to_string().as_bytes()) {
        crate::logging::log_add("traffic", &format!("файл истории не записан: {}", e));
    }
}

impl St {
    fn load(&mut self) {
        let Ok(txt) = std::fs::read_to_string(&self.file) else {
            return;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) else {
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
        if let Ok(mut g) = st.try_lock() {
            match snap {
                Some(v) => {
                    merge(&mut g, &v);
                    g.running = true;
                    if g.last_save.elapsed() >= SAVE_EVERY {
                        save(&mut g);
                    }
                }
                None => g.running = false,
            }
        }
    }
}

// ---------- DTO для команд ----------
#[derive(Serialize)]
pub struct TrafficConn {
    pub id: String,
    pub app: String,
    pub host: String,
    pub addr: String,
    pub path: String,
    pub up: u64,
    pub down: u64,
    pub chain: String,
    pub pid: u32,
    pub lport: u16,
    pub rport: u16,
    pub tcp: bool,
}

#[derive(Serialize)]
pub struct TrafficApp {
    pub name: String,
    pub up: u64,
    pub down: u64,
    pub conns: usize,
    pub path: String,
}

#[derive(Serialize)]
pub struct TrafficStateInfo {
    pub available: bool,
    pub down_rate: f64, // Мбит/с сейчас
    pub up_rate: f64,
    pub total_down: u64,
    pub total_up: u64,
    pub conns: Vec<TrafficConn>,
    pub apps: Vec<TrafficApp>,
}

pub fn state_info() -> TrafficStateInfo {
    let t = now();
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
    let (mut du, mut dd) = (0u64, 0u64);
    for dq in g.samples.values() {
        for s in dq.iter().rev() {
            if t.saturating_sub(s.t) >= 2 {
                break;
            }
            du += s.up;
            dd += s.down;
        }
    }
    TrafficStateInfo {
        available: true,
        down_rate: dd as f64 * 8.0 / 2.0 / 1e6,
        up_rate: du as f64 * 8.0 / 2.0 / 1e6,
        total_down: g.total_down,
        total_up: g.total_up,
        conns: g
            .conns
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
        apps: g
            .apps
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
    pub t: String, // «ЧЧ:ММ» конца ведра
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
    let mut acc: HashMap<String, Vec<u64>> = HashMap::new();
    {
        let g = st_cell().lock().unwrap_or_else(|e| e.into_inner());
        for (app, dq) in &g.samples {
            for s in dq.iter() {
                let age = t.saturating_sub(s.t);
                if age >= span {
                    continue;
                }
                let idx = npts - 1 - (age / bucket) as usize;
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
        for n in &names {
            let bytes = acc.get(n).unwrap()[i];
            if bytes > 0 {
                apps.insert(n.clone(), bytes as f64 * 8.0 / bucket as f64 / 1e6);
            }
        }
        out.push(TrafficPoint {
            t: hhmm(t.saturating_sub((npts as u64 - 1 - i as u64) * bucket)),
            apps,
        });
    }
    out
}

#[derive(Serialize)]
pub struct TrafficUsageInfo {
    pub day: String,
    pub apps: HashMap<String, (u64, u64)>,
    pub hosts: HashMap<String, (u64, u64)>,
    pub week: f64, // GB за последние 7 дней
    pub week_apps: HashMap<String, (u64, u64)>,
}

pub fn usage_info() -> TrafficUsageInfo {
    let t = now();
    let g = st_cell().lock().unwrap_or_else(|e| e.into_inner());
    let mut week_bytes = g
        .usage_apps
        .values()
        .map(|(u, d)| u + d)
        .sum::<u64>();
    let mut week_apps: HashMap<String, (u64, u64)> = g.usage_apps.clone();
    for i in 1..7 {
        let k = date_str(t - i as u64 * 86400);
        if let Some(d) = g.days.get(&k) {
            week_bytes += d.apps.values().map(|(u, dn)| u + dn).sum::<u64>();
            for (n, (u, dn)) in &d.apps {
                let e = week_apps.entry(n.clone()).or_insert((0, 0));
                e.0 += u;
                e.1 += dn;
            }
        }
    }
    TrafficUsageInfo {
        day: g.day.clone(),
        apps: g.usage_apps.clone(),
        hosts: g.usage_hosts.clone(),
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

pub fn icons_for(paths: Vec<String>) -> HashMap<String, Vec<u8>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut out: HashMap<String, Vec<u8>> = HashMap::new();
    let mut fresh: Vec<String> = Vec::new();
    {
        let g = cache.lock().unwrap_or_else(|e| e.into_inner());
        for p in &paths {
            let key = p.trim().to_string();
            if key.is_empty() || !key.to_lowercase().ends_with(".exe") {
                continue;
            }
            match g.get(&key) {
                Some(v) if !v.is_empty() => { out.insert(key, v.clone()); }
                _ if !fresh.contains(&key) => fresh.push(key),
                _ => {}
            }
        }
    }
    let dir = icons_dir();
    for p in fresh {
        use std::hash::{Hash, Hasher};
        let mut hh = std::collections::hash_map::DefaultHasher::new();
        p.hash(&mut hh);
        let file = dir.join(format!("{:016x}.png", hh.finish()));
        let mut bytes: Option<Vec<u8>> = match std::fs::read(&file) {
            Ok(b) if !b.is_empty() => Some(b),
            _ => {
                let ps = format!(
                    "Add-Type -AssemblyName System.Drawing; $i=[System.Drawing.Icon]::ExtractAssociatedIcon('{}'); if($i){{ $b=$i.ToBitmap(); try{{ $b.Save('{}',[System.Drawing.Imaging.ImageFormat]::Png) }}finally{{ $b.Dispose(); $i.Dispose() }} }}",
                    p.replace('\'', "''"),
                    file.to_string_lossy().replace('\'', "''")
                );
                let ok = crate::tools::run_hidden("powershell", &["-NoProfile", "-NonInteractive", "-Command", &ps]).is_ok();
                if ok {
                    std::fs::read(&file).ok().filter(|b| !b.is_empty())
                } else {
                    None
                }
            }
        };
        let stored = bytes.take().unwrap_or_default();
        if !stored.is_empty() {
            out.insert(p.clone(), stored.clone());
            cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(p, stored);
        }
    }
    out
}
