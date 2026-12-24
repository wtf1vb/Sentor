// trafsys.rs — системный счётчик трафика ВСЕЙ ОС, без привязки к VPN.
// Источники:
//   • ETW Microsoft-Windows-Kernel-Network (7dd42a49-…) — события send/recv по
//     каждому пакету: PID, байты, IP:порт, TCP/UDP. 10/11 — TCPv4,
//     26/27 — TCPv6, 42/43 — UDPv4, 58/59 — UDPv6 (send/recv).
//   • ETW Microsoft-Windows-DNS-Client (1c95126e-…) — ответы DNS: кто какой
//     домен получил (глобальная карта IP→домен; DoH браузеров проходит мимо).
//   • DNS-кэш Windows и открытый SNI/HTTP Host новых IPv4 TCP-соединений.
//   • GetExtendedTcpTable — состояния TCP-связей (ESTABLISHED/TIME_WAIT/…).
//   • GetIfTable2 — счётчики адаптеров: приборка считается по ФИЗИЧЕСКОМУ
//     аплинку (Wi-Fi/Ethernet), иначе при поднятом TUN трафик задваивался бы
//     (приложение→TUN + sing-box→сервер).
// sing-box остаётся «украшением»: фронт сшивает наши связи с его соединениями
// по IP и вешает хост/кнопки блокировки только на туннельные.
// Потоки-«связи» живут в памяти, история дня — в traffic_system.json (14 дней).
use chrono::TimeZone;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::native::EvntraceNativeError;
use ferrisetw::trace::{stop_trace_by_name, LoggingMode, TraceError, TraceProperties};
use ferrisetw::{EventRecord, SchemaLocator, UserTrace};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, LocalFree, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::Dns::{
    DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_NO_WIRE_QUERY, DNS_RECORDW, DNS_TYPE_A,
    DNS_TYPE_AAAA, DNS_TYPE_CNAME,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetIfTable2, MIB_IF_TABLE2, MIB_TCP6ROW_OWNER_PID,
    MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[path = "trafsys_domains.rs"]
mod domains;

#[cfg(test)]
pub(crate) fn start_test_http_capture() { domains::start(); }

#[cfg(test)]
pub(crate) fn stop_test_http_capture() { domains::stop(); }

const NET_GUID: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
const DNS_GUID: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";
const TRACE_NAME: &str = "SentorTrafficSys";
const FLOW_IDLE: u64 = 120; // сек тишины, после которых связь забывается
const FLOW_MAX: usize = 8192; // страховка от распухания карты потоков
const DNS_TTL: u64 = 1800; // сек жизни записи IP→домен
const DNS_MAX: usize = 8192;
const DNS_CACHE_EVERY: Duration = Duration::from_secs(5);
// Режим просмотра кэша из ipconfig /displaydns. Без него DnsQuery_W на
// современных Windows возвращает DNS_INFO_NO_RECORDS даже для имеющихся A/AAAA.
const DNS_QUERY_CACHE_SNAPSHOT: u32 = 0x8000;
const CONNS_MAX: usize = 400; // сколько связей отдаём в снапшоте
const MAX_SECS: u64 = 3600; // секунды в буфере графика (1 час посекундно)
const SAVE_EVERY: Duration = Duration::from_secs(60);
const DAY_KEEP: usize = 14;

static ALIVE: AtomicBool = AtomicBool::new(false);
// Поколение запуска ETW: stop() увеличивает его, чтобы запоздавший запуск
// не оставил сессию «живой» после остановки.
static ETW_GEN: AtomicU64 = AtomicU64::new(0);
static SEEN_EV: AtomicBool = AtomicBool::new(false);
static TRACE: Mutex<Option<UserTrace>> = Mutex::new(None);
static ETW_ERROR: Mutex<Option<String>> = Mutex::new(None);

#[derive(Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    pid: u32,
    tcp: bool,
    rip: IpAddr,
    rport: u16,
    lport: u16,
}

// Очередь из ETW-колбэка в агрегатор: колбэк не должен ждать лок агрегатора
// (под ним опрос TCP-таблиц и адаптеров), поэтому он только кладёт событие,
// а карту потоков обновляет agg_tick.
struct NetEvent {
    key: FlowKey,
    send: bool,
    size: u32,
    t: u64,
}

const NET_QUEUE_MAX: usize = 65536; // страховка от роста очереди

fn net_queue() -> &'static Mutex<Vec<NetEvent>> {
    static Q: OnceLock<Mutex<Vec<NetEvent>>> = OnceLock::new();
    Q.get_or_init(|| Mutex::new(Vec::new()))
}

#[derive(Clone)]
struct ProxyOwner {
    process: (u32, String, String),
    client_port: u16,
    host: String,
    seen: u64,
}

fn proxy_owners() -> &'static Mutex<HashMap<FlowKey, ProxyOwner>> {
    static OWNERS: OnceLock<Mutex<HashMap<FlowKey, ProxyOwner>>> = OnceLock::new();
    OWNERS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(test)]
pub(crate) fn test_proxy_owner(pid: u32, client_port: u16, host: &str) -> bool {
    proxy_owners().lock().unwrap_or_else(|e| e.into_inner()).iter().any(|(key, owner)| {
        key.pid != pid && key.rport == 443 && !key.rip.is_loopback() && owner.process.0 == pid
            && owner.client_port == client_port && owner.host == host
    })
}

// ETW omits loopback. Attribute the engine's real network bytes to the
// application that opened this particular CONNECT, without counting twice.
pub(crate) fn proxy_owner(pid: u32, lport: u16, remote: SocketAddr, process: (u32, String, String), client_port: u16, host: String) {
    let key = FlowKey { pid, tcp: true, lport, rip: dns_ip(remote.ip()), rport: remote.port() };
    let mut map = proxy_owners().lock().unwrap_or_else(|e| e.into_inner());
    if map.len() < FLOW_MAX || map.contains_key(&key) {
        map.insert(key, ProxyOwner { process, client_port, host, seen: now() });
    }
}

#[derive(Clone)]
struct Flow {
    inb: u64,
    outb: u64,
    pin: u64,  // предыдущий тик (для дельт)
    pout: u64,
    din: u64,  // скорость последнего тика, байт/с
    dout: u64,
    first: u64,
    last: u64,
    domain: Option<String>, // найденное имя сохраняется на время жизни соединения
    domain_exact: bool, // SNI/HTTP Host относится именно к этой связи, приоритетнее DNS по IP
}

// Лёгкий снимок связи для sys_info: всё, что нужно DTO, разрешено под локом
// агрегатора, без копирования целых карт процессов/состояний/DNS.
struct FlowView {
    key: FlowKey,
    din: u64,
    dout: u64,
    tin: u64,
    tout: u64,
    first: u64,
    name: String,
    path: String,
    state: String,
    domain: Option<String>,
    domain_exact: bool,
}

#[derive(Clone)]
struct Pinfo {
    name: String,
    path: String,
    next_path_try: u64, // временная ошибка не запрещает последующие попытки
}

#[derive(Clone)]
struct Samp {
    t: u64,
    up: u64,
    down: u64,
    ms: u64, // длительность тика, за которую накоплены байты
} // сырые байты за тик по приложению

#[derive(Serialize, Deserialize, Clone, Default)]
struct DayUsage {
    apps: HashMap<String, (u64, u64)>,
    domains: HashMap<String, (u64, u64)>,
}

#[derive(Clone)]
struct AdapInfo {
    name: String,
    if_type: u32,
    active: bool,
    tunnel: bool,
    rx: u64, // байт/с за последний тик
    tx: u64,
    rx_tot: u64,
    tx_tot: u64,
}

struct Agg {
    flows: HashMap<FlowKey, Flow>,
    dns: HashMap<IpAddr, (String, u64)>, // IP → (домен, до когда жива запись)
    pids: HashMap<u32, Pinfo>,
    // физический аплинк (Wi-Fi/Ethernet) — приборка без задвоения через TUN
    phys_down: u64, // байт/с, последний тик
    phys_up: u64,
    sess_down: u64, // байт за сессию (физика)
    sess_up: u64,
    samples: HashMap<String, VecDeque<Samp>>, // имя → скорость по секундам (график)
    adapters: Vec<AdapInfo>,
    adapters_prev: HashMap<u32, (u64, u64)>, // ifIndex → (InOctets, OutOctets)
    tcp_states: HashMap<FlowKey, u32>,       // снапшот состояний прошлого тика
    day: String,
    usage_apps: HashMap<String, (u64, u64)>, // сегодня
    usage_doms: HashMap<String, (u64, u64)>,
    days: HashMap<String, DayUsage>, // прошлые дни
    last_save: Instant,
    tick_at: Instant, // когда агрегатор считал прошлый тик (для честных байт/с)
    tick_ms: u64,     // длительность прошлого тика: сырые байты → байт/с в DTO
    file: PathBuf,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// байты за тик → байт/с по фактически прошедшему времени тика
fn per_sec(bytes: u64, elapsed_ms: u64) -> u64 {
    bytes.saturating_mul(1000) / elapsed_ms.max(1)
}

// В TUN-режиме поток транспортного движка (sing-box и т.п.) дублирует трафик,
// который ETW уже учёл на стороне приложения: переатрибуции через
// proxy_owners в TUN нет. Такой поток в расход по приложениям/доменам не берём.
fn engine_side(tun_active: bool, is_owner: bool, name: &str) -> bool {
    tun_active && !is_owner && crate::traffic_monitor::transport_app(name)
}

// Правдоподобный максимум дельты счётчика адаптера за тик: скорость канала ×
// время тика с двойным запасом на округления драйвера. Неизвестная скорость (0)
// даёт очень щедрый потолок, чтобы не обнулять реальный трафик.
fn jump_cap(bits_per_sec: u64, tick_ms: u64) -> u64 {
    if bits_per_sec == 0 {
        return 1 << 40;
    }
    (bits_per_sec / 8)
        .saturating_mul(tick_ms.max(1))
        .saturating_div(1000)
        .saturating_mul(2)
        .max(1 << 20)
}

// Сутки в ЛОКАЛЬНОМ часовом поясе (как в traffic.rs и traffic_monitor.rs):
// пользователь видит местное время, перекат дня происходит в местную полночь.
fn date_str(secs: u64) -> String {
    chrono::Local
        .timestamp_opt(secs as i64, 0)
        .single()
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

fn ws16(s: &[u16]) -> String {
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf16_lossy(&s[..end])
}

fn agg_cell() -> &'static Mutex<Agg> {
    static AGG: OnceLock<Mutex<Agg>> = OnceLock::new();
    AGG.get_or_init(|| {
        let tools = crate::paths::find_tools_dir();
        let file = crate::paths::vpn_dir(&tools).join("traffic_system.json");
        let mut g = Agg {
            flows: HashMap::new(),
            dns: HashMap::new(),
            pids: HashMap::new(),
            phys_down: 0,
            phys_up: 0,
            sess_down: 0,
            sess_up: 0,
            samples: HashMap::new(),
            adapters: Vec::new(),
            adapters_prev: HashMap::new(),
            tcp_states: HashMap::new(),
            day: date_str(now()),
            usage_apps: HashMap::new(),
            usage_doms: HashMap::new(),
            days: HashMap::new(),
            last_save: Instant::now(),
            tick_at: Instant::now(),
            tick_ms: 1000,
            file,
        };
        g.load();
        Mutex::new(g)
    })
}

// ================= ETW =================

type DnsNames = HashMap<IpAddr, (String, u64)>;

fn pending_dns() -> &'static Mutex<DnsNames> {
    static PENDING: OnceLock<Mutex<DnsNames>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(HashMap::new()))
}

// Готовый снимок кэша Windows, обновляемый отдельным потоком.
fn dns_cache_slot() -> &'static Mutex<DnsNames> {
    static SLOT: OnceLock<Mutex<DnsNames>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dns_name(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.').to_lowercase();
    if name.is_empty()
        || name.parse::<IpAddr>().is_ok()
        || name.ends_with(".in-addr.arpa")
        || name.ends_with(".ip6.arpa")
    {
        return None;
    }
    Some(name)
}

fn dns_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}

// DnsGetCacheDataTable отсутствует в публичных заголовках SDK. Получаем экспорт
// динамически: если его нет, остаётся ETW. Имена и узлы списка освобождаются
// LocalFree; ответы DnsQuery_W — DnsFreeRecordList. Запросы строго из кэша,
// DNS_QUERY_NO_WIRE_QUERY запрещает отправку DNS-пакетов в сеть.
#[repr(C)]
struct DnsCacheEntry {
    next: *mut DnsCacheEntry,
    name: *mut u16,
    type1: u16,
    type2: u16,
    flags: u16,
}

fn dns_cache() -> DnsNames {
    let mut names = HashMap::new();
    unsafe {
        let library: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
        // Только системный каталог: LoadLibraryW искал бы dnsapi.dll рядом с
        // приложением и позволял подменить её своей.
        let module = LoadLibraryExW(
            library.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            return names;
        }
        let Some(proc) = GetProcAddress(module, b"DnsGetCacheDataTable\0".as_ptr()) else {
            FreeLibrary(module);
            return names;
        };
        let get_cache: unsafe extern "system" fn(*mut *mut DnsCacheEntry) -> i32 =
            std::mem::transmute(proc);
        let mut entry = std::ptr::null_mut();
        get_cache(&mut entry);
        let t = now();
        while !entry.is_null() {
            let e = &*entry;
            let next = e.next;
            if !e.name.is_null() && names.len() < DNS_MAX {
                // DNS-имя не длиннее 255 символов, ограничиваем чтение строки.
                let mut len = 0;
                while len < 256 && *e.name.add(len) != 0 {
                    len += 1;
                }
                let domain = String::from_utf16_lossy(std::slice::from_raw_parts(e.name, len));
                if let Some(domain) = dns_name(&domain) {
                    for typ in [DNS_TYPE_A, DNS_TYPE_AAAA] {
                        if e.type1 != typ && e.type2 != typ
                            && e.type1 != DNS_TYPE_CNAME && e.type2 != DNS_TYPE_CNAME
                        {
                            continue;
                        }
                        let mut records = std::ptr::null_mut();
                        let status = DnsQuery_W(
                            e.name, typ, DNS_QUERY_NO_WIRE_QUERY | DNS_QUERY_CACHE_SNAPSHOT, std::ptr::null_mut(),
                            &mut records, std::ptr::null_mut(),
                        );
                        if status == 0 {
                            let mut record = records.cast::<DNS_RECORDW>();
                            while !record.is_null() && names.len() < DNS_MAX {
                                let r = &*record;
                                let ip = match r.wType {
                                    DNS_TYPE_A => Some(IpAddr::V4(Ipv4Addr::from(r.Data.A.IpAddress.to_ne_bytes()))),
                                    DNS_TYPE_AAAA => Some(IpAddr::V6(Ipv6Addr::from(r.Data.AAAA.Ip6Address.IP6Byte))),
                                    _ => None,
                                };
                                if let Some(ip) = ip.map(dns_ip) {
                                    if !ip.is_loopback() && !ip.is_unspecified() && r.dwTtl > 0 {
                                        let exp = t + u64::from(r.dwTtl).min(DNS_TTL);
                                        names.entry(ip).or_insert_with(|| (domain.clone(), exp));
                                    }
                                }
                                record = r.pNext;
                            }
                        }
                        if !records.is_null() {
                            DnsFree(records.cast(), DnsFreeRecordList);
                        }
                    }
                }
            }
            if !e.name.is_null() {
                LocalFree(e.name.cast());
            }
            LocalFree(entry.cast());
            entry = next;
        }
        FreeLibrary(module);
    }
    names
}

// Стороны соединения из ETW. Для TCP и send, и recv кладут локальную сторону
// в saddr/sport, удалённую в daddr/dport. UDP recv разворачивает их по
// направлению пакета. Вынесено отдельно, чтобы правило закрепить тестом:
// при общем развороте recv входящий TCP приписывался к локальному IP вместо
// сервера и DNS к нему никогда не подходил.
fn endpoints(saddr: IpAddr, sport: u16, daddr: IpAddr, dport: u16, tcp: bool, send: bool) -> (IpAddr, u16, u16) {
    if tcp || send {
        (dns_ip(daddr), dport, sport)
    } else {
        (dns_ip(saddr), sport, dport)
    }
}

fn net_cb(record: &EventRecord, loc: &SchemaLocator) {
    // Карта событий сверена с манифестом этой машины через TDH (wevtutil gp):
    //   10/11 — TCPv4 send/recv, 26/27 — TCPv6, 42/43 — UDPv4, 58/59 — UDPv6.
    // Всё остальное (12-18 connect/disconnect/retransmit/copy, 28-34, 49 …)
    // байты не считает — ретрансмит (14/30) сюда специально не входит,
    // иначе TCP задваивался бы.
    let eid = record.event_id();
    let tcp = matches!(eid, 10 | 11 | 26 | 27);
    if !tcp && !matches!(eid, 42 | 43 | 58 | 59) {
        return;
    }
    let Ok(schema) = loc.event_schema(record) else {
        return;
    };
    let p = Parser::create(record, &schema);
    // спорт/дпорт/сизе: у манифеста провайдера имена строчные; порт в сетевом
    // порядке байт (outType Port) — разворачиваем
    // В заголовке бывает PID потока ядра, обработавшего пакет. Владелец
    // соединения передаётся провайдером в поле PID полезной нагрузки.
    let (Ok(pid), Ok(size), Ok(saddr), Ok(daddr), Ok(sport), Ok(dport)) = (
        p.try_parse::<u32>("PID"),
        p.try_parse::<u32>("size"),
        p.try_parse::<IpAddr>("saddr"),
        p.try_parse::<IpAddr>("daddr"),
        p.try_parse::<u16>("sport"),
        p.try_parse::<u16>("dport"),
    ) else {
        return;
    };
    if pid == 0 {
        return;
    }
    let (sport, dport) = (u16::from_be(sport), u16::from_be(dport));
    let send = eid % 2 == 0; // 10/26/42/58 — отправка (чётные), приём — нечётные
    let (rip, rport, lport) = endpoints(saddr, sport, daddr, dport, tcp, send);
    if rip.is_loopback() || rip.is_unspecified() {
        return;
    }
    if !SEEN_EV.swap(true, Ordering::Relaxed) {
        // одноразовая диагностика: подтверждаем, что парсинг полей живой
        crate::logging::log_add(
            "trafsys",
            &format!("ETW первый пакет: pid {} {}:{} → {}:{} {} байт", pid, saddr, sport, daddr, dport, size),
        );
    }
    // Только короткая критическая секция очереди: лок агрегатора не трогаем.
    let event = NetEvent { key: FlowKey { pid, tcp, rip, rport, lport }, send, size, t: now() };
    let mut queue = net_queue().lock().unwrap_or_else(|e| e.into_inner());
    if queue.len() < NET_QUEUE_MAX {
        queue.push(event);
    }
}

// Перенос событий ETW в карту потоков под локом агрегатора (раз в тик).
fn drain_net(g: &mut Agg) {
    let events = {
        let mut queue = net_queue().lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *queue)
    };
    for ev in events {
        if g.flows.len() >= FLOW_MAX && !g.flows.contains_key(&ev.key) {
            continue;
        }
        let f = g.flows.entry(ev.key).or_insert(Flow {
            inb: 0,
            outb: 0,
            pin: 0,
            pout: 0,
            din: 0,
            dout: 0,
            first: ev.t,
            last: ev.t,
            domain: None,
            domain_exact: false,
        });
        if ev.send {
            f.outb += ev.size as u64;
        } else {
            f.inb += ev.size as u64;
        }
        f.last = ev.t;
    }
}

fn dns_cb(record: &EventRecord, loc: &SchemaLocator) {
    // Сверено по TDH: QueryResults (строка IP) есть в 3008/3018/3020.
    // 3010/3011 — только адрес DNS-сервера, результатов не несут.
    let eid = record.event_id();
    if eid != 3008 && eid != 3018 && eid != 3020 {
        return;
    }
    let Ok(schema) = loc.event_schema(record) else {
        return;
    };
    let p = Parser::create(record, &schema);
    // Наш обход DNS-кэша тоже порождает DNS-Client events. Это снимок общей
    // таблицы, а не новый запрос приложения: не давать ему перезаписывать
    // только что наблюдённое имя на другом домене того же CDN-адреса.
    if record.process_id() == std::process::id()
        && p.try_parse::<u64>("QueryOptions").map(|options| {
            options & u64::from(DNS_QUERY_CACHE_SNAPSHOT) != 0
                && options & u64::from(DNS_QUERY_NO_WIRE_QUERY) != 0
        }).unwrap_or(false)
    {
        return;
    }
    let (Ok(domain), Ok(results)) = (
        p.try_parse::<String>("QueryName"),
        p.try_parse::<String>("QueryResults"),
    ) else {
        return;
    };
    if domain.is_empty() || results.is_empty() {
        return;
    }
    let Some(dom) = dns_name(&domain) else {
        return;
    };
    let exp = now() + DNS_TTL;
    // DNS-события редкие, но важные: очередь не делит лок с обходом процессов.
    let mut names = pending_dns().lock().unwrap_or_else(|e| e.into_inner());
    for tok in results.split(|c: char| c == ';' || c == ',' || c.is_whitespace()) {
        let Ok(ip) = tok.trim_matches(['[', ']']).parse::<IpAddr>() else {
            continue;
        };
        let ip = dns_ip(ip);
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }
        if names.len() < DNS_MAX || names.contains_key(&ip) {
            names.insert(ip, (dom.clone(), exp));
        }
    }
}

fn start_etw(generation: u64) {
    // Сессия переживает аварийный выход приложения. При AlreadyExist закрываем
    // только свою сессию через ControlTraceW и повторяем запуск. Обычный
    // `logman stop` без -ets её не останавливал, и вторая попытка тоже падала.
    for attempt in 0..2u8 {
        // stop() мог пройти, пока мы поднимали сессию.
        if generation != ETW_GEN.load(Ordering::Relaxed) {
            return;
        }
        let net = Provider::by_guid(NET_GUID).add_callback(net_cb).build();
        let dns = Provider::by_guid(DNS_GUID).add_callback(dns_cb).build();
        let props = TraceProperties {
            buffer_size: 128,
            min_buffer: 16,
            max_buffer: 256,
            // SYSTEM_LOGGER_MODE обязателен для подписки на системных
            // провайдеров (Kernel-Network) вне NT Kernel Logger (Win8+);
            // ferrisetw ставит сессии свой случайный GUID — требование docs
            log_file_mode: LoggingMode::EVENT_TRACE_REAL_TIME_MODE
                | LoggingMode::EVENT_TRACE_SYSTEM_LOGGER_MODE,
            ..Default::default()
        };
        let res = UserTrace::new()
            .named(TRACE_NAME.to_string())
            .set_trace_properties(props)
            .enable(net)
            .enable(dns)
            .start_and_process();
        match res {
            Ok(trace) => {
                // Проверка поколения и публикация трассы/ALIVE атомарны
                // относительно stop(): он сначала увеличивает поколение, а
                // затем забирает TRACE под тем же мьютексом. Иначе трасса могла
                // остаться живой после остановки, а ALIVE выставлен уже после неё.
                let mut slot = TRACE.lock().unwrap_or_else(|e| e.into_inner());
                if generation != ETW_GEN.load(Ordering::Relaxed) {
                    drop(slot);
                    let _ = trace.stop();
                    return;
                }
                *slot = Some(trace);
                *ETW_ERROR.lock().unwrap_or_else(|e| e.into_inner()) = None;
                ALIVE.store(true, Ordering::Relaxed);
                drop(slot);
                crate::logging::log_add("trafsys", "ETW-сессия поднята (Kernel-Network + DNS-Client)");
                return;
            }
            Err(e) => {
                crate::logging::log_add(
                    "trafsys",
                    &format!("ETW-сессия не поднялась (попытка {}): {:?}", attempt + 1, e),
                );
                let message = format!("Системный сборщик не запущен: {:?}", e);
                *ETW_ERROR.lock().unwrap_or_else(|e| e.into_inner()) = Some(message);
                if attempt == 0 && matches!(e, TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist)) {
                    match stop_trace_by_name(TRACE_NAME) {
                        Ok(()) => crate::logging::log_add("trafsys", "Оставшаяся ETW-сессия остановлена, повторяю запуск"),
                        Err(err) => {
                            let message = format!("Не удалось остановить оставшуюся ETW-сессию: {:?}", err);
                            crate::logging::log_add("trafsys", &message);
                            *ETW_ERROR.lock().unwrap_or_else(|e| e.into_inner()) = Some(message);
                            return;
                        }
                    }
                } else {
                    return;
                }
            }
        }
    }
}

pub fn stop() {
    // Сначала новое поколение: запоздавший start_etw увидит несовпадение и не
    // опубликует трассу. ALIVE сбрасываем под тем же мьютексом, что и TRACE,
    // чтобы он не стал снова true после остановки.
    ETW_GEN.fetch_add(1, Ordering::Relaxed);
    domains::stop();
    let trace = {
        let mut slot = TRACE.lock().unwrap_or_else(|e| e.into_inner());
        let trace = slot.take();
        ALIVE.store(false, Ordering::Relaxed);
        trace
    };
    if let Some(trace) = trace {
        if let Err(err) = trace.stop() {
            crate::logging::log_add("trafsys", &format!("Ошибка остановки ETW-сессии: {:?}", err));
        }
    }
}

// ================= процессы (имя/путь для PID) =================

fn refresh_pids(g: &mut Agg) {
    // Один снимок имён. Путь запрашиваем у всех процессов с соединениями,
    // в том числе появившихся до запуска Sentor, не более восьми за тик.
    let mut live = std::collections::HashSet::new();
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(h, &mut entry) == 0 {
            CloseHandle(h);
            return;
        }
        loop {
            let pid = entry.th32ProcessID;
            live.insert(pid);
            let exe = ws16(&entry.szExeFile);
            let name = exe.rsplit(['\\', '/']).next().unwrap_or(&exe).to_string();
            if g.pids.get(&pid).map(|p| p.name != name).unwrap_or(true) {
                g.pids.insert(pid, Pinfo { name, path: String::new(), next_path_try: 0 });
            }
            if Process32NextW(h, &mut entry) == 0 {
                break;
            }
        }
        CloseHandle(h);
    }
    let hot: std::collections::HashSet<u32> = g.flows.keys().map(|k| k.pid).collect();
    // Пока строка соединения видна, сохраняем имя и иконку завершившегося процесса.
    g.pids.retain(|pid, _| live.contains(pid) || hot.contains(pid));
    let t = now();
    let need_path: Vec<u32> = hot.into_iter().filter(|pid| {
        *pid != 4 && live.contains(pid)
            && g.pids.get(pid).map(|p| p.path.is_empty() && p.next_path_try <= t).unwrap_or(false)
    }).take(8).collect();
    for pid in need_path {
        let path = exe_path(pid);
        if let Some(info) = g.pids.get_mut(&pid) {
            info.next_path_try = t + 30;
            if let Some(path) = path {
                info.path = path;
            }
        }
    }
}

fn exe_path(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        (ok != 0 && len > 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

// Владелец TCP-соединения по точному совпадению обеих сторон. Используется
// HTTP-наблюдателем, независимо от работоспособности ETW.
pub fn local_tcp_owner(local: SocketAddr, remote: SocketAddr) -> Option<(u32, String, String)> {
    let (SocketAddr::V4(local), SocketAddr::V4(remote)) = (local, remote) else {
        return None;
    };
    let mut bytes = 0u32;
    for _ in 0..3 {
        // Таблица и строки требуют выравнивания DWORD.
        let mut buffer = vec![0u32; (bytes as usize).div_ceil(4)];
        let pointer = if buffer.is_empty() { std::ptr::null_mut() } else { buffer.as_mut_ptr().cast() };
        let result = unsafe { GetExtendedTcpTable(pointer, &mut bytes, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0) };
        if result == 122 { continue; } // ERROR_INSUFFICIENT_BUFFER: таблица могла вырасти.
        if result != 0 || buffer.is_empty() { return None; }
        let table = buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        let rows = unsafe { (*table).table.as_ptr() };
        let count = unsafe { (*table).dwNumEntries as usize };
        if count > (buffer.len() * 4 - 4) / std::mem::size_of::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID>() {
            return None;
        }
        for index in 0..count {
            let row = unsafe { &*rows.add(index) };
            if Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()) != *local.ip()
                || Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()) != *remote.ip()
                || u16::from_be(row.dwLocalPort as u16) != local.port()
                || u16::from_be(row.dwRemotePort as u16) != remote.port()
                || row.dwOwningPid == 0 { continue; }
            let pid = row.dwOwningPid;
            let path = exe_path(pid).unwrap_or_default();
            let mut name = path.rsplit(['\\', '/']).next().unwrap_or("").to_string();
            if name.is_empty() {
                unsafe {
                    let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                    if snapshot != INVALID_HANDLE_VALUE {
                        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
                        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
                        let mut found = Process32FirstW(snapshot, &mut entry);
                        while found != 0 {
                            if entry.th32ProcessID == pid { name = ws16(&entry.szExeFile); break; }
                            found = Process32NextW(snapshot, &mut entry);
                        }
                        CloseHandle(snapshot);
                    }
                }
            }
            if name.is_empty() { name = format!("pid {pid}"); }
            return Some((pid, name, path));
        }
        return None;
    }
    None
}

fn name_of(pids: &HashMap<u32, Pinfo>, pid: u32) -> String {
    match pids.get(&pid) {
        Some(p) => p.name.clone(),
        None => format!("pid {}", pid),
    }
}

// ================= TCP-состояния =================

fn tcp_table() -> HashMap<FlowKey, u32> {
    let mut out = HashMap::new();
    // Таблица приходит «сырыми байтами», но строки внутри выровнены по DWORD.
    // Буфер держим как Vec<u32> (как в local_tcp_owner): приведение байтового
    // Vec<u8> к *const MIB_*_TABLE нарушало бы выравнивание (UB).
    unsafe {
        // IPv4
        let mut sz: u32 = 0;
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut sz,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if sz > 0 {
            let mut buf = vec![0u32; (sz as usize).div_ceil(4)];
            let rc = GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut sz,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc == 0 {
                let tbl = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
                let n = (*tbl).dwNumEntries as usize;
                // table объявлен как [T; 1] — идём указателем, но сначала
                // проверяем, что все строки помещаются в буфер.
                if n <= (buf.len() * 4 - 4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>() {
                    let base = (*tbl).table.as_ptr();
                    for i in 0..n {
                        let r = &*base.add(i);
                        let key = FlowKey {
                            pid: r.dwOwningPid,
                            tcp: true,
                            rip: IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(r.dwRemoteAddr))),
                            rport: u16::from_be((r.dwRemotePort & 0xFFFF) as u16),
                            lport: u16::from_be((r.dwLocalPort & 0xFFFF) as u16),
                        };
                        out.insert(key, r.dwState);
                    }
                }
            }
        }
        // IPv6
        let mut sz6: u32 = 0;
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut sz6,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if sz6 > 0 {
            let mut buf = vec![0u32; (sz6 as usize).div_ceil(4)];
            let rc = GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut sz6,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc == 0 {
                let tbl = buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
                let n = (*tbl).dwNumEntries as usize;
                if n <= (buf.len() * 4 - 4) / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>() {
                    let base = (*tbl).table.as_ptr();
                    for i in 0..n {
                        let r = &*base.add(i);
                        let key = FlowKey {
                            pid: r.dwOwningPid,
                            tcp: true,
                            rip: IpAddr::V6(std::net::Ipv6Addr::from(r.ucRemoteAddr)),
                            rport: u16::from_be((r.dwRemotePort & 0xFFFF) as u16),
                            lport: u16::from_be((r.dwLocalPort & 0xFFFF) as u16),
                        };
                        out.insert(key, r.dwState);
                    }
                }
            }
        }
    }
    out
}

fn state_str(code: Option<&u32>) -> String {
    // MIB_TCP_STATE: 5 ESTAB, 11 TIME_WAIT, 8 CLOSE_WAIT и т.д.
    let name = match code {
        Some(1) => "CLOSED",
        Some(2) => "LISTEN",
        Some(3) => "SYN_SENT",
        Some(4) => "SYN_RCVD",
        Some(5) => "ESTABLISHED",
        Some(6) => "FIN_WAIT1",
        Some(7) => "FIN_WAIT2",
        Some(8) => "CLOSE_WAIT",
        Some(9) => "CLOSING",
        Some(10) => "LAST_ACK",
        Some(11) => "TIME_WAIT",
        Some(12) => "DELETE_TCB",
        _ => "—",
    };
    name.into()
}

// ================= адаптеры (приборка по физике) =================

fn adap_tick(g: &mut Agg, tick_ms: u64) {
    let mut adapters: Vec<AdapInfo> = Vec::new();
    let mut phys_down = 0u64;
    let mut phys_up = 0u64;
    unsafe {
        let mut tbl: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut tbl) != 0 || tbl.is_null() {
            // Таблица недоступна: последние phys_* оставляем как есть, но
            // prev-снимок сбрасываем. Иначе следующая успешная дельта включит
            // весь трафик за время ошибки и завысит счётчики.
            g.adapters_prev.clear();
            g.adapters = adapters;
            return;
        }
        let n = (*tbl).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*tbl).Table.as_ptr(), n);
        let mut current: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for r in rows {
            current.insert(r.InterfaceIndex);
            let alias = ws16(&r.Alias);
            // Проверено пробником на этой машине: у физических адаптеров
            // HardwareInterface+ConnectorPresent, а WFP/QoS-ФИЛЬТРЫ висят на
            // том же канале и ДУБЛИРУЮТ счётчики — их суммировать нельзя,
            // иначе трафик умножается на число фильтров.
            let bits = r.InterfaceAndOperStatusFlags._bitfield;
            let is_filter = bits & 0x02 != 0; // FilterInterface
            let hw = bits & 0x01 != 0; // HardwareInterface
            let connector = bits & 0x04 != 0; // ConnectorPresent
            let phys = !is_filter && hw && connector && (r.Type == 6 || r.Type == 71);
            let al = alias.to_lowercase();
            let tunnel = !is_filter
                && (r.Type == 53
                    || al.contains("sentor")
                    || al.contains("wintun")
                    || al.contains("sing")
                    || al.contains("csqtt")
                    || al.contains("wdtt")
                    || al.contains("warp"));
            let active = r.OperStatus == 1; // NET_IF_OPER_STATUS_UP
            let prev = g.adapters_prev.get(&r.InterfaceIndex).copied();
            let (dr, dt) = match prev {
                Some((pi, po)) => {
                    // счётчик мог сброситься — тогда дельта за тик 0
                    let dr = r.InOctets.saturating_sub(pi);
                    let dt = r.OutOctets.saturating_sub(po);
                    // Защита от прыжка после пересоздания адаптера: потолок по
                    // скорости канала, а не фиксированные 1 ГиБ за тик (он
                    // обнулял реальный трафик на линках 10G+).
                    let cap_rx = jump_cap(r.ReceiveLinkSpeed, tick_ms);
                    let cap_tx = jump_cap(r.TransmitLinkSpeed, tick_ms);
                    if dr > cap_rx {
                        (0, dt.min(cap_tx))
                    } else if dt > cap_tx {
                        (dr.min(cap_rx), 0)
                    } else {
                        (dr, dt)
                    }
                }
                None => (0, 0),
            };
            g.adapters_prev.insert(r.InterfaceIndex, (r.InOctets, r.OutOctets));
            if phys && active {
                phys_down += dr;
                phys_up += dt;
            }
            // в списке показываем физические, туннели и активные с трафиком
            if !is_filter && (phys || tunnel || (active && (dr + dt) > 0)) {
                adapters.push(AdapInfo {
                    name: if alias.is_empty() { format!("if {}", r.InterfaceIndex) } else { alias },
                    if_type: r.Type,
                    active,
                    tunnel,
                    // скорость за тик → байт/с по фактическому времени
                    rx: per_sec(dr, tick_ms),
                    tx: per_sec(dt, tick_ms),
                    rx_tot: r.InOctets,
                    tx_tot: r.OutOctets,
                });
            }
        }
        // адаптер мог исчезнуть (USB-донгл, VPN-подключение) — не копим старые ifIndex
        g.adapters_prev.retain(|index, _| current.contains(index));
        FreeMibTable(tbl as *const _);
    }
    phys_down = phys_down.min(1 << 40);
    phys_up = phys_up.min(1 << 40);
    // Храним сырой объём за тик: сессия суммирует байты, DTO переводит в байт/с
    // по фактической длительности тика (g.tick_ms).
    g.phys_down = phys_down;
    g.phys_up = phys_up;
    g.sess_down += phys_down;
    g.sess_up += phys_up;
    g.adapters = adapters;
}

// ================= агрегатор: тик раз в секунду =================

fn agg_tick(cached_dns: DnsNames) {
    let pending = std::mem::take(&mut *pending_dns().lock().unwrap_or_else(|e| e.into_inner()));
    let observed_hosts = domains::snapshot();
    let vpn_active = crate::conn::vpn_core_alive();
    // Таблица TCP-состояний не зависит от агрегатора: опрашиваем до захвата
    // его мьютекса, чтобы не держать лок во время двух GetExtendedTcpTable.
    let tcp_states = tcp_table();
    let cell = agg_cell();
    let mut g = cell.lock().unwrap_or_else(|e| e.into_inner());
    let t = now();
    let mut pending_save: Option<(PathBuf, Vec<u8>)> = None;
    // Тик может запаздывать (тяжёлый опрос таблиц, загруженная машина), поэтому
    // скорости считаем по фактически прошедшему времени, а не как «за секунду».
    let tick_ms = g.tick_at.elapsed().as_millis().max(1) as u64;
    g.tick_at = Instant::now();
    g.tick_ms = tick_ms;
    // Roll over before assigning this tick's deltas to a calendar day.
    let today = date_str(t);
    if today != g.day {
        let old_day = std::mem::replace(&mut g.day, today);
        let apps = std::mem::take(&mut g.usage_apps);
        let domains = std::mem::take(&mut g.usage_doms);
        g.days.insert(old_day, DayUsage { apps, domains });
        pending_save = Some(prepare_save(&mut g));
    }
    g.dns.retain(|_, (_, until)| *until > t);
    for (ip, value) in pending {
        if g.dns.len() < DNS_MAX || g.dns.contains_key(&ip) {
            g.dns.insert(ip, value);
        }
    }
    for (ip, value) in cached_dns {
        if g.dns.len() < DNS_MAX {
            // Свежий домен из ETW приоритетнее неоднозначного общего DNS-кэша.
            g.dns.entry(ip).or_insert(value);
        }
    }
    refresh_pids(&mut g);
    drain_net(&mut g);
    g.tcp_states = tcp_states;
    adap_tick(&mut g, tick_ms);
    // Поднятый TUN-адаптер означает, что трафик приложений идёт через движок и
    // ETW видит обе стороны одного и того же трафика.
    let tun_active = g.adapters.iter().any(|a| a.tunnel && a.active);

    // дельты потоков → сессия, использование, график
    // изменяемый проход без чтения остальных полей g — иначе borrow-checker
    // не пускает; имена/домены разбираем вторым, read-only проходом
    let mut upd: Vec<(FlowKey, u64, u64)> = Vec::with_capacity(g.flows.len());
    let mut dead: Vec<FlowKey> = Vec::new();
    let Agg { flows, dns, .. } = &mut *g;
    for (k, f) in flows.iter_mut() {
        let endpoint = domains::Endpoint { rip: k.rip, rport: k.rport, lport: k.lport };
        if let Some(host) = observed_hosts.get(&endpoint).filter(|host| k.tcp && host.observed >= f.first.saturating_sub(1)) {
            f.domain = Some(host.name.clone());
            f.domain_exact = true;
        } else if !f.domain_exact {
            if let Some((domain, _)) = dns.get(&dns_ip(k.rip)) {
                f.domain = Some(domain.clone());
            }
        }
        let din = f.inb.saturating_sub(f.pin);
        let dout = f.outb.saturating_sub(f.pout);
        f.pin = f.inb;
        f.pout = f.outb;
        // В карте потока храним скорость (байт/с) для DTO, а в upd передаём
        // сырые байты за тик: ими считаются расход за день и правила объёма.
        f.din = per_sec(din, tick_ms);
        f.dout = per_sec(dout, tick_ms);
        if t.saturating_sub(f.last) > FLOW_IDLE {
            dead.push(k.clone());
            continue;
        }
        if din + dout > 0 {
            upd.push((k.clone(), din, dout));
        }
    }
    for k in dead {
        g.flows.remove(&k);
    }
    let mut dapp: HashMap<String, (u64, u64)> = HashMap::new();
    let mut ddom: HashMap<String, (u64, u64)> = HashMap::new();
    let mut report_rows = Vec::with_capacity(upd.len());
    // Дешёвый детектор возможного двойного учёта: одна и та же пара
    // (эффективный pid, локальный порт клиента) встретилась в одном тике у
    // разных потоков. В норме такого быть не должно: это признак того, что
    // поток движка переатрибутирован приложению, чей собственный поток уже
    // учтён. Требует проверки в рантайме по логам.
    let mut owner_ports: HashMap<(u32, u16), (IpAddr, u16)> = HashMap::new();
    let mut dup_owner = 0u32;
    let mut owners = proxy_owners().lock().unwrap_or_else(|e| e.into_inner());
    owners.retain(|key, owner| t.saturating_sub(owner.seen) <= FLOW_IDLE || g.tcp_states.contains_key(key));
    for (k, din, dout) in upd {
        let owner = owners.get_mut(&k);
        let (pid, nm, path, host, lport, is_owner) = if let Some(owner) = owner {
            owner.seen = t;
            (owner.process.0, owner.process.1.clone(), owner.process.2.clone(), owner.host.clone(), owner.client_port, true)
        } else {
            (k.pid, name_of(&g.pids, k.pid), g.pids.get(&k.pid).map(|p| p.path.clone()).unwrap_or_default(),
                g.flows.get(&k).and_then(|f| f.domain.clone()).unwrap_or_else(|| k.rip.to_string()), k.lport, false)
        };
        if engine_side(tun_active, is_owner, &nm) {
            // В TUN ETW видит и пакеты приложения (→ TUN), и пересылку движка к
            // серверу: это байты одного и того же трафика. Сторона приложения
            // уже учтена, поэтому сторону движка в расход не берём (иначе
            // приложения/домены задваиваются, пока включён VPN).
            // Требует проверки в рантайме: при неполном ETW-захвате стороны
            // приложения часть трафика движка теперь не попадёт в статистику.
            continue;
        }
        if owner_ports.insert((pid, lport), (k.rip, k.rport)).is_some() {
            dup_owner += 1;
        }
        let exact_host = g.flows.get(&k).filter(|f| f.domain_exact).and_then(|f| f.domain.as_deref()).unwrap_or("");
        // Маршрут ищем по фактическому владельцу соединения (приложение), а не
        // по pid движка: sing-box знает соединение приложения, не прокси.
        let route_host = if is_owner { host.as_str() } else { exact_host };
        let route = crate::traffic::flow_route(pid, &nm, k.tcp, lport, k.rport, &k.rip.to_string(), route_host, vpn_active);
        report_rows.push(crate::traffic_monitor::Delta {
            app: nm.clone(), path,
            host,
            route, pid, down: din, up: dout,
            connection: format!("{}-{}-{}-{}-{}-{}", k.pid, k.tcp, k.rip, k.rport, k.lport, g.flows.get(&k).map(|f| f.first).unwrap_or(t)),
        });
        let e = dapp.entry(nm).or_insert((0, 0));
        e.0 += din;
        e.1 += dout;
        if let Some(dom) = g.flows.get(&k).and_then(|f| f.domain.as_ref()) {
            let e = ddom.entry(dom.clone()).or_insert((0, 0));
            e.0 += din;
            e.1 += dout;
        }
    }
    drop(owners);
    if dup_owner > 0 {
        // Не чаще раза в минуту, чтобы не залить лог ежесекундными тиками.
        static DUP_WARN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        if t.saturating_sub(DUP_WARN.load(Ordering::Relaxed)) >= 60 {
            DUP_WARN.store(t, Ordering::Relaxed);
            crate::logging::log_add(
                "trafsys",
                &format!("возможный двойной учёт трафика: {} повторов пары (pid, порт) за тик", dup_owner),
            );
        }
    }
    for (nm, (din, dout)) in dapp {
        let e = g.usage_apps.entry(nm.clone()).or_insert((0, 0));
        e.0 += din;
        e.1 += dout;
        let dq = g.samples.entry(nm).or_insert_with(VecDeque::new);
        if dq.back().map(|s| s.t) == Some(t) {
            let b = dq.back_mut().unwrap();
            b.up += dout;
            b.down += din;
            b.ms = b.ms.saturating_add(tick_ms);
        } else {
            dq.push_back(Samp { t, up: dout, down: din, ms: tick_ms });
        }
        while dq.front().map(|s| t.saturating_sub(s.t) > MAX_SECS).unwrap_or(false) {
            dq.pop_front();
        }
    }
    // Буферы приложений, которые давно молчат, больше не нужны.
    g.samples.retain(|_, dq| dq.front().map(|s| t.saturating_sub(s.t) <= MAX_SECS).unwrap_or(false));
    for (dom, (din, dout)) in ddom {
        let e = g.usage_doms.entry(dom).or_insert((0, 0));
        e.0 += din;
        e.1 += dout;
    }
    // подчистка DNS-карты (не чаще раза в минуту по часам)
    if g.last_save.elapsed() >= SAVE_EVERY {
        let exp = t;
        g.dns.retain(|_, (_, until)| *until > exp);
        pending_save = Some(prepare_save(&mut g));
    }
    let (physical_down, physical_up) = (g.phys_down, g.phys_up);
    drop(g);
    // Запись истории на диск — вне мьютекса агрегатора.
    if let Some((file, bytes)) = pending_save {
        write_save(file, bytes);
    }
    crate::traffic_monitor::record(t, report_rows, physical_down, physical_up, vpn_active, ALIVE.load(Ordering::Relaxed));
}

// Подготовка истории к записи под мьютексом (только память); запись на диск
// выполняется снаружи, чтобы не блокировать сборщик и UI.
fn prepare_save(g: &mut Agg) -> (PathBuf, Vec<u8>) {
    g.last_save = Instant::now();
    let mut days = g.days.clone();
    days.insert(
        g.day.clone(),
        DayUsage {
            apps: g.usage_apps.clone(),
            domains: g.usage_doms.clone(),
        },
    );
    let mut keys: Vec<String> = days.keys().cloned().collect();
    keys.sort();
    let keep = keys.len().saturating_sub(DAY_KEEP);
    for k in keys.into_iter().take(keep) {
        days.remove(&k);
    }
    (g.file.clone(), serde_json::json!({ "days": days }).to_string().into_bytes())
}

fn write_save(file: PathBuf, bytes: Vec<u8>) {
    if let Err(e) = crate::traffic_monitor::write_atomic(&file, &bytes) {
        crate::logging::log_add("trafsys", &format!("файл истории не записан: {}", e));
    }
}

impl Agg {
    fn load(&mut self) {
        let Ok(txt) = std::fs::read_to_string(&self.file) else {
            return;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) else {
            // Битый JSON не выбрасываем молча: сохраняем копию для разбора.
            let backup = self.file.with_extension(format!("unreadable-{}.json", now()));
            let _ = std::fs::copy(&self.file, &backup);
            crate::logging::log_add(
                "trafsys",
                &format!("файл истории повреждён, копия сохранена: {}", backup.display()),
            );
            return;
        };
        let Some(days) = v.get("days").and_then(|x| x.as_object()) else {
            return;
        };
        for (k, val) in days {
            let apps: HashMap<String, (u64, u64)> = val
                .get("apps")
                .and_then(|x| serde_json::from_value(x.clone()).ok())
                .unwrap_or_default();
            let domains: HashMap<String, (u64, u64)> = val
                .get("domains")
                .and_then(|x| serde_json::from_value(x.clone()).ok())
                .unwrap_or_default();
            if *k == self.day {
                self.usage_apps = apps;
                self.usage_doms = domains;
            } else {
                self.days.insert(k.clone(), DayUsage { apps, domains });
            }
        }
    }
}

// ================= запуск =================

pub fn start() {
    // Захват HTTP/SNI работает и при недоступной ETW-сессии.
    domains::start();
    // Поколение фиксируем ДО запуска потока: если stop() придёт раньше,
    // поток увидит несовпадение и не поднимет сессию заново.
    let generation = ETW_GEN.load(Ordering::Relaxed);
    std::thread::spawn(move || start_etw(generation));
    // Обход DNS-кэша Windows делает до двух DnsQuery_W на запись (межпроцессные
    // вызовы) и раньше откладывал тик на десятки-сотни мс. Теперь он идёт в
    // своём потоке, а тик забирает готовый снимок.
    std::thread::spawn(|| loop {
        std::thread::sleep(DNS_CACHE_EVERY);
        let names = dns_cache();
        *dns_cache_slot().lock().unwrap_or_else(|e| e.into_inner()) = names;
    });
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_secs(1));
        let cached = std::mem::take(&mut *dns_cache_slot().lock().unwrap_or_else(|e| e.into_inner()));
        agg_tick(cached);
    });
}

// ================= DTO и команды =================

/// Системное соединение. `din`/`dout` — БАЙТ/С (текущая скорость), `tin`/`tout`
/// — БАЙТЫ за время жизни связи.
#[derive(Serialize)]
pub struct SysConn {
    pub id: String,
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub tcp: bool,
    pub rip: String,
    pub rport: u16,
    pub lport: u16,
    pub state: String,
    pub din: u64,  // байт/с
    pub dout: u64, // байт/с
    pub tin: u64,  // всего за сессию связи, байты
    pub tout: u64, // всего за сессию связи, байты
    pub age: u64, // сек
    pub started_at: u64, // unix-секунды, для привязки HTTP при повторном использовании порта
    pub domain: Option<String>,
    pub domain_exact: bool,
    pub route: String,
}

/// Агрегат по процессу. `din`/`dout` — БАЙТ/С, `tin`/`tout` — БАЙТЫ.
#[derive(Serialize)]
pub struct SysProc {
    pub name: String,
    pub path: String,
    pub conns: usize,
    pub din: u64,  // байт/с
    pub dout: u64, // байт/с
    pub tin: u64,  // байты
    pub tout: u64, // байты
}

/// Адаптер. `rx`/`tx` — БАЙТ/С за тик, `rx_tot`/`tx_tot` — счётчики БАЙТ.
#[derive(Serialize)]
pub struct SysAdap {
    pub name: String,
    pub if_type: u32,
    pub active: bool,
    pub tunnel: bool,
    pub rx: u64,     // байт/с
    pub tx: u64,     // байт/с
    pub rx_tot: u64, // байты
    pub tx_tot: u64, // байты
}

/// Состояние системного сборщика: `down`/`up` — БАЙТ/С по физическому
/// аплинку, `sess_down`/`sess_up` — БАЙТЫ за сессию.
#[derive(Serialize)]
pub struct SysStateInfo {
    pub running: bool, // ETW-сессия жива
    pub error: Option<String>,
    pub down: u64,     // байт/с по физическому аплинку
    pub up: u64,       // байт/с
    pub sess_down: u64, // байты
    pub sess_up: u64,   // байты
    pub conns: Vec<SysConn>,
    pub procs: Vec<SysProc>,
    pub adapters: Vec<SysAdap>,
}

pub fn sys_info() -> SysStateInfo {
    let vpn_active = crate::conn::vpn_core_alive();
    let running = ALIVE.load(Ordering::Relaxed);
    if !running {
        return SysStateInfo {
            running: false,
            error: ETW_ERROR.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            down: 0,
            up: 0,
            sess_down: 0,
            sess_up: 0,
            conns: Vec::new(),
            procs: Vec::new(),
            adapters: Vec::new(),
        };
    }
    // Короткий снимок под локом агрегатора: по каждой связи только нужные
    // поля, без клонирования целиком карт pids/tcp_states/dns (они могут быть
    // большими и держали лок агрегатора на каждый запрос UI).
    let (views, adapters, phys_down, phys_up, sess_down, sess_up, tick_ms) = {
        let g = agg_cell().lock().unwrap_or_else(|e| e.into_inner());
        let t = now();
        let views: Vec<FlowView> = g
            .flows
            .iter()
            .map(|(k, f)| {
                let (name, path) = match g.pids.get(&k.pid) {
                    Some(p) => (p.name.clone(), p.path.clone()),
                    None => (format!("pid {}", k.pid), String::new()),
                };
                FlowView {
                    key: k.clone(),
                    din: f.din,
                    dout: f.dout,
                    tin: f.inb,
                    tout: f.outb,
                    first: f.first,
                    name,
                    path,
                    state: if k.tcp { state_str(g.tcp_states.get(k)) } else { "—".into() },
                    domain: f.domain.clone().or_else(|| {
                        g.dns.get(&dns_ip(k.rip))
                            .filter(|(_, until)| *until > t)
                            .map(|(d, _)| d.clone())
                    }),
                    domain_exact: f.domain_exact,
                }
            })
            .collect();
        (views, g.adapters.clone(), g.phys_down, g.phys_up, g.sess_down, g.sess_up, g.tick_ms)
    };
    let owners: HashMap<FlowKey, ProxyOwner> = {
        let m = proxy_owners().lock().unwrap_or_else(|e| e.into_inner());
        m.clone()
    };
    // связи: живые, отсортированные по активности; серые (нулевые) — в хвост
    let rows: Vec<(u64, SysConn)> = views
        .iter()
        .map(|v| {
            let k = &v.key;
            let act = v.din + v.dout + v.tin + v.tout;
            let mut sc = SysConn {
                id: format!("{}-{}-{}-{}-{}-{}", k.pid, if k.tcp { "tcp" } else { "udp" }, k.rip, k.rport, k.lport, v.first),
                pid: k.pid,
                name: v.name.clone(),
                path: v.path.clone(),
                tcp: k.tcp,
                rip: k.rip.to_string(),
                rport: k.rport,
                lport: k.lport,
                state: v.state.clone(),
                din: v.din,
                dout: v.dout,
                tin: v.tin,
                tout: v.tout,
                age: now().saturating_sub(v.first),
                started_at: v.first,
                domain: v.domain.clone(),
                domain_exact: v.domain_exact,
                route: String::new(),
            };
            if let Some(owner) = owners.get(k) {
                sc.pid = owner.process.0;
                sc.name = owner.process.1.clone();
                sc.path = owner.process.2.clone();
                sc.lport = owner.client_port;
                sc.domain = Some(owner.host.clone());
                sc.domain_exact = true;
            }
            // Маршрут — по фактическому владельцу и его локальному порту,
            // иначе строка движка искалась бы под pid прокси.
            sc.route = crate::traffic::flow_route(sc.pid, &sc.name, k.tcp, sc.lport, k.rport, &k.rip.to_string(),
                if sc.domain_exact { sc.domain.as_deref().unwrap_or("") } else { "" }, vpn_active);
            (act, sc)
        })
        .collect();
    // Один и тот же поток мог попасть в карту дважды: от приложения (локальный
    // прокси не на loopback) и от движка после переатрибуции. Оставляем по
    // финальному ключу соединения строку с наибольшим объёмом.
    let mut unique: HashMap<(u32, u16, u16, String, Option<String>), (u64, SysConn)> = HashMap::new();
    for (act, sc) in rows {
        let key = (sc.pid, sc.lport, sc.rport, sc.rip.clone(), sc.domain.clone());
        match unique.get(&key) {
            Some((prev, _)) if *prev >= act => {}
            _ => { unique.insert(key, (act, sc)); }
        }
    }
    let mut rows: Vec<(u64, SysConn)> = unique.into_values().collect();
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    // агрегат по процессам считаем до обрезки списка соединений: иначе
    // активный сейчас, но немногословный процесс терялся в хвосте.
    let mut agg: HashMap<String, (usize, u64, u64, u64, u64, String)> = HashMap::new();
    for (_, c) in &rows {
        let e = agg
            .entry(c.name.clone())
            .or_insert_with(|| (0, 0, 0, 0, 0, c.path.clone()));
        e.0 += 1;
        e.1 += c.din;
        e.2 += c.dout;
        e.3 += c.tin;
        e.4 += c.tout;
        if e.5.is_empty() {
            e.5 = c.path.clone();
        }
    }
    let conns: Vec<SysConn> = rows.into_iter().take(CONNS_MAX).map(|(_, c)| c).collect();
    let mut procs: Vec<SysProc> = agg
        .into_iter()
        .map(|(name, (conns, din, dout, tin, tout, path))| SysProc {
            name,
            path,
            conns,
            din,
            dout,
            tin,
            tout,
        })
        .collect();
    // Комментарий обещает «активность»: сначала текущая скорость, объём — как
    // тай-брейк для простаивающих.
    procs.sort_by(|a, b| {
        (b.din + b.dout)
            .cmp(&(a.din + a.dout))
            .then_with(|| (b.tin + b.tout).cmp(&(a.tin + a.tout)))
    });
    procs.truncate(60);
    SysStateInfo {
        running: true,
        error: None,
        down: per_sec(phys_down, tick_ms),
        up: per_sec(phys_up, tick_ms),
        sess_down,
        sess_up,
        conns,
        procs,
        adapters: adapters
            .iter()
            .map(|a| SysAdap {
                name: a.name.clone(),
                if_type: a.if_type,
                active: a.active,
                tunnel: a.tunnel,
                rx: a.rx,
                tx: a.tx,
                rx_tot: a.rx_tot,
                tx_tot: a.tx_tot,
            })
            .collect(),
    }
}

/// Расход за день: `apps`/`domains`/`week_apps` — пары (отдано, принято) в
/// БАЙТАХ, `week` — ГБ (f64) за последние 7 дней.
#[derive(Serialize)]
pub struct SysUsageInfo {
    pub day: String,
    pub apps: HashMap<String, (u64, u64)>,    // (up, down) байты
    pub domains: HashMap<String, (u64, u64)>, // (up, down) байты
    pub week: f64,                           // ГБ за последние 7 дней
    pub week_apps: HashMap<String, (u64, u64)>,
}

pub fn usage_info() -> SysUsageInfo {
    let t = now();
    // Короткий снимок под локом: копии карт, расчёт недели — без него.
    let (day, usage_apps, usage_doms, days) = {
        let g = agg_cell().lock().unwrap_or_else(|e| e.into_inner());
        (g.day.clone(), g.usage_apps.clone(), g.usage_doms.clone(), g.days.clone())
    };
    let mut week_bytes = usage_apps.values().map(|(u, d)| u + d).sum::<u64>();
    let mut week_apps: HashMap<String, (u64, u64)> = usage_apps.clone();
    for i in 1..7 {
        // Календарные дни: t - 86400 ломается на переходах DST.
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
    SysUsageInfo {
        day,
        apps: usage_apps,
        domains: usage_doms,
        week: week_bytes as f64 / 1e9,
        week_apps,
    }
}

#[derive(Serialize)]
pub struct SysPoint {
    pub t: String, // «ЧЧ:ММ» ведра в ЛОКАЛЬНОМ времени
    pub apps: HashMap<String, f64>, // Мбит/с по приложениям (приём)
}

// диапазон: 5m → 60 ведёр по 5 с, 15m → по 15 с, 1h → по 60 с
pub fn chart(range: &str) -> Vec<SysPoint> {
    let (bucket, span) = match range {
        "15m" => (15u64, 900u64),
        "1h" => (60, 3600),
        _ => (5, 300),
    };
    let npts = (span / bucket) as usize;
    let t = now();
    // Календарные вёдра: последнее (текущее) неполное и нормируется отдельно.
    let now_bucket = t / bucket;
    let mut acc: HashMap<String, Vec<f64>> = HashMap::new();
    {
        // короткий снимок: агрегация по ведрам идёт уже без лока сборщика
        let samples = {
            let g = agg_cell().lock().unwrap_or_else(|e| e.into_inner());
            g.samples.clone()
        };
        for (app, dq) in &samples {
            for s in dq.iter() {
                // Тик мог занять больше секунды: его байты распределяем по
                // вёдрам пропорционально покрытому времени, иначе задержка
                // тика завышала бы скорость графика.
                let parts = crate::traffic_monitor::bucket_shares(s.t, s.ms, bucket, now_bucket, npts as u64);
                if parts.is_empty() {
                    continue;
                }
                let v = acc.entry(app.clone()).or_insert_with(|| vec![0.0; npts]);
                for (idx, share) in parts {
                    v[idx] += s.down as f64 * share;
                }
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
            if bytes > 0.0 {
                apps.insert(n.clone(), bytes * 8.0 / width as f64 / 1e6);
            }
        }
        out.push(SysPoint {
            t: hhmm((start + bucket - 1).min(t)),
            apps,
        });
    }
    out
}

fn hhmm(secs: u64) -> String {
    chrono::Local
        .timestamp_opt(secs as i64, 0)
        .single()
        .map(|d| d.format("%H:%M").to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_sec_scales_by_actual_tick() {
        assert_eq!(per_sec(1000, 1000), 1000); // ровный тик
        assert_eq!(per_sec(1000, 2000), 500); // запоздавший тик не завышает
        assert_eq!(per_sec(5, 0), 5000); // защита от деления на ноль
    }

    #[test]
    fn counter_jump_cap_follows_link_speed() {
        // 1 Гбит/с за секунду ≈ 125 МБ, с запасом ×2 = 250 МБ: 1 ГиБ не проходит.
        assert_eq!(jump_cap(1_000_000_000, 1000), 250_000_000);
        // На 10G-линке реальная дельта 1.2 ГиБ за тик не должна обнуляться.
        assert!(jump_cap(10_000_000_000, 1000) > 1 << 30);
        // Запоздавший тик масштабирует потолок временем тика.
        assert_eq!(jump_cap(1_000_000_000, 2000), 500_000_000);
        // Неизвестная скорость драйвера: щедрый потолок, а не обнуление.
        assert_eq!(jump_cap(0, 1000), 1 << 40);
    }

    #[test]
    fn engine_side_is_excluded_only_in_tun_mode() {
        assert!(engine_side(true, false, "sing-box"));
        assert!(engine_side(true, false, "sing-box.exe"));
        // Не TUN: поток движка может быть единственным учтённым (proxy-режим).
        assert!(!engine_side(false, false, "sing-box"));
        // Переатрибутированный движок принадлежит приложению.
        assert!(!engine_side(true, true, "sing-box"));
        // Обычное приложение не транспорт.
        assert!(!engine_side(true, false, "browser"));
    }

    #[test]
    fn tcp_recv_keeps_local_side_as_source() {
        let local: IpAddr = "192.0.2.10".parse().unwrap();
        let server: IpAddr = "203.0.113.5".parse().unwrap();
        // TCP: и send, и recv — локальная сторона в saddr/sport
        assert_eq!(endpoints(local, 50000, server, 443, true, true), (server, 443, 50000));
        assert_eq!(endpoints(local, 50000, server, 443, true, false), (server, 443, 50000));
        // UDP recv разворачивает стороны по направлению пакета
        assert_eq!(endpoints(server, 53, local, 40000, false, false), (server, 53, 40000));
        assert_eq!(endpoints(local, 40000, server, 53, false, true), (server, 53, 40000));
    }
}
