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
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::native::EvntraceNativeError;
use ferrisetw::trace::{stop_trace_by_name, LoggingMode, TraceError, TraceProperties};
use ferrisetw::{EventRecord, SchemaLocator, UserTrace};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, LocalFree, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::Dns::{
    DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_NO_WIRE_QUERY, DNS_RECORDW, DNS_TYPE_A,
    DNS_TYPE_AAAA, DNS_TYPE_CNAME,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetIfTable2, MIB_IF_TABLE2, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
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
} // дельта за секунду по приложению

#[derive(Serialize, Deserialize, Clone, Default)]
struct DayUsage {
    apps: HashMap<String, (u64, u64)>,
    domains: HashMap<String, (u64, u64)>,
}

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
    sess: HashMap<u32, (u64, u64)>, // pid → (приём, отдача) за сессию
    // физический аплинк (Wi-Fi/Ethernet) — приборка без задвоения через TUN
    phys_down: u64, // байт/с, последний тик
    phys_up: u64,
    sess_down: u64, // байт за сессию (физика)
    sess_up: u64,
    hist: VecDeque<(u64, u64, u64)>, // (t, down, up) физика, 1с, до MAX_SECS
    samples: HashMap<String, VecDeque<Samp>>, // имя → скорость по секундам (график)
    adapters: Vec<AdapInfo>,
    adapters_prev: HashMap<u32, (u64, u64)>, // ifIndex → (InOctets, OutOctets)
    tcp_states: HashMap<FlowKey, u32>,       // снапшот состояний прошлого тика
    day: String,
    usage_apps: HashMap<String, (u64, u64)>, // сегодня
    usage_doms: HashMap<String, (u64, u64)>,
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

// дни с эпохи → «YYYY-MM-DD» (как в traffic.rs, без внешних крейтов)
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
            sess: HashMap::new(),
            phys_down: 0,
            phys_up: 0,
            sess_down: 0,
            sess_up: 0,
            hist: VecDeque::new(),
            samples: HashMap::new(),
            adapters: Vec::new(),
            adapters_prev: HashMap::new(),
            tcp_states: HashMap::new(),
            day: date_str(now()),
            usage_apps: HashMap::new(),
            usage_doms: HashMap::new(),
            days: HashMap::new(),
            last_save: Instant::now(),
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
        let module = LoadLibraryW(library.as_ptr());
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
    // TCP send И recv передают локальную сторону в saddr/sport, удалённую
    // в daddr/dport. Только UDP recv разворачивает их по направлению пакета.
    // При общем развороте recv входящий TCP ошибочно попадал в строку с
    // локальным IP вместо сервера, поэтому DNS к нему никогда не подходил.
    let (rip, rport, lport) = if tcp || send {
        (daddr, dport, sport)
    } else {
        (saddr, sport, dport)
    };
    let rip = dns_ip(rip);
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
    let t = now();
    let Ok(mut g) = agg_cell().try_lock() else {
        return; // агрегатор держит лок миллисекунды — пакет пропускаем не страшно
    };
    if g.flows.len() >= FLOW_MAX && !g.flows.contains_key(&FlowKey { pid, tcp, rip, rport, lport }) {
        return;
    }
    let f = g
        .flows
        .entry(FlowKey { pid, tcp, rip, rport, lport })
        .or_insert(Flow {
            inb: 0,
            outb: 0,
            pin: 0,
            pout: 0,
            din: 0,
            dout: 0,
            first: t,
            last: t,
            domain: None,
            domain_exact: false,
        });
    if send {
        f.outb += size as u64;
    } else {
        f.inb += size as u64;
    }
    f.last = t;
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

fn start_etw() {
    // Сессия переживает аварийный выход приложения. При AlreadyExist закрываем
    // только свою сессию через ControlTraceW и повторяем запуск. Обычный
    // `logman stop` без -ets её не останавливал, и вторая попытка тоже падала.
    for attempt in 0..2u8 {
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
                *TRACE.lock().unwrap_or_else(|e| e.into_inner()) = Some(trace);
                *ETW_ERROR.lock().unwrap_or_else(|e| e.into_inner()) = None;
                ALIVE.store(true, Ordering::Relaxed);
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
    ALIVE.store(false, Ordering::Relaxed);
    domains::stop();
    let trace = TRACE.lock().unwrap_or_else(|e| e.into_inner()).take();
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

fn name_of(g: &Agg, pid: u32) -> String {
    match g.pids.get(&pid) {
        Some(p) => p.name.clone(),
        None => format!("pid {}", pid),
    }
}

// ================= TCP-состояния =================

fn tcp_table() -> HashMap<FlowKey, u32> {
    let mut out = HashMap::new();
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
            let mut buf = vec![0u8; sz as usize];
            let rc = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut sz,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc == 0 {
                let tbl = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
                let n = (*tbl).dwNumEntries as usize;
                // table объявлен как [T; 1] — идём указателем, иначе паника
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
            let mut buf = vec![0u8; sz6 as usize];
            let rc = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut sz6,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc == 0 {
                let tbl = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
                let n = (*tbl).dwNumEntries as usize;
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

fn adap_tick(g: &mut Agg) {
    let mut adapters: Vec<AdapInfo> = Vec::new();
    let mut phys_down = 0u64;
    let mut phys_up = 0u64;
    unsafe {
        let mut tbl: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut tbl) != 0 || tbl.is_null() {
            g.adapters = adapters;
            return;
        }
        let n = (*tbl).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*tbl).Table.as_ptr(), n);
        for r in rows {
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
                    // защита от резкого прыжка после пересоздания адаптера
                    if dr > 1 << 30 {
                        (0, dt.min(1 << 30))
                    } else if dt > 1 << 30 {
                        (dr.min(1 << 30), 0)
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
                    rx: dr,
                    tx: dt,
                    rx_tot: r.InOctets,
                    tx_tot: r.OutOctets,
                });
            }
        }
        FreeMibTable(tbl as *const _);
    }
    phys_down = phys_down.min(1 << 40);
    phys_up = phys_up.min(1 << 40);
    g.phys_down = phys_down;
    g.phys_up = phys_up;
    g.sess_down += phys_down;
    g.sess_up += phys_up;
    g.hist.push_back((now(), phys_down, phys_up));
    while g.hist.front().map(|(t, _, _)| now().saturating_sub(*t) > MAX_SECS).unwrap_or(false) {
        g.hist.pop_front();
    }
    g.adapters = adapters;
}

// ================= агрегатор: тик раз в секунду =================

fn agg_tick(cached_dns: DnsNames) {
    let pending = std::mem::take(&mut *pending_dns().lock().unwrap_or_else(|e| e.into_inner()));
    let observed_hosts = domains::snapshot();
    let vpn_active = crate::conn::vpn_core_alive();
    let cell = agg_cell();
    let mut g = cell.lock().unwrap_or_else(|e| e.into_inner());
    let t = now();
    // Roll over before assigning this tick's deltas to a calendar day.
    let today = date_str(t);
    if today != g.day {
        let old_day = std::mem::replace(&mut g.day, today);
        let apps = std::mem::take(&mut g.usage_apps);
        let domains = std::mem::take(&mut g.usage_doms);
        g.days.insert(old_day, DayUsage { apps, domains });
        save(&mut g);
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
    g.tcp_states = tcp_table();
    adap_tick(&mut g);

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
        f.din = din;
        f.dout = dout;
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
    let mut dpid: HashMap<u32, (u64, u64)> = HashMap::new();
    let mut report_rows = Vec::with_capacity(upd.len());
    let mut owners = proxy_owners().lock().unwrap_or_else(|e| e.into_inner());
    owners.retain(|key, owner| t.saturating_sub(owner.seen) <= FLOW_IDLE || g.tcp_states.contains_key(key));
    for (k, din, dout) in upd {
        let owner = owners.get_mut(&k);
        let (pid, nm, path, host) = if let Some(owner) = owner {
            owner.seen = t;
            (owner.process.0, owner.process.1.clone(), owner.process.2.clone(), owner.host.clone())
        } else {
            (k.pid, name_of(&g, k.pid), g.pids.get(&k.pid).map(|p| p.path.clone()).unwrap_or_default(),
                g.flows.get(&k).and_then(|f| f.domain.clone()).unwrap_or_else(|| k.rip.to_string()))
        };
        let e = dpid.entry(pid).or_insert((0, 0));
        e.0 += din;
        e.1 += dout;
        let exact_host = g.flows.get(&k).filter(|f| f.domain_exact).and_then(|f| f.domain.as_deref()).unwrap_or("");
        let route = crate::traffic::flow_route(k.pid, &name_of(&g, k.pid), k.tcp, k.lport, k.rport, &k.rip.to_string(), exact_host, vpn_active);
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
    for (pid, (din, dout)) in dpid {
        let e = g.sess.entry(pid).or_insert((0, 0));
        e.0 += din;
        e.1 += dout;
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
        } else {
            dq.push_back(Samp { t, up: dout, down: din });
        }
        while dq.front().map(|s| t.saturating_sub(s.t) > MAX_SECS).unwrap_or(false) {
            dq.pop_front();
        }
    }
    for (dom, (din, dout)) in ddom {
        let e = g.usage_doms.entry(dom).or_insert((0, 0));
        e.0 += din;
        e.1 += dout;
    }
    // подчистка DNS-карты (не чаще раза в минуту по часам)
    if g.last_save.elapsed() >= SAVE_EVERY {
        let exp = t;
        g.dns.retain(|_, (_, until)| *until > exp);
        save(&mut g);
    }
    let (physical_down, physical_up) = (g.phys_down, g.phys_up);
    drop(g);
    crate::traffic_monitor::record(t, report_rows, physical_down, physical_up, vpn_active, ALIVE.load(Ordering::Relaxed));
}

fn save(g: &mut Agg) {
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
    if let Some(dir) = g.file.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::write(&g.file, serde_json::json!({ "days": days }).to_string().as_bytes()) {
        crate::logging::log_add("trafsys", &format!("файл истории не записан: {}", e));
    }
}

impl Agg {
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
    std::thread::spawn(start_etw);
    std::thread::spawn(|| {
        let mut last_cache = None;
        loop {
            std::thread::sleep(Duration::from_secs(1));
            // Чтение Windows DNS-кэша — вне общей блокировки сборщика.
            let cached = if last_cache.map(|t: Instant| t.elapsed() >= DNS_CACHE_EVERY).unwrap_or(true) {
                last_cache = Some(Instant::now());
                dns_cache()
            } else {
                HashMap::new()
            };
            agg_tick(cached);
        }
    });
}

// ================= DTO и команды =================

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
    pub dout: u64,
    pub tin: u64, // всего за сессию связи
    pub tout: u64,
    pub age: u64, // сек
    pub started_at: u64, // unix-секунды, для привязки HTTP при повторном использовании порта
    pub domain: Option<String>,
    pub domain_exact: bool,
    pub route: String,
}

#[derive(Serialize)]
pub struct SysProc {
    pub name: String,
    pub path: String,
    pub conns: usize,
    pub din: u64,
    pub dout: u64,
    pub tin: u64,
    pub tout: u64,
}

#[derive(Serialize)]
pub struct SysAdap {
    pub name: String,
    pub if_type: u32,
    pub active: bool,
    pub tunnel: bool,
    pub rx: u64,
    pub tx: u64,
    pub rx_tot: u64,
    pub tx_tot: u64,
}

#[derive(Serialize)]
pub struct SysStateInfo {
    pub running: bool, // ETW-сессия жива
    pub error: Option<String>,
    pub down: u64,     // байт/с по физическому аплинку
    pub up: u64,
    pub sess_down: u64,
    pub sess_up: u64,
    pub conns: Vec<SysConn>,
    pub procs: Vec<SysProc>,
    pub adapters: Vec<SysAdap>,
}

pub fn sys_info() -> SysStateInfo {
    let vpn_active = crate::conn::vpn_core_alive();
    let g = agg_cell().lock().unwrap_or_else(|e| e.into_inner());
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
    // связи: живые, отсортированные по активности; серые (нулевые) — в хвост
    let owners = proxy_owners().lock().unwrap_or_else(|e| e.into_inner());
    let mut rows: Vec<(u64, SysConn)> = g
        .flows
        .iter()
        .map(|(k, f)| {
            let act = f.din + f.dout + f.inb + f.outb;
            let mut sc = SysConn {
                id: format!("{}-{}-{}-{}-{}-{}", k.pid, if k.tcp { "tcp" } else { "udp" }, k.rip, k.rport, k.lport, f.first),
                pid: k.pid,
                name: name_of(&g, k.pid),
                path: g.pids.get(&k.pid).map(|p| p.path.clone()).unwrap_or_default(),
                tcp: k.tcp,
                rip: k.rip.to_string(),
                rport: k.rport,
                lport: k.lport,
                state: if k.tcp { state_str(g.tcp_states.get(k)) } else { "—".into() },
                din: f.din,
                dout: f.dout,
                tin: f.inb,
                tout: f.outb,
                age: now().saturating_sub(f.first),
                started_at: f.first,
                domain: f.domain.clone().or_else(|| g.dns.get(&dns_ip(k.rip))
                    .filter(|(_, until)| *until > now()).map(|(d, _)| d.clone())),
                domain_exact: f.domain_exact,
                route: crate::traffic::flow_route(k.pid, &name_of(&g, k.pid), k.tcp, k.lport, k.rport, &k.rip.to_string(), if f.domain_exact { f.domain.as_deref().unwrap_or("") } else { "" }, vpn_active),
            };
            if let Some(owner) = owners.get(k) {
                sc.pid = owner.process.0;
                sc.name = owner.process.1.clone();
                sc.path = owner.process.2.clone();
                sc.lport = owner.client_port;
                sc.domain = Some(owner.host.clone());
                sc.domain_exact = true;
            }
            (act, sc)
        })
        .collect();
    drop(owners);
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    rows.truncate(CONNS_MAX);
    let conns: Vec<SysConn> = rows.into_iter().map(|(_, c)| c).collect();
    // агрегат по процессам
    let mut agg: HashMap<String, (usize, u64, u64, u64, u64, String)> = HashMap::new();
    for c in &conns {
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
    procs.sort_by(|a, b| (b.tin + b.tout).cmp(&(a.tin + a.tout)));
    procs.truncate(60);
    SysStateInfo {
        running: true,
        error: None,
        down: g.phys_down,
        up: g.phys_up,
        sess_down: g.sess_down,
        sess_up: g.sess_up,
        conns,
        procs,
        adapters: g
            .adapters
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

#[derive(Serialize)]
pub struct SysUsageInfo {
    pub day: String,
    pub apps: HashMap<String, (u64, u64)>,
    pub domains: HashMap<String, (u64, u64)>,
    pub week: f64, // GB за последние 7 дней
    pub week_apps: HashMap<String, (u64, u64)>,
}

pub fn usage_info() -> SysUsageInfo {
    let t = now();
    let g = agg_cell().lock().unwrap_or_else(|e| e.into_inner());
    let mut week_bytes = g.usage_apps.values().map(|(u, d)| u + d).sum::<u64>();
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
    SysUsageInfo {
        day: g.day.clone(),
        apps: g.usage_apps.clone(),
        domains: g.usage_doms.clone(),
        week: week_bytes as f64 / 1e9,
        week_apps,
    }
}

#[derive(Serialize)]
pub struct SysPoint {
    pub t: String, // «ЧЧ:ММ» конца ведра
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
    let mut acc: HashMap<String, Vec<u64>> = HashMap::new();
    {
        let g = agg_cell().lock().unwrap_or_else(|e| e.into_inner());
        for (app, dq) in &g.samples {
            for s in dq.iter() {
                let age = t.saturating_sub(s.t);
                if age >= span {
                    continue;
                }
                let idx = npts - 1 - (age / bucket) as usize;
                let v = acc.entry(app.clone()).or_insert_with(|| vec![0u64; npts]);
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
        out.push(SysPoint {
            t: hhmm(t.saturating_sub((npts as u64 - 1 - i as u64) * bucket)),
            apps,
        });
    }
    out
}

fn hhmm(secs: u64) -> String {
    let s = secs % 86400;
    format!("{:02}:{:02}", s / 3600, s % 3600 / 60)
}
