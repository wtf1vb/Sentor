// Upstream transports for Sentor DNS: plain UDP/TCP, DoH (RFC 8484 over HTTP/1.1)
// and DoT, bootstrap for custom hostnames and a per-upstream circuit breaker.
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::dnsconfig::{parse_target, Profile, Protocol, Target};

// Один апстрим: подключение и ответ. После сбоя апстрим пропускается, чтобы
// каждый следующий запрос не ждал таймаута; фоновая проверка снимает пропуск.
// Бюджет у апстрима один на всё: поиск адресов и каждую его попытку по любому
// из адресов — недоступный сервер с несколькими адресами стоит один таймаут
const ATTEMPT: Duration = Duration::from_secs(4);
// Общий бюджет на всю цепочку апстримов: без него каждый следующий сервер
// получал бы свои 4 с и запрос с шестью серверами ждал бы больше 20 с.
// Хватает на выбранный сервер и резерв, но не на перебор всей цепочки
const CHAIN_BUDGET: Duration = Duration::from_secs(8);
const CONNECT: Duration = Duration::from_secs(3);
const UDP_WAIT: Duration = Duration::from_millis(1200);
const PROBE: Duration = Duration::from_secs(6);
const POOL_IDLE: Duration = Duration::from_secs(25);
// тёплых соединений на сервер: хватает нескольким параллельным запросам
const POOL_SIZE: usize = 4;
const BOOTSTRAP_TTL: Duration = Duration::from_secs(600);
const BOOTSTRAP_NEGATIVE: Duration = Duration::from_secs(30);
// сколько помним сбой апстрима после истечения пропуска: дальше ему нечего расти
const PENALTY_KEEP: Duration = Duration::from_secs(600);
const NOTES_MAX: usize = 100;

pub const BOOTSTRAP_SERVERS: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))];
const PUBLIC_PLAIN: [(&str, &str); 2] = [("1.1.1.1", "Cloudflare"), ("8.8.8.8", "Google")];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Plain,
    Doh,
    Dot,
}

impl Transport {
    pub fn of(protocol: Protocol) -> Transport {
        match protocol {
            Protocol::Dns => Transport::Plain,
            Protocol::Doh => Transport::Doh,
            Protocol::Dot => Transport::Dot,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Upstream {
    pub label: String,
    pub transport: Transport,
    pub target: Target,
    // 0 — выбранный протокол, 1 — обычный DNS того же сервера, 2 — публичный, 3 — исходный DNS адаптеров
    pub tier: u8,
}

impl Upstream {
    // Ключ предохранителя и кэшей: тот же сервер на другом порту или с другим
    // путём — другой апстрим, пропуск одного не должен задевать другой
    pub fn key(&self) -> String {
        format!("{}|{}|{}", self.label, self.target.port, self.target.path.as_deref().unwrap_or(""))
    }
}

#[derive(Debug)]
pub struct Outcome {
    pub response: Vec<u8>,
    pub index: usize,
    pub elapsed: Duration,
}

// Сколько пропускать апстрим после N-го подряд сбоя: 30 с, 60, 120, 240, далее 300
pub fn penalty(failures: u32) -> Duration {
    Duration::from_secs((30u64 << failures.saturating_sub(1).min(4)).min(300))
}

// ---------- DNS-сообщения ----------

pub fn build_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(17 + domain.len());
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD=1, один вопрос
    for label in domain.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if !bytes.is_empty() && bytes.len() <= 63 {
            packet.push(bytes.len() as u8);
            packet.extend_from_slice(bytes);
        }
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&[0, 1]);
    packet
}

// То же, но невалидное имя — ошибка, а не молча выброшенная метка: build_query
// из «a..b» или метки длиннее 63 байт делал запрос к другому имени.
// Прежняя сигнатура build_query остаётся для внешних вызовов с проверенными именами.
pub fn try_build_query(id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let name = domain.trim_end_matches('.');
    let mut total = 1usize; // корневая метка
    if !name.is_empty() {
        for label in name.split('.') {
            if label.is_empty() {
                return Err(format!("пустая метка в имени «{}»", domain));
            }
            if label.len() > 63 {
                return Err(format!("метка длиннее 63 байт в имени «{}»", domain));
            }
            total += label.len() + 1;
            if total > 255 {
                return Err(format!("имя длиннее 255 байт: «{}»", domain));
            }
        }
    }
    let mut packet = Vec::with_capacity(17 + name.len());
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|label| !label.is_empty()) {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&[0, 1]);
    Ok(packet)
}

pub fn query_id(packet: &[u8]) -> Option<u16> {
    (packet.len() >= 12).then(|| u16::from_be_bytes([packet[0], packet[1]]))
}

pub fn qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        35 => "NAPTR".into(),
        43 => "DS".into(),
        46 => "RRSIG".into(),
        48 => "DNSKEY".into(),
        52 => "TLSA".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        99 => "SPF".into(),
        255 => "ANY".into(),
        other => format!("TYPE{}", other),
    }
}

// Имя с учётом сжатия; возвращает имя в нижнем регистре без последней точки
// и позицию после имени. Указатель вперёд и петли отклоняются.
pub fn read_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut next = start;
    let mut jumped = false;
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut length = 0usize;
    for _ in 0..128 {
        let len = *packet.get(pos)? as usize;
        if len & 0xC0 == 0xC0 {
            let pointer = ((len & 0x3F) << 8) | *packet.get(pos + 1)? as usize;
            if pointer >= pos {
                return None;
            }
            if !jumped {
                next = pos + 2;
            }
            jumped = true;
            pos = pointer;
            continue;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1;
        if len == 0 {
            if !jumped {
                next = pos;
            }
            let name = labels.iter().map(|l| String::from_utf8_lossy(l).to_lowercase()).collect::<Vec<_>>().join(".");
            return Some((name, next));
        }
        let end = pos.checked_add(len)?;
        let label = packet.get(pos..end)?;
        length += len + 1;
        if length > 254 {
            return None;
        }
        labels.push(label);
        pos = end;
    }
    None
}

#[derive(Debug, PartialEq)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub data: Vec<u8>,
    // где данные записи лежат в пакете: имя внутри данных (CNAME) может быть
    // сжато указателем на имя в другом месте того же пакета
    pub at: usize,
}

// Записи секции ответа; вопрос пропускается по его настоящей длине
pub fn answers(packet: &[u8]) -> Option<Vec<Record>> {
    if packet.len() < 12 {
        return None;
    }
    let questions = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let count = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12;
    for _ in 0..questions {
        pos = read_name(packet, pos)?.1 + 4;
        if pos > packet.len() {
            return None;
        }
    }
    let mut out = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let (name, after) = read_name(packet, pos)?;
        pos = after;
        let fixed = packet.get(pos..pos + 10)?;
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let length = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        pos += 10;
        let data = packet.get(pos..pos + length)?;
        out.push(Record { name, rtype, data: data.to_vec(), at: pos });
        pos += length;
    }
    Some(out)
}

pub fn truncated(packet: &[u8]) -> bool {
    packet.len() >= 3 && packet[2] & 0x02 != 0
}

// Цели CNAME из ответа: новые списки HaGeZi рассчитаны на то, что фильтр
// блокирует и имя, на которое указывает перенаправление
pub fn cname_targets(packet: &[u8]) -> Vec<String> {
    answers(packet).unwrap_or_default().into_iter()
        .filter(|record| record.rtype == 5)
        .filter_map(|record| read_name(packet, record.at).map(|(name, _)| name))
        .collect()
}

pub fn address_answers(packet: &[u8]) -> Vec<IpAddr> {
    answers(packet).unwrap_or_default().into_iter().filter_map(|record| match (record.rtype, record.data.as_slice()) {
        (1, [a, b, c, d]) => Some(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d))),
        (28, bytes) if bytes.len() == 16 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?))),
        _ => None,
    }).collect()
}

fn check_response(query: &[u8], response: Vec<u8>) -> Result<Vec<u8>, String> {
    let want = query_id(query).ok_or("пустой запрос")?;
    let Some(id) = query_id(&response) else {
        return Err("пустой ответ".into());
    };
    if id != want {
        return Err("ответ с чужим идентификатором".into());
    }
    if response[2] & 0x80 == 0 {
        return Err("ответ без флага QR".into());
    }
    // NOERROR и NXDOMAIN — настоящие ответы; SERVFAIL/REFUSED/FORMERR значат,
    // что этот апстрим не смог ответить, и цепочка пробует следующий
    let rcode = response[3] & 0x0F;
    if rcode != 0 && rcode != 3 {
        return Err(format!("сервер ответил ошибкой {}", rcode));
    }
    // Секция вопроса должна совпадать с запросом: иначе это ответ на чужое имя.
    // QDCOUNT=0 не принимаем: мы всегда шлём один вопрос, и ответ без него не
    // доказывает, что это ответ именно на наш запрос.
    if u16::from_be_bytes([response[4], response[5]]) == 0 {
        return Err("ответ без секции вопроса".into());
    }
    {
        let (wanted, wanted_at) = read_name(query, 12).ok_or("в запросе нет имени")?;
        let (answered, answered_at) = read_name(&response, 12).ok_or("в ответе нет имени")?;
        if wanted != answered {
            return Err(format!("ответ на другое имя: {} вместо {}", answered, wanted));
        }
        if query.get(wanted_at..wanted_at + 4) != response.get(answered_at..answered_at + 4) {
            return Err("ответ на другой тип или класс вопроса".into());
        }
    }
    Ok(response)
}

// Причина сбоя целиком: HTTP-клиент говорит общими словами («error sending
// request»), подробность — таймаут, отказ соединения — в источниках ошибки
fn reason(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(inner) = source {
        let inner_text = inner.to_string();
        // иная ошибка уже печатает свою причину — не повторять
        if !text.contains(&inner_text) {
            text = format!("{}: {}", text, inner_text);
        }
        source = inner.source();
    }
    text
}

fn bind_udp(ip: IpAddr) -> std::io::Result<UdpSocket> {
    UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })
}

fn plain_udp(addr: SocketAddr, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let sock = bind_udp(addr.ip()).map_err(|e| format!("UDP-сокет: {}", e))?;
    sock.send_to(query, addr).map_err(|e| format!("UDP {}: {}", addr, e))?;
    let mut buffer = vec![0u8; 4096];
    // Посторонние датаграммы на тот же порт пропускаются, пока не придёт ответ сервера
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("UDP {}: нет ответа", addr));
        }
        sock.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
        match sock.recv_from(&mut buffer) {
            Ok((n, peer)) if peer == addr && n >= 12 => {
                // Датаграмма ровно в размер буфера могла быть усечена без флага TC:
                // такой ответ не принимаем, а plain() повторит запрос по TCP
                if n == buffer.len() {
                    return Err(format!("UDP {}: ответ {} байт мог быть усечён", addr, n));
                }
                return check_response(query, buffer[..n].to_vec());
            }
            Ok(_) => continue,
            Err(e) => return Err(format!("UDP {}: {}", addr, e)),
        }
    }
}

fn read_frame(stream: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).map_err(|e| format!("TCP: {}", e))?;
    let mut frame = vec![0u8; u16::from_be_bytes(prefix) as usize];
    stream.read_exact(&mut frame).map_err(|e| format!("TCP: {}", e))?;
    Ok(frame)
}

fn write_frame(stream: &mut impl Write, frame: &[u8]) -> Result<(), String> {
    let length = u16::try_from(frame.len()).map_err(|_| format!("кадр {} байт не помещается в 16 бит", frame.len()))?;
    stream.write_all(&length.to_be_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(frame).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())
}

// Подключение — не дольше CONNECT, обмен — в то, что от бюджета осталось
fn plain_tcp(addr: SocketAddr, query: &[u8], budget: Duration) -> Result<Vec<u8>, String> {
    let started = Instant::now();
    let mut stream = TcpStream::connect_timeout(&addr, budget.min(CONNECT)).map_err(|e| format!("TCP {}: {}", addr, e))?;
    let left = budget.saturating_sub(started.elapsed());
    if left.is_zero() {
        return Err(format!("TCP {}: время подключения вышло", addr));
    }
    stream.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(left)).map_err(|e| e.to_string())?;
    write_frame(&mut stream, query)?;
    check_response(query, read_frame(&mut stream)?)
}

// UDP и запасная TCP-попытка делят один бюджет: после UDP TCP идёт в остаток
fn plain(addr: SocketAddr, query: &[u8], budget: Duration) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + budget;
    match plain_udp(addr, query, budget.min(UDP_WAIT)) {
        Ok(response) if truncated(&response) => plain_tcp(addr, query, deadline.saturating_duration_since(Instant::now())),
        Ok(response) => Ok(response),
        Err(error) => {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(format!("{} · на TCP времени не осталось", error));
            }
            plain_tcp(addr, query, left).map_err(|tcp| format!("{} · {}", error, tcp))
        }
    }
}

// ---------- DoT ----------

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(config) = CONFIG.get() {
        return Ok(config.clone());
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("rustls: {}", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let config = Arc::new(config);
    let _ = CONFIG.set(config.clone());
    Ok(config)
}

struct DotConn {
    stream: rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    used: Instant,
}

impl DotConn {
    // Подключение и рукопожатие укладываются в бюджет: TCP — не дольше CONNECT,
    // рукопожатие — в остаток
    fn connect(addr: SocketAddr, host: &str, budget: Duration) -> Result<Self, String> {
        let started = Instant::now();
        let mut tcp = TcpStream::connect_timeout(&addr, budget.min(CONNECT)).map_err(|e| format!("TCP {}: {}", addr, e))?;
        let left = budget.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(format!("TLS {}: время подключения вышло", host));
        }
        tcp.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
        tcp.set_write_timeout(Some(left)).map_err(|e| e.to_string())?;
        let _ = tcp.set_nodelay(true);
        let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| format!("некорректное имя {}", host))?;
        let mut connection = rustls::ClientConnection::new(tls_config()?, name).map_err(|e| format!("rustls: {}", e))?;
        // Рукопожатие TLS выполняется здесь и укладывается в тот же таймаут
        while connection.is_handshaking() {
            connection.complete_io(&mut tcp).map_err(|e| format!("TLS {}: {}", host, e))?;
        }
        Ok(DotConn { stream: rustls::StreamOwned::new(connection, tcp), used: Instant::now() })
    }

    fn exchange(&mut self, query: &[u8]) -> Result<Vec<u8>, String> {
        write_frame(&mut self.stream, query)?;
        check_response(query, read_frame(&mut self.stream)?)
    }
}

// ---------- DoH ----------

fn doh_url(target: &Target) -> String {
    let host = if target.host.contains(':') { format!("[{}]", target.host) } else { target.host.clone() };
    let port = if target.port == 443 { String::new() } else { format!(":{}", target.port) };
    format!("https://{}{}{}", host, port, target.path.as_deref().unwrap_or("/dns-query"))
}

fn doh_sockets(target: &Target, ips: &[IpAddr]) -> Vec<SocketAddr> {
    ips.iter().map(|ip| SocketAddr::new(*ip, target.port)).collect()
}

fn doh_client(target: &Target, ips: &[IpAddr], pool: usize) -> Result<reqwest::blocking::Client, String> {
    let mut builder = reqwest::blocking::Client::builder()
        .no_proxy()
        .connect_timeout(CONNECT)
        .timeout(ATTEMPT)
        .pool_idle_timeout(POOL_IDLE)
        .pool_max_idle_per_host(pool);
    // Адреса передаются одним вызовом: resolve() для того же домена заменяет
    // список, а не дополняет — по одному остался бы только последний адрес.
    // Для адреса-литерала в URL DNS не нужен вовсе
    if target.host.parse::<IpAddr>().is_err() {
        builder = builder.resolve_to_addrs(&target.host, &doh_sockets(target, ips));
    }
    builder.build().map_err(|e| format!("HTTP-клиент: {}", e))
}

// ---------- цепочка апстримов профиля ----------

// Годный для запроса адрес: не петля, не «пусто», не широковещательный и не
// multicast. IPv4-в-IPv6 (::ffff:127.0.0.1) проверяется как IPv4.
fn usable_addr(ip: IpAddr) -> bool {
    let probe = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(_) => ip,
    };
    if probe.is_loopback() || probe.is_unspecified() || probe.is_multicast() {
        return false;
    }
    !matches!(probe, IpAddr::V4(v4) if v4.is_broadcast())
}

fn usable_ip(text: &str) -> Option<IpAddr> {
    let ip = text.trim_matches(['[', ']']).parse::<IpAddr>().ok()?;
    usable_addr(ip).then_some(ip)
}

// Исходные DNS адаптеров из бэкапа (адрес вида «ip:53»), как в прежнем блокировщике.
// Формат бэкапа разбирает adsdns: текущий файл — объект с версией и контрольной
// суммой, старый — голый массив записей; оба читаются одинаково.
pub fn backup_dns(tools: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for entry in crate::adsdns::backup_servers(tools) {
        if entry.starts_with("fe80") || entry.starts_with("169.254") || usable_ip(&entry).is_none() {
            continue;
        }
        let server = if entry.contains(':') { format!("[{}]:53", entry) } else { format!("{}:53", entry) };
        if !out.contains(&server) {
            out.push(server);
        }
    }
    out
}

fn plain_target(host: String, ip: Option<IpAddr>) -> Target {
    Target { host, port: 53, path: None, ips: ip.into_iter().collect() }
}

pub fn upstreams(profile: &Profile, original: &[String]) -> Vec<Upstream> {
    // Адрес своего сервера уже проверен; на случай рассинхронизации файлов
    // остаётся цепочка первого провайдера, а не пустой список
    let target = parse_target(profile.server, profile.protocol, &profile.address)
        .or_else(|_| parse_target(0, Protocol::Dns, ""))
        .ok();
    let mut out = Vec::new();
    if let Some(target) = target {
        out.push(Upstream { label: format!("{}:{}", profile.protocol.key().to_lowercase(), target.host),
            transport: Transport::of(profile.protocol), target: target.clone(), tier: 0 });
        if profile.protocol.encrypted() {
            out.push(Upstream { label: format!("dns:{}", target.host), transport: Transport::Plain,
                target: Target { host: target.host.clone(), port: 53, path: None, ips: target.ips.clone() }, tier: 1 });
        }
    }
    for (ip, name) in PUBLIC_PLAIN {
        let parsed = ip.parse::<IpAddr>().expect("public resolver ip");
        out.push(Upstream { label: format!("dns:{}", name), transport: Transport::Plain, target: plain_target(name.to_string(), Some(parsed)), tier: 2 });
    }
    for server in original {
        // исходные DNS адаптеров приходят адресами «ip:53» / «[ipv6]:53»
        let Ok(addr) = server.parse::<SocketAddr>() else { continue };
        let ip = addr.ip();
        if !usable_addr(ip) {
            continue;
        }
        out.push(Upstream { label: format!("dns:исходный {}", ip), transport: Transport::Plain, target: plain_target(ip.to_string(), Some(ip)), tier: 3 });
    }
    out
}

// ---------- обмен с предохранителем ----------

#[derive(Clone, Copy, Default)]
struct Failure {
    count: u32,
    skip_until: Option<Instant>,
    // когда случился последний сбой: старые записи вытесняются
    at: Option<Instant>,
}

pub struct Exchanger {
    failures: Mutex<HashMap<String, Failure>>,
    bootstrap: Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>,
    // HTTP-клиент с адресами, для которых он построен: адреса или их порядок
    // изменились — строится заново
    clients: Mutex<HashMap<String, (Vec<SocketAddr>, Arc<reqwest::blocking::Client>)>>,
    dots: Mutex<HashMap<String, Arc<Mutex<Vec<DotConn>>>>>,
    preferred: Mutex<HashMap<String, IpAddr>>,
    notes: Mutex<Vec<String>>,
    // сколько тёплых соединений держать на сервер (HTTP-пул и DoT)
    pool: usize,
}

impl Default for Exchanger {
    fn default() -> Self {
        Self::new()
    }
}

impl Exchanger {
    pub fn new() -> Self {
        Self::with_pool(POOL_SIZE)
    }

    // Больше параллельных соединений нужно замеру «Найти лучший DNS»
    pub fn with_pool(pool: usize) -> Self {
        Exchanger {
            failures: Mutex::new(HashMap::new()),
            bootstrap: Mutex::new(HashMap::new()),
            clients: Mutex::new(HashMap::new()),
            dots: Mutex::new(HashMap::new()),
            preferred: Mutex::new(HashMap::new()),
            notes: Mutex::new(Vec::new()),
            pool: pool.max(1),
        }
    }

    // Адреса сервера: из таблицы провайдера, из адреса или через обычный DNS
    // (1.1.1.1 → 8.8.8.8), чтобы не зависеть от системного резолвера — он указывает на нас.
    // Сетевой поиск идёт без замка кэша: иначе все параллельные запросы ждали бы
    // один bootstrap.
    fn resolve(&self, target: &Target, deadline: Instant) -> Vec<IpAddr> {
        // Адрес собственного слушателя резолвера (127.0.0.1:53/[::1]:53) как
        // апстрим дал бы петлю: запрос уходит сам себе и рекурсивно плодит
        // потоки до MAX_IN_FLIGHT. Локальные тестовые серверы на других портах
        // остаются разрешены.
        let self_resolver = |ip: IpAddr| {
            // IPv4-mapped ::ffff:127.0.0.1 тоже ведёт на наш IPv4-слушатель
            let probe = match ip {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
                IpAddr::V4(_) => ip,
            };
            target.port == 53 && probe.is_loopback()
        };
        let had_ips = !target.ips.is_empty();
        let mut ips: Vec<IpAddr> = target.ips.iter().copied().filter(|ip| !self_resolver(*ip)).collect();
        // Если известные адреса оказались своими, имя заново не разрешаем:
        // bootstrap вернул бы тот же петлевой адрес
        if ips.is_empty() && !had_ips {
            if let Ok(ip) = target.host.parse::<IpAddr>() {
                if !self_resolver(ip) {
                    ips.push(ip);
                }
            } else {
                let cached = {
                    let mut cache = self.bootstrap.lock().unwrap_or_else(|e| e.into_inner());
                    // старые записи (и удачные, и неудачные) не копятся
                    cache.retain(|_, (at, found)| {
                        at.elapsed() < if found.is_empty() { BOOTSTRAP_NEGATIVE } else { BOOTSTRAP_TTL }
                    });
                    cache.get(&target.host).map(|(_, found)| found.clone())
                };
                ips = match cached {
                    Some(found) => found,
                    None => {
                        let found = self.bootstrap_lookup(&target.host, deadline);
                        let mut cache = self.bootstrap.lock().unwrap_or_else(|e| e.into_inner());
                        // Пока шёл поиск, другой поток мог уже заполнить кэш
                        match cache.get(&target.host) {
                            Some((_, known)) if !known.is_empty() || found.is_empty() => known.clone(),
                            _ => {
                                // Таймаут бюджета не запоминаем как «имени нет»
                                if !found.is_empty() || Instant::now() < deadline {
                                    cache.insert(target.host.clone(), (Instant::now(), found.clone()));
                                }
                                found
                            }
                        }
                    }
                };
            }
        }
        // Первым идёт адрес, ответивший в прошлый раз — или тот, с которого
        // начали после сбоя (try_one)
        if let Some(ip) = self.preferred.lock().unwrap_or_else(|e| e.into_inner()).get(&target.host) {
            if let Some(index) = ips.iter().position(|x| x == ip) {
                ips.swap(0, index);
            }
        }
        ips
    }

    // Поиск адреса имени через публичные серверы: каждая попытка берёт только
    // остаток общего бюджета, поэтому bootstrap не растягивает запрос.
    fn bootstrap_lookup(&self, host: &str, deadline: Instant) -> Vec<IpAddr> {
        let mut found = Vec::new();
        for qtype in [1u16, 28u16] {
            for server in BOOTSTRAP_SERVERS {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return found;
                }
                let Ok(query) = try_build_query(0x5eed, host, qtype) else { return found };
                if let Ok(response) = plain_udp(SocketAddr::new(server, 53), &query, left.min(UDP_WAIT)) {
                    for ip in address_answers(&response) {
                        if usable_addr(ip) && !found.contains(&ip) {
                            found.push(ip);
                        }
                    }
                }
            }
        }
        found
    }

    // Бюджет у всего апстрима один — на поиск адресов и все его адреса вместе:
    // недоступный сервер с двумя-тремя адресами задерживает запрос на один
    // таймаут, а не на несколько
    fn try_one(&self, up: &Upstream, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + timeout;
        let ips = self.resolve(&up.target, deadline);
        if ips.is_empty() {
            return Err(format!("адрес {} не разрешается", up.target.host));
        }
        // Bootstrap мог съесть весь бюджет
        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            return Err(format!("{}: время на поиск адреса вышло", up.target.host));
        }
        if up.transport == Transport::Doh {
            let client = self.doh(&up.key(), &up.target, &ips)?;
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(format!("DoH {}: время на поиск адреса вышло", up.target.host));
            }
            let request = || -> Result<Vec<u8>, reqwest::Error> {
                let response = client.post(doh_url(&up.target))
                    .timeout(left)
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(query.to_vec())
                    .send()?
                    .error_for_status()?
                    .bytes()?;
                Ok(response.to_vec())
            };
            let response = request().map_err(|e| format!("DoH {}: {}", up.target.host, reason(&e.without_url())))?;
            let response = check_response(query, response)?;
            self.preferred.lock().unwrap_or_else(|e| e.into_inner()).insert(up.target.host.clone(), ips[0]);
            return Ok(response);
        }
        let mut last = String::new();
        for ip in &ips {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let addr = SocketAddr::new(*ip, up.target.port);
            let result = match up.transport {
                Transport::Dot => self.dot(addr, &up.target.host, query, deadline),
                _ => plain(addr, query, left),
            };
            match result {
                Ok(response) => {
                    self.preferred.lock().unwrap_or_else(|e| e.into_inner()).insert(up.target.host.clone(), *ip);
                    return Ok(response);
                }
                Err(error) => last = error,
            }
        }
        if last.is_empty() {
            last = format!("{}: ни один адрес не успел ответить", up.target.host);
        }
        // Ни один адрес не ответил: следующая попытка начнётся со второго —
        // иначе недоступный первый адрес каждый раз съедал бы весь бюджет
        if ips.len() > 1 {
            self.preferred.lock().unwrap_or_else(|e| e.into_inner()).insert(up.target.host.clone(), ips[1]);
        }
        Err(last)
    }

    fn doh(&self, key: &str, target: &Target, ips: &[IpAddr]) -> Result<Arc<reqwest::blocking::Client>, String> {
        let sockets = doh_sockets(target, ips);
        // быстрая проверка под коротким замком
        let known = {
            let clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            clients.get(key).filter(|(known, _)| *known == sockets).map(|(_, client)| client.clone())
        };
        if let Some(client) = known {
            return Ok(client);
        }
        // Сборка клиента (адреса, TLS) может быть небыстрой — без общего замка
        let client = Arc::new(doh_client(target, ips, self.pool)?);
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        // повторная проверка: другой поток мог собрать клиент, пока мы строили свой
        if let Some((known, existing)) = clients.get(key) {
            if *known == sockets {
                return Ok(existing.clone());
            }
        }
        clients.insert(key.to_string(), (sockets, client.clone()));
        Ok(client)
    }

    // Пул тёплых соединений на сервер: свободное берётся сразу, занятых не ждём —
    // открываем новое. Сервер мог закрыть соединение раньше, чем истёк срок
    // простоя, поэтому сбой на взятом из пула повторяется на новом соединении.
    fn dot(&self, addr: SocketAddr, host: &str, query: &[u8], deadline: Instant) -> Result<Vec<u8>, String> {
        let pool = self.dots.lock().unwrap_or_else(|e| e.into_inner())
            .entry(format!("{}|{}", addr, host))
            .or_insert_with(|| Arc::new(Mutex::new(Vec::new())))
            .clone();
        let idle = {
            let mut free = pool.lock().unwrap_or_else(|e| e.into_inner());
            // самые свежие — в конце
            free.pop().filter(|conn| conn.used.elapsed() < POOL_IDLE)
        };
        let left = || deadline.saturating_duration_since(Instant::now());
        let overdue = || format!("TLS {}: время вышло", host);
        let mut conn = match idle {
            Some(mut conn) => {
                // из пула соединение приходит со старыми таймаутами — ставим остаток бюджета
                let budget = left();
                if budget.is_zero() {
                    return Err(overdue());
                }
                conn.stream.sock.set_read_timeout(Some(budget)).map_err(|e| e.to_string())?;
                conn.stream.sock.set_write_timeout(Some(budget)).map_err(|e| e.to_string())?;
                match conn.exchange(query) {
                    Ok(response) => return Ok(self.park(&pool, conn, response)),
                    Err(_) if left().is_zero() => return Err(overdue()),
                    Err(_) => DotConn::connect(addr, host, left())?,
                }
            }
            None if left().is_zero() => return Err(overdue()),
            None => DotConn::connect(addr, host, left())?,
        };
        // после рукопожатия обмен идёт в остаток бюджета
        let left = left();
        if left.is_zero() {
            return Err(overdue());
        }
        conn.stream.sock.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
        conn.stream.sock.set_write_timeout(Some(left)).map_err(|e| e.to_string())?;
        let response = conn.exchange(query)?;
        Ok(self.park(&pool, conn, response))
    }

    // после успешного обмена соединение возвращается в пул, пока там есть место
    fn park(&self, pool: &Arc<Mutex<Vec<DotConn>>>, mut conn: DotConn, response: Vec<u8>) -> Vec<u8> {
        conn.used = Instant::now();
        let mut free = pool.lock().unwrap_or_else(|e| e.into_inner());
        // простоявшие дольше POOL_IDLE не держим
        free.retain(|conn| conn.used.elapsed() < POOL_IDLE);
        if free.len() < self.pool {
            free.push(conn);
        }
        response
    }

    fn mark_failure(&self, key: &str) {
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        let entry = failures.entry(key.to_string()).or_default();
        entry.count = entry.count.saturating_add(1);
        entry.skip_until = Some(Instant::now() + penalty(entry.count));
        entry.at = Some(Instant::now());
    }

    fn mark_success(&self, key: &str) {
        self.failures.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
    }

    fn skipped(&self, key: &str, now: Instant) -> bool {
        self.failures.lock().unwrap_or_else(|e| e.into_inner())
            .get(key).and_then(|f| f.skip_until).is_some_and(|until| until > now)
    }

    // Первый доступный апстрим цепочки; пропущенные предохранителем не пробуются
    pub fn exchange(&self, list: &[Upstream], query: &[u8]) -> Option<Outcome> {
        self.exchange_within(list, query, CHAIN_BUDGET)
    }

    // Общий бюджет цепочки: каждый следующий апстрим получает только остаток,
    // а не свои полные ATTEMPT
    fn exchange_within(&self, list: &[Upstream], query: &[u8], budget: Duration) -> Option<Outcome> {
        let deadline = Instant::now() + budget;
        let now = Instant::now();
        for (index, up) in list.iter().enumerate() {
            if self.skipped(&up.key(), now) {
                continue;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                self.note("цепочка апстримов исчерпала общий бюджет".to_string());
                break;
            }
            let started = Instant::now();
            match self.try_one(up, query, left) {
                Ok(response) => {
                    self.mark_success(&up.key());
                    return Some(Outcome { response, index, elapsed: started.elapsed() });
                }
                Err(error) => {
                    // Не log_add: резолвер — отдельный процесс, его буфер логов никто
                    // не видит; движок забирает notes и передаёт их в основной процесс
                    self.note(format!("апстрим {} не ответил: {}", up.label, error));
                    self.mark_failure(&up.key());
                }
            }
        }
        None
    }

    // Цепочка апстримов сменилась: состояние прежних серверов больше не нужно и
    // не должно копиться от перезагрузки к перезагрузке.
    pub fn retain_upstreams(&self, list: &[Upstream]) {
        let keys: HashSet<String> = list.iter().map(Upstream::key).collect();
        let hosts: HashSet<String> = list.iter().map(|u| u.target.host.clone()).collect();
        self.failures.lock().unwrap_or_else(|e| e.into_inner())
            .retain(|key, failure| keys.contains(key) && failure.at.map_or(true, |at| at.elapsed() < PENALTY_KEEP));
        self.bootstrap.lock().unwrap_or_else(|e| e.into_inner()).retain(|host, (at, found)| {
            hosts.contains(host) && at.elapsed() < if found.is_empty() { BOOTSTRAP_NEGATIVE } else { BOOTSTRAP_TTL }
        });
        self.clients.lock().unwrap_or_else(|e| e.into_inner()).retain(|key, _| keys.contains(key));
        let pools: Vec<Arc<Mutex<Vec<DotConn>>>> = {
            let mut dots = self.dots.lock().unwrap_or_else(|e| e.into_inner());
            dots.retain(|key, _| {
                let host = key.rsplit_once('|').map(|(_, host)| host).unwrap_or(key);
                hosts.contains(host)
            });
            dots.values().cloned().collect()
        };
        for pool in pools {
            if let Ok(mut free) = pool.lock() {
                free.retain(|conn| conn.used.elapsed() < POOL_IDLE);
            }
        }
        self.preferred.lock().unwrap_or_else(|e| e.into_inner()).retain(|host, _| hosts.contains(host));
    }

    fn note(&self, text: String) {
        let mut notes = self.notes.lock().unwrap_or_else(|e| e.into_inner());
        if notes.len() >= NOTES_MAX {
            notes.remove(0);
        }
        notes.push(text);
    }

    // Сообщения о сбоях с прошлого вызова (для журнала событий резолвера)
    pub fn take_notes(&self) -> Vec<String> {
        std::mem::take(&mut *self.notes.lock().unwrap_or_else(|e| e.into_inner()))
    }

    // Фоновая проверка пропущенного апстрима: успех снимает предохранитель,
    // неудача продлевает пропуск. В журнал не пишет — иначе строки сыпались бы каждые несколько секунд.
    pub fn probe(&self, up: &Upstream) -> bool {
        let query = build_query(0x5eed, "example.com", 1);
        match self.try_one(up, &query, PROBE) {
            Ok(response) if query_id(&response) == Some(0x5eed) => {
                self.mark_success(&up.key());
                true
            }
            _ => {
                self.mark_failure(&up.key());
                false
            }
        }
    }

    // Ключи (Upstream::key) апстримов, которые сейчас пропускаются
    pub fn penalized(&self) -> Vec<String> {
        let now = Instant::now();
        let failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        let mut keys: Vec<String> = failures.iter()
            .filter(|(_, f)| f.skip_until.is_some_and(|until| until > now))
            .map(|(key, _)| key.clone()).collect();
        keys.sort();
        keys
    }

    // Один замер для «Найти лучший DNS»: длительность успешного обмена либо
    // причина сбоя. Предохранитель и notes не трогает.
    pub fn measure(&self, up: &Upstream, query: &[u8], timeout: Duration) -> Result<Duration, String> {
        let started = Instant::now();
        self.try_one(up, query, timeout).map(|_| started.elapsed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnsconfig::CUSTOM_SERVER;

    fn question() -> Vec<u8> {
        build_query(0x1234, "example.com", 1)
    }

    // Ответ локального «сервера»: тот же вопрос и адрес 192.0.2.1
    fn reply(query: &[u8]) -> Vec<u8> {
        let mut packet = query.to_vec();
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[7] = 1;
        packet.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        packet
    }

    fn udp_server(bind: Option<SocketAddr>) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let sock = match bind {
            Some(addr) => UdpSocket::bind(addr).unwrap(),
            None => UdpSocket::bind("127.0.0.1:0").unwrap(),
        };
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

    fn tcp_server() -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut stream = stream;
                    if let Ok(query) = read_frame(&mut stream) {
                        let _ = write_frame(&mut stream, &reply(&query));
                    }
                });
            }
        });
        (addr, handle)
    }

    fn local(addr: SocketAddr, label: &str, tier: u8) -> Upstream {
        Upstream { label: label.into(), transport: Transport::Plain,
            target: Target { host: addr.ip().to_string(), port: addr.port(), path: None, ips: vec![addr.ip()] }, tier }
    }

    fn free_udp_port() -> u16 {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port()
    }

    #[test]
    fn query_is_built_like_the_probe_of_the_old_blocker() {
        let packet = build_query(0x1234, "example.com", 1);
        assert_eq!(&packet[..12], &[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&packet[12..], b"\x07example\x03com\x00\x00\x01\x00\x01");
        assert_eq!(build_query(1, "example.com.", 28)[packet.len() - 4..packet.len() - 2].to_vec(), vec![0, 28], "QTYPE=AAAA");
        assert_eq!(query_id(&packet), Some(0x1234));
        assert_eq!(query_id(&[1, 2]), None);
        assert_eq!(qtype_name(1), "A");
        assert_eq!(qtype_name(28), "AAAA");
        assert_eq!(qtype_name(65), "HTTPS");
        assert_eq!(qtype_name(1234), "TYPE1234");
    }

    #[test]
    fn names_are_read_with_and_without_compression() {
        // 0..13 — example.com, затем указатель на смещение 0
        let packet = b"\x07example\x03com\x00\xc0\x00\xff";
        assert_eq!(read_name(packet, 0), Some(("example.com".into(), 13)));
        assert_eq!(read_name(packet, 13), Some(("example.com".into(), 15)));
        assert_eq!(read_name(&[0u8, 5], 0), Some((String::new(), 1)));
        assert_eq!(read_name(packet, 200), None);
        assert_eq!(read_name(&[0xC0, 0x00, 0x03, 0x61, 0x62, 0x00], 0), None, "указатель на самого себя");
        assert_eq!(read_name(&[0x03, 0x61], 0), None, "обрезанная метка");
        assert_eq!(read_name(&[0x80, 0x00], 0), None, "неизвестный тип метки");
        assert_eq!(read_name(&[0x01u8, b'a'].repeat(130), 0), None, "имя длиннее 128 меток");
        let long: Vec<u8> = (0..5).flat_map(|_| { let mut label = vec![0x3Fu8]; label.extend(std::iter::repeat(b'x').take(63)); label }).collect();
        assert_eq!(read_name(&long, 0), None, "имя длиннее 254 байт");
        assert_eq!(read_name(&long[..64 * 3], 0), None, "без корневой метки имя не кончается");
        // три метки по 63 байта допустимы (3 × 64 = 192 байта) вместе с корневой меткой
        let mut three = long[..64 * 3].to_vec();
        three.push(0);
        assert_eq!(read_name(&three, 0).map(|n| (n.0.len(), n.1)), Some((3 * 64 - 1, 193)));
        assert_eq!(read_name(b"\x07EXample\x03COM\x00", 0).map(|n| n.0), Some("example.com".into()));
    }

    #[test]
    fn answers_expose_cname_targets_and_addresses() {
        // example.com CNAME target.example.com; target.example.com A 192.0.2.9
        let mut packet = build_query(7, "example.com", 1);
        packet[2] = 0x81;
        packet[7] = 2;
        let target = 12 + 17 + 12; // владелец второй записи начинается здесь
        packet.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 30, 0, 9, 6, b't', b'a', b'r', b'g', b'e', b't', 0xC0, 0x0C]);
        packet.extend_from_slice(&[0xC0, target as u8, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 9]);
        let records = answers(&packet).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!((records[0].name.as_str(), records[0].rtype), ("example.com", 5));
        assert_eq!((records[1].name.as_str(), records[1].rtype), ("target.example.com", 1));
        assert_eq!(cname_targets(&packet), vec!["target.example.com".to_string()]);
        assert_eq!(address_answers(&packet), vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))]);
        assert!(answers(&packet[..20]).is_none(), "обрезанный вопрос");
        assert!(answers(&packet[..packet.len() - 1]).is_none(), "обрезанные данные записи");
        assert!(answers(&[0u8; 5]).is_none());
        assert!(cname_targets(&[0u8; 12]).is_empty());
        let mut v6 = build_query(1, "example.com", 28);
        v6[7] = 1;
        v6.extend_from_slice(&[0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16]);
        v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(address_answers(&v6), vec![IpAddr::V6("2001:db8::1".parse().unwrap())]);
        // Два вопроса: второй пропускается по настоящей длине
        let mut two = build_query(3, "a.example", 1);
        two[5] = 2;
        let extra = build_query(0, "longer.example", 1);
        two.extend_from_slice(&extra[12..]);
        two[2] = 0x81;
        two[7] = 1;
        two.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        assert_eq!(answers(&two).unwrap()[0].name, "a.example");
    }

    #[test]
    fn truncation_flag_is_detected() {
        let mut packet = question();
        assert!(!truncated(&packet));
        packet[2] |= 0x02;
        assert!(truncated(&packet));
        assert!(!truncated(&[0, 0]));
    }

    #[test]
    fn plain_udp_and_tcp_reach_a_local_server() {
        let (udp_addr, _udp) = udp_server(None);
        let (tcp_addr, _tcp) = tcp_server();
        let udp = plain_udp(udp_addr, &question(), Duration::from_secs(2)).unwrap();
        assert_eq!(query_id(&udp), Some(0x1234));
        assert_eq!(address_answers(&udp).len(), 1);
        let tcp = plain_tcp(tcp_addr, &question(), Duration::from_secs(2)).unwrap();
        assert_eq!(query_id(&tcp), Some(0x1234));
        let closed = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_udp_port());
        assert!(plain_udp(closed, &question(), Duration::from_millis(400)).is_err());
        assert!(plain_tcp(closed, &question(), Duration::from_millis(400)).is_err());
        // Сервер с чужим идентификатором не принимается
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let _ = std::thread::spawn(move || {
            let mut buffer = [0u8; 1500];
            while let Ok((n, peer)) = sock.recv_from(&mut buffer) {
                let mut wrong = reply(&buffer[..n]);
                wrong[0] ^= 0xFF;
                let _ = sock.send_to(&wrong, peer);
            }
        });
        assert!(plain_udp(addr, &question(), Duration::from_millis(500)).is_err());
    }

    #[test]
    fn exchange_uses_the_first_live_upstream_and_skips_a_failed_one() {
        let (addr, _server) = udp_server(None);
        let ex = Exchanger::new();
        let dead = local(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_udp_port()), "dns:dead", 0);
        let live = local(addr, "dns:live", 1);
        let outcome = ex.exchange(&[dead.clone(), live.clone()], &question()).unwrap();
        assert_eq!((outcome.index, query_id(&outcome.response)), (1, Some(0x1234)));
        assert_eq!(ex.penalized(), vec![dead.key()]);
        // Второй обмен не ждёт таймаута мёртвого сервера
        let started = Instant::now();
        let outcome = ex.exchange(&[dead.clone(), live.clone()], &question()).unwrap();
        assert_eq!(outcome.index, 1);
        assert!(started.elapsed() < Duration::from_millis(600), "{:?}", started.elapsed());
        // Когда живой сервер стоит первым, ответ приходит из него
        let outcome = ex.exchange(&[live.clone(), dead.clone()], &question()).unwrap();
        assert_eq!(outcome.index, 0);
        // Ни одного доступного — обмен без результата
        assert!(ex.exchange(&[dead.clone()], &question()).is_none());
    }

    #[test]
    fn probe_clears_the_penalty_only_after_success() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), free_udp_port());
        let ex = Exchanger::new();
        let up = local(addr, "dns:x", 0);
        assert!(ex.exchange(std::slice::from_ref(&up), &question()).is_none());
        assert_eq!(ex.penalized(), vec![up.key()]);
        assert!(!ex.probe(&up), "закрытый порт не считается успехом");
        assert_eq!(ex.penalized(), vec![up.key()]);
        // Сбой описан текстом и отдаётся один раз; фоновая проверка молчит
        let notes = ex.take_notes();
        assert_eq!(notes.len(), 1, "{:?}", notes);
        assert!(notes[0].starts_with("апстрим dns:x не ответил: "), "{}", notes[0]);
        assert!(ex.take_notes().is_empty());
        let (_addr, _server) = udp_server(Some(addr));
        assert!(ex.probe(&up));
        assert!(ex.penalized().is_empty());
        assert_eq!(ex.exchange(std::slice::from_ref(&up), &question()).map(|o| o.index), Some(0));
    }

    #[test]
    fn penalty_grows_and_caps() {
        let steps: Vec<u64> = (1..=7).map(|n| penalty(n).as_secs()).collect();
        assert_eq!(steps, vec![30, 60, 120, 240, 300, 300, 300]);
        assert_eq!(penalty(0), Duration::from_secs(30));
    }

    #[test]
    fn chain_degrades_from_encrypted_to_plain_and_then_to_public_resolvers() {
        let mut profile = Profile::default();
        profile.server = 0;
        profile.protocol = Protocol::Doh;
        let chain = upstreams(&profile, &["192.0.2.53:53".into(), "[2001:db8::53]:53".into(), "127.0.0.1:53".into(), "0.0.0.0:53".into()]);
        fn describe(up: &Upstream) -> (u8, Transport, &str) {
            (up.tier, up.transport, up.label.as_str())
        }
        assert_eq!(chain.len(), 6, "петлевой и нулевой адреса в цепочку не попадают");
        assert_eq!(describe(&chain[0]), (0, Transport::Doh, "doh:cloudflare-dns.com"));
        assert_eq!(describe(&chain[1]), (1, Transport::Plain, "dns:cloudflare-dns.com"));
        assert_eq!(describe(&chain[2]), (2, Transport::Plain, "dns:Cloudflare"));
        assert_eq!(describe(&chain[3]), (2, Transport::Plain, "dns:Google"));
        assert_eq!(chain[4].target.ips, vec!["192.0.2.53".parse::<IpAddr>().unwrap()]);
        assert_eq!(chain[5].target.ips, vec!["2001:db8::53".parse::<IpAddr>().unwrap()]);
        assert_eq!(chain[0].target.port, 443);
        assert_eq!(chain[1].target.port, 53);
        // Обычный DNS не дублируется
        profile.protocol = Protocol::Dns;
        let plain = upstreams(&profile, &[]);
        assert_eq!(plain.len(), 3);
        assert_eq!(describe(&plain[0]), (0, Transport::Plain, "dns:cloudflare-dns.com"));
        // Свой сервер с именем: адреса выяснит bootstrap
        profile.server = CUSTOM_SERVER;
        profile.protocol = Protocol::Dot;
        profile.address = "dns.example".into();
        let custom = upstreams(&profile, &[]);
        assert_eq!(describe(&custom[0]), (0, Transport::Dot, "dot:dns.example"));
        assert!(custom[0].target.ips.is_empty());
        assert_eq!(custom[0].target.port, 853);
        assert_eq!(describe(&custom[1]), (1, Transport::Plain, "dns:dns.example"));
        // Нерабочий адрес своего сервера не оставляет цепочку пустой
        profile.address = "not a host".into();
        let fallen = upstreams(&profile, &[]);
        assert_eq!(fallen[0].tier, 0);
        assert_eq!(fallen[0].target.host, "cloudflare-dns.com");
        // Сервер без обычного DNS в таблице всё равно понижается до него
        profile.server = 5;
        profile.protocol = Protocol::Doh;
        profile.address.clear();
        let mullvad = upstreams(&profile, &[]);
        assert_eq!(describe(&mullvad[0]), (0, Transport::Doh, "doh:doh.mullvad.net"));
        assert_eq!(mullvad[1].target.ips, vec!["194.242.2.2".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn doh_urls_keep_ipv6_brackets_and_custom_ports() {
        let t = parse_target(CUSTOM_SERVER, Protocol::Doh, "https://[2001:db8::1]:8443/dns-query").unwrap();
        assert_eq!(doh_url(&t), "https://[2001:db8::1]:8443/dns-query");
        let t = parse_target(0, Protocol::Doh, "").unwrap();
        assert_eq!(doh_url(&t), "https://cloudflare-dns.com/dns-query");
        let t = parse_target(6, Protocol::Doh, "").unwrap();
        assert_eq!(doh_url(&t), "https://freedns.controld.com/p2");
    }

    #[test]
    fn backup_dns_lists_adapter_resolvers_without_loopback() {
        let dir = std::env::temp_dir().join(format!("sentor-dns-backup-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(backup_dns(&dir).is_empty());
        std::fs::write(crate::paths::adsdns_backup_file(&dir),
            br#"[{"name":"Ethernet","dns":["192.0.2.53","127.0.0.1","fe80::1","169.254.1.1","2001:db8::53","192.0.2.53","0.0.0.0","junk"]},{"name":"Wi-Fi","dns":[]}]"#).unwrap();
        assert_eq!(backup_dns(&dir), vec!["192.0.2.53:53".to_string(), "[2001:db8::53]:53".to_string()]);
        std::fs::write(crate::paths::adsdns_backup_file(&dir), b"{broken").unwrap();
        assert!(backup_dns(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_prefers_the_last_answering_address() {
        let ex = Exchanger::new();
        let soon = || Instant::now() + Duration::from_secs(1);
        let target = Target { host: "192.0.2.1".into(), port: 53, path: None,
            ips: vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()] };
        assert_eq!(ex.resolve(&target, soon()), target.ips);
        ex.preferred.lock().unwrap().insert("192.0.2.1".into(), "192.0.2.2".parse().unwrap());
        assert_eq!(ex.resolve(&target, soon()), vec!["192.0.2.2".parse::<IpAddr>().unwrap(), "192.0.2.1".parse().unwrap()]);
        let literal = Target { host: "192.0.2.9".into(), port: 53, path: None, ips: vec![] };
        assert_eq!(ex.resolve(&literal, soon()), vec!["192.0.2.9".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn error_reasons_go_down_to_the_cause() {
        #[derive(Debug)]
        struct Leaf;
        impl std::fmt::Display for Leaf {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("таймаут подключения")
            }
        }
        impl std::error::Error for Leaf {}
        #[derive(Debug)]
        struct Top(Leaf);
        impl std::fmt::Display for Top {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("ошибка запроса")
            }
        }
        impl std::error::Error for Top {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        assert_eq!(reason(&Top(Leaf)), "ошибка запроса: таймаут подключения");
        assert_eq!(reason(&Leaf), "таймаут подключения");
    }

    #[test]
    fn a_blocked_or_plain_transport_maps_from_the_profile_protocol() {
        assert_eq!(Transport::of(Protocol::Dns), Transport::Plain);
        assert_eq!(Transport::of(Protocol::Doh), Transport::Doh);
        assert_eq!(Transport::of(Protocol::Dot), Transport::Dot);
    }

    // Два «сервера» на одном порту разных петлевых адресов: первый молчит,
    // второй отвечает
    fn two_addresses() -> (UdpSocket, SocketAddr, std::thread::JoinHandle<()>, u16) {
        let port = free_udp_port();
        let silent = UdpSocket::bind(("127.0.0.1", port)).unwrap();
        let (live, server) = udp_server(Some(SocketAddr::from(([127, 0, 0, 2], port))));
        (silent, live, server, port)
    }

    fn upstream_on(port: u16, ips: Vec<IpAddr>) -> Upstream {
        Upstream { label: "dns:two".into(), transport: Transport::Plain, tier: 0,
            target: Target { host: "two.example".into(), port, path: None, ips } }
    }

    #[test]
    fn one_budget_covers_every_address_and_a_failure_rotates_them() {
        let (_silent, live, _server, port) = two_addresses();
        let (first_ip, second) = (IpAddr::V4(Ipv4Addr::LOCALHOST), live.ip());
        let ex = Exchanger::new();
        let up = upstream_on(port, vec![first_ip, second]);
        // Первый адрес молчит и съедает весь бюджет: второй уже не пробуется,
        // а обмен длится один таймаут, а не по одному на каждый адрес
        let started = Instant::now();
        let error = ex.try_one(&up, &question(), Duration::from_millis(500)).unwrap_err();
        let elapsed = started.elapsed();
        assert!(Duration::from_millis(450) <= elapsed && elapsed < Duration::from_millis(1000), "{:?} {}", elapsed, error);
        assert_eq!(
            *ex.preferred.lock().unwrap(),
            HashMap::from([("two.example".to_string(), second)]),
            "следующая попытка начнётся со второго адреса"
        );
        // Вторая попытка сразу попадает на отвечающий адрес
        let started = Instant::now();
        let response = ex.try_one(&up, &question(), Duration::from_millis(500)).unwrap();
        assert_eq!(query_id(&response), Some(0x1234));
        assert!(started.elapsed() < Duration::from_millis(400), "{:?}", started.elapsed());
        assert_eq!(ex.resolve(&up.target, Instant::now() + Duration::from_secs(1)), vec![second, first_ip], "ответивший адрес остаётся первым");

        // Один адрес: весь бюджет уходит на него, менять местами нечего
        let port = free_udp_port();
        let _silent = UdpSocket::bind(("127.0.0.1", port)).unwrap();
        let single = upstream_on(port, vec![first_ip]);
        let started = Instant::now();
        assert!(ex.try_one(&single, &question(), Duration::from_millis(400)).is_err());
        assert!(Duration::from_millis(350) <= started.elapsed(), "{:?}", started.elapsed());
        assert_eq!(ex.preferred.lock().unwrap().get("two.example"), Some(&second));
    }

    #[test]
    fn a_penalty_does_not_touch_the_same_server_on_another_port() {
        // Пользователь поправил порт своего сервера после неудачи: новый апстрим
        // не должен наследовать пропуск старого
        let (addr, _server) = udp_server(None);
        let ex = Exchanger::new();
        let wrong = upstream_on(free_udp_port(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        let right = Upstream { target: Target { port: addr.port(), ..wrong.target.clone() }, ..wrong.clone() };
        assert_ne!(wrong.key(), right.key());
        assert!(ex.exchange(std::slice::from_ref(&wrong), &question()).is_none());
        assert_eq!(ex.penalized(), vec![wrong.key()]);
        let started = Instant::now();
        assert_eq!(ex.exchange(std::slice::from_ref(&right), &question()).map(|o| o.index), Some(0));
        assert!(started.elapsed() < Duration::from_millis(400), "{:?}", started.elapsed());
        assert_eq!(ex.penalized(), vec![wrong.key()], "неудача старого порта остаётся при старом порту");
    }

    #[test]
    fn doh_client_is_rebuilt_when_its_addresses_change() {
        let ex = Exchanger::new();
        let mut target = parse_target(0, Protocol::Doh, "").unwrap();
        let first = ex.doh("doh:a", &target, &target.ips).unwrap();
        assert!(Arc::ptr_eq(&first, &ex.doh("doh:a", &target, &target.ips).unwrap()), "адреса те же — клиент тот же");
        assert!(!Arc::ptr_eq(&first, &ex.doh("doh:b", &target, &target.ips).unwrap()), "другой апстрим — свой клиент");
        let rotated: Vec<IpAddr> = target.ips.iter().rev().copied().collect();
        assert!(!Arc::ptr_eq(&first, &ex.doh("doh:a", &target, &rotated).unwrap()), "порядок адресов изменился — клиент заново");
        target.port = 8443;
        assert!(!Arc::ptr_eq(&first, &ex.doh("doh:a", &target, &target.ips).unwrap()), "порт изменился — клиент заново");
        assert_eq!(ex.clients.lock().unwrap().len(), 2, "по последнему клиенту на апстрим");
    }

    #[test]
    fn doh_clients_build_for_literal_addresses_and_custom_ports() {
        let v6 = parse_target(CUSTOM_SERVER, Protocol::Doh, "https://[2001:db8::1]:8443/dns-query").unwrap();
        assert!(doh_client(&v6, &v6.ips, POOL_SIZE).is_ok(), "адрес-литерал в URL не требует DNS");
        assert_eq!(doh_sockets(&v6, &v6.ips), vec!["[2001:db8::1]:8443".parse::<SocketAddr>().unwrap()]);
        let named = parse_target(0, Protocol::Doh, "").unwrap();
        // все адреса провайдера попадают клиенту: один вызов resolve() заменял бы их последним
        assert_eq!(doh_sockets(&named, &named.ips),
            vec!["1.1.1.1:443".parse::<SocketAddr>().unwrap(), "1.0.0.1:443".parse::<SocketAddr>().unwrap()]);
        assert!(doh_client(&named, &named.ips, POOL_SIZE).is_ok());
    }

    #[test]
    fn the_chain_budget_caps_the_total_wait() {
        // Молчащий сервер: каждый апстрим ждал бы свой таймаут, но бюджет общий
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap();
        let ex = Exchanger::new();
        let list: Vec<Upstream> = (0..3).map(|i| local(addr, &format!("dns:dead{}", i), 0)).collect();
        let started = Instant::now();
        assert!(ex.exchange_within(&list, &question(), Duration::from_millis(500)).is_none());
        let elapsed = started.elapsed();
        assert!(Duration::from_millis(450) <= elapsed && elapsed < Duration::from_millis(1100), "{:?}", elapsed);
        // Без обмена первый апстрим получает весь бюджет, остальные уже не пробуются
        assert!(ex.penalized().len() == 1, "{:?}", ex.penalized());
    }

    #[test]
    fn a_truncated_udp_answer_is_retried_over_tcp() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let udp = UdpSocket::bind(addr).unwrap();
        let _tcp = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                if let Ok(query) = read_frame(&mut stream) {
                    let _ = write_frame(&mut stream, &reply(&query));
                }
            }
        });
        let _udp = std::thread::spawn(move || {
            let mut buffer = [0u8; 1500];
            while let Ok((n, peer)) = udp.recv_from(&mut buffer) {
                if n >= 12 {
                    let mut short = reply(&buffer[..n]);
                    short[2] |= 0x02; // TC
                    short.truncate(short.len() - 6);
                    let _ = udp.send_to(&short, peer);
                }
            }
        });
        let response = plain(addr, &question(), Duration::from_secs(2)).unwrap();
        assert_eq!(address_answers(&response).len(), 1, "полный ответ пришёл по TCP");
    }

    #[test]
    fn a_udp_answer_that_fills_the_buffer_is_not_trusted() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let udp = UdpSocket::bind(addr).unwrap();
        let _tcp = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                if let Ok(query) = read_frame(&mut stream) {
                    let _ = write_frame(&mut stream, &reply(&query));
                }
            }
        });
        let _udp = std::thread::spawn(move || {
            let mut buffer = [0u8; 1500];
            while let Ok((_, peer)) = udp.recv_from(&mut buffer) {
                // Ровно размер буфера получателя и без TC: могло быть усечено
                let _ = udp.send_to(&vec![0u8; 4096], peer);
            }
        });
        let response = plain(addr, &question(), Duration::from_secs(2)).unwrap();
        assert_eq!(address_answers(&response).len(), 1, "неполный UDP-ответ заменён ответом по TCP");
    }

    #[test]
    fn responses_must_match_the_question_and_a_real_rcode() {
        let query = question();
        let mut wrong = reply(&query);
        wrong[13] = b'x'; // другое имя в секции вопроса
        assert!(check_response(&query, wrong).unwrap_err().contains("другое имя"));
        let mut failed = reply(&query);
        failed[3] = 0x82; // SERVFAIL
        assert!(check_response(&query, failed).unwrap_err().contains("ошибкой 2"));
        let mut nxdomain = reply(&query);
        nxdomain[3] = 0x83; // NXDOMAIN — настоящий ответ
        assert!(check_response(&query, nxdomain).is_ok());
        assert!(check_response(&query, reply(&query)).is_ok());
        // QDCOUNT=0: тот же id и QR, но без секции вопроса — не доказательство,
        // что это ответ на наш запрос
        let mut no_question = reply(&query);
        no_question[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert!(check_response(&query, no_question).unwrap_err().contains("без секции вопроса"));
        assert!(check_response(&query, vec![0u8; 5]).is_err());
    }

    #[test]
    fn own_resolver_address_is_not_used_as_upstream() {
        let ex = Exchanger::new();
        let soon = || Instant::now() + Duration::from_secs(1);
        let at = |host: &str, port: u16, ips: &[&str]| Target { host: host.into(), port, path: None,
            ips: ips.iter().map(|ip| ip.parse().unwrap()).collect() };
        // Наш слушатель на :53 петлёй не считается допустимым апстримом
        assert!(ex.resolve(&at("127.0.0.1", 53, &["127.0.0.1"]), soon()).is_empty());
        assert!(ex.resolve(&at("::1", 53, &["::1"]), soon()).is_empty());
        assert!(ex.resolve(&at("localhost", 53, &["127.0.0.1", "::1"]), soon()).is_empty());
        // Локальный тестовый сервер на другом порту разрешён
        assert_eq!(ex.resolve(&at("127.0.0.1", 5300, &["127.0.0.1"]), soon()), vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn invalid_names_are_rejected_instead_of_silently_dropped() {
        assert!(try_build_query(1, "example.com", 1).is_ok());
        assert!(try_build_query(1, "", 1).is_ok(), "корневой запрос допустим");
        assert!(try_build_query(1, "a..b", 1).is_err(), "пустая метка");
        assert!(try_build_query(1, &format!("{}.com", "a".repeat(64)), 1).is_err(), "метка длиннее 63");
        assert!(try_build_query(1, &format!("{}.com", "a".repeat(250)), 1).is_err(), "имя длиннее 255");
        assert_eq!(try_build_query(1, "example.com.", 1).unwrap(), build_query(1, "example.com.", 1));
        // Кадр длиннее 16 бит не отправляется молча укороченным
        let mut sink = Vec::new();
        assert!(write_frame(&mut sink, &vec![0u8; 0x10000]).is_err());
        assert!(write_frame(&mut sink, &[1, 2, 3]).is_ok());
        assert_eq!(sink, vec![0, 3, 1, 2, 3]);
    }

    #[test]
    fn unusable_addresses_are_filtered_out() {
        assert!(usable_ip("1.1.1.1").is_some());
        assert!(usable_ip("[2001:db8::1]").is_some());
        assert!(usable_ip("::ffff:8.8.8.8").is_some());
        for bad in ["127.0.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "::1", "::", "::ffff:127.0.0.1", "ff02::1"] {
            assert!(usable_ip(bad).is_none(), "{}", bad);
        }
    }

    #[test]
    fn state_of_removed_upstreams_is_evicted() {
        let ex = Exchanger::new();
        let up = |label: &str, host: &str| Upstream { label: label.into(), transport: Transport::Plain,
            target: Target { host: host.into(), port: 53, path: None, ips: vec![] }, tier: 0 };
        let a = up("dns:a", "a.example");
        let b = up("dns:b", "b.example");
        ex.failures.lock().unwrap().insert(a.key(), Failure {
            count: 1, skip_until: Some(Instant::now() + Duration::from_secs(30)), at: Some(Instant::now()) });
        ex.preferred.lock().unwrap().insert("a.example".into(), "192.0.2.1".parse().unwrap());
        ex.bootstrap.lock().unwrap().insert("a.example".into(), (Instant::now(), vec!["192.0.2.1".parse().unwrap()]));
        ex.retain_upstreams(std::slice::from_ref(&a));
        assert!(ex.failures.lock().unwrap().contains_key(&a.key()));
        assert!(ex.preferred.lock().unwrap().contains_key("a.example"));
        assert!(ex.bootstrap.lock().unwrap().contains_key("a.example"));
        ex.retain_upstreams(std::slice::from_ref(&b));
        assert!(ex.failures.lock().unwrap().is_empty());
        assert!(ex.preferred.lock().unwrap().is_empty());
        assert!(ex.bootstrap.lock().unwrap().is_empty());
    }
}
