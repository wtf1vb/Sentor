// Имена из открытых заголовков начала соединения: TLS ClientHello (SNI)
// и HTTP Host. Сокет читает копии IPv4-пакетов, не меняет маршруты, прокси,
// DNS или трафик. HTTP-наблюдатель получает оба направления отдельно.
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinSock::*;

const HEADER_MAX: usize = 32768;
const STREAM_MAX: usize = 512;
const HOST_MAX: usize = 8192;
const STREAM_TTL: Duration = Duration::from_secs(15);
const HOST_TTL: u64 = 120;
static RUNNING: AtomicBool = AtomicBool::new(false);
// Поколение закрывает гонку start/stop: остановка увеличивает номер, и старый
// супервизор (вместе с воркерами захвата) не может «оживиться» после нового старта.
static GENERATION: AtomicU64 = AtomicU64::new(0);

fn alive(generation: u64) -> bool {
    RUNNING.load(Ordering::Relaxed) && GENERATION.load(Ordering::Relaxed) == generation
}

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
pub(super) struct Endpoint {
    pub rip: IpAddr,
    pub rport: u16,
    pub lport: u16,
}

#[derive(Clone)]
pub(super) struct Host {
    pub name: String,
    pub observed: u64,
}

fn hosts() -> &'static Mutex<HashMap<Endpoint, Host>> {
    static HOSTS: OnceLock<Mutex<HashMap<Endpoint, Host>>> = OnceLock::new();
    HOSTS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn snapshot() -> HashMap<Endpoint, Host> {
    let mut hosts = hosts().lock().unwrap_or_else(|e| e.into_inner());
    hosts.retain(|_, host| super::now().saturating_sub(host.observed) <= HOST_TTL);
    hosts.clone()
}

struct Header {
    data: Vec<u8>,
    next: u32,
    last: Instant,
}

fn u16be(bytes: &[u8], offset: usize) -> Option<usize> {
    Some(u16::from_be_bytes(bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?) as usize)
}

fn hostname(value: &str) -> Option<String> {
    let name = super::dns_name(value)?;
    if name.len() > 253
        || !name.contains('.')
        || !name.is_ascii()
        || !name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return None;
    }
    Some(name)
}

fn starts_header(data: &[u8]) -> bool {
    data.first() == Some(&22)
        || [
            b"GET ".as_slice(),
            b"POST ",
            b"HEAD ",
            b"PUT ",
            b"DELETE ",
            b"OPTIONS ",
            b"PATCH ",
            b"CONNECT ",
        ]
        .iter()
        .any(|method| data.starts_with(method))
}

fn http_host(data: &[u8]) -> Option<String> {
    let end = data.windows(4).position(|s| s == b"\r\n\r\n")?;
    let headers = std::str::from_utf8(&data[..end]).ok()?;
    for line in headers.split("\r\n").skip(1) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.eq_ignore_ascii_case("host") {
            let value = value.trim();
            let name = value.split_once(':').map(|(name, _)| name).unwrap_or(value);
            return hostname(name);
        }
    }
    None
}

fn client_hello_host(hello: &[u8]) -> Option<String> {
    // client_version, random, session_id, cipher_suites, compression_methods.
    let mut pos = 34;
    pos += 1 + *hello.get(pos)? as usize;
    pos += 2 + u16be(hello, pos)?;
    pos += 1 + *hello.get(pos)? as usize;
    let end = pos.checked_add(2 + u16be(hello, pos)?)?;
    if end > hello.len() {
        return None;
    }
    pos += 2;
    let mut name = None;
    while pos + 4 <= end {
        let typ = u16be(hello, pos)?;
        let size = u16be(hello, pos + 2)?;
        pos += 4;
        let ext_end = pos.checked_add(size)?;
        if ext_end > end {
            return None;
        }
        // При ECH имя во внешнем ClientHello может быть маскирующим.
        // Оставляем определение DNS/VPN, не выдаём его за имя этой связи.
        if typ == 0xfe0d {
            return None;
        }
        if typ == 0 {
            let list_end = pos.checked_add(2 + u16be(hello, pos)?)?;
            if list_end != ext_end {
                return None;
            }
            pos += 2;
            while pos + 3 <= list_end {
                let name_type = hello[pos];
                let name_len = u16be(hello, pos + 1)?;
                pos += 3;
                let name_end = pos.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == 0 {
                    name = hostname(std::str::from_utf8(&hello[pos..name_end]).ok()?);
                }
                pos = name_end;
            }
        }
        pos = ext_end;
    }
    name
}

fn tls_host(data: &[u8]) -> Option<String> {
    let mut handshake = Vec::new();
    let mut pos = 0;
    // ClientHello может быть разбит между TLS records и TCP-пакетами.
    while pos + 5 <= data.len() {
        if data[pos] != 22 || data[pos + 1] != 3 {
            return None;
        }
        let end = pos.checked_add(5 + u16be(data, pos + 3)?)?;
        if end > data.len() || end - pos > HEADER_MAX {
            return None;
        }
        handshake.extend_from_slice(&data[pos + 5..end]);
        if handshake.len() >= 4 {
            if handshake[0] != 1 {
                return None;
            }
            let size = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | handshake[3] as usize;
            if size > HEADER_MAX {
                return None;
            }
            if handshake.len() >= size + 4 {
                return client_hello_host(&handshake[4..size + 4]);
            }
        }
        pos = end;
    }
    None
}

fn inspect(
    packet: &[u8],
    local: Ipv4Addr,
    streams: &mut HashMap<Endpoint, Header>,
) -> Option<(Endpoint, String)> {
    if packet.len() < 40 || packet[0] >> 4 != 4 || packet[9] != 6 {
        return None;
    }
    let ihl = (packet[0] & 15) as usize * 4;
    let total = u16be(packet, 2)?;
    if ihl < 20 || total > packet.len() || total < ihl + 20 || u16be(packet, 6)? & 0x3fff != 0 {
        return None;
    }
    if packet[12..16] != local.octets() {
        return None;
    }
    let remote = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?);
    let key = Endpoint {
        rip: remote.into(),
        rport: u16be(packet, ihl + 2)? as u16,
        lport: u16be(packet, ihl)? as u16,
    };
    let tcp_end = ihl + (packet[ihl + 12] >> 4) as usize * 4;
    if tcp_end < ihl + 20 || tcp_end > total {
        return None;
    }
    let flags = packet[ihl + 13];
    if flags & (0x01 | 0x02 | 0x04) != 0 {
        streams.remove(&key);
    }
    let payload = &packet[tcp_end..total];
    if payload.is_empty() {
        return None;
    }
    let seq = u32::from_be_bytes(packet[ihl + 4..ihl + 8].try_into().ok()?)
        .wrapping_add(u32::from(flags & 2 != 0));
    if !streams.contains_key(&key) {
        if !starts_header(payload) || streams.len() >= STREAM_MAX {
            return None;
        }
        streams.insert(
            key,
            Header {
                data: Vec::new(),
                next: seq,
                last: Instant::now(),
            },
        );
    }
    let header = streams.get_mut(&key)?;
    // Повторная передача может перекрываться с уже прочитанными байтами.
    // Пакет с пробелом ждёт повторной передачи, не склеивается с неверным смещением.
    let overlap = header.next.wrapping_sub(seq) as i32;
    if overlap < 0 || overlap as usize >= payload.len() {
        return None;
    }
    let fresh = &payload[overlap as usize..];
    if header.data.len() + fresh.len() > HEADER_MAX {
        streams.remove(&key);
        return None;
    }
    header.data.extend_from_slice(fresh);
    header.next = seq.wrapping_add(payload.len() as u32);
    header.last = Instant::now();
    let name = if header.data[0] == 22 {
        tls_host(&header.data)
    } else {
        http_host(&header.data)
    };
    if let Some(name) = name {
        streams.remove(&key);
        return Some((key, name));
    }
    None
}

fn addresses() -> HashSet<Ipv4Addr> {
    let mut out = HashSet::new();
    unsafe {
        let mut size = 16384u32;
        for _ in 0..3 {
            let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
            let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            let result = GetAdaptersAddresses(
                AF_INET as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                std::ptr::null(),
                first,
                &mut size,
            );
            if result == 111 {
                continue;
            } // ERROR_BUFFER_OVERFLOW: повторить с требуемым размером
            if result != 0 {
                return out;
            }
            let mut adapter = first;
            while !adapter.is_null() {
                let a = &*adapter;
                if a.OperStatus == 1 && a.IfType != 24 {
                    let mut unicast = a.FirstUnicastAddress;
                    while !unicast.is_null() {
                        let address = &(*unicast).Address;
                        if !address.lpSockaddr.is_null()
                            && address.iSockaddrLength as usize
                                >= std::mem::size_of::<SOCKADDR_IN>()
                            && (*address.lpSockaddr).sa_family == AF_INET
                        {
                            let addr = &*address.lpSockaddr.cast::<SOCKADDR_IN>();
                            let ip = Ipv4Addr::from(addr.sin_addr.S_un.S_addr.to_ne_bytes());
                            if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() {
                                out.insert(ip);
                            }
                        }
                        unicast = (*unicast).Next;
                    }
                }
                adapter = a.Next;
            }
            break;
        }
    }
    out
}

struct Capture(SOCKET);
impl Drop for Capture {
    fn drop(&mut self) {
        unsafe {
            closesocket(self.0);
        }
    }
}

fn capture(local: Ipv4Addr, generation: u64) {
    struct Status {
        local: Ipv4Addr,
        error: Option<String>,
    }
    impl Drop for Status {
        fn drop(&mut self) {
            crate::httpdebug::passive::capture_closed(self.local, self.error.take());
        }
    }
    let mut status = Status {
        local,
        error: Some("Не удалось открыть системный захват".into()),
    };
    unsafe {
        let socket = socket(AF_INET as i32, SOCK_RAW, IPPROTO_IP);
        if socket == INVALID_SOCKET {
            status.error = Some(format!("SOCK_RAW: {}", WSAGetLastError()));
            return;
        }
        let socket = Capture(socket);
        let mut address: SOCKADDR_IN = std::mem::zeroed();
        address.sin_family = AF_INET;
        address.sin_addr.S_un.S_addr = u32::from_ne_bytes(local.octets());
        if bind(
            socket.0,
            (&address as *const SOCKADDR_IN).cast(),
            std::mem::size_of_val(&address) as i32,
        ) != 0
        {
            status.error = Some(format!("bind: {}", WSAGetLastError()));
            return;
        }
        let timeout = 1000i32;
        let receive_buffer = 1024 * 1024i32;
        if setsockopt(
            socket.0,
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&timeout as *const i32).cast(),
            4,
        ) != 0
        {
            status.error = Some(format!("SO_RCVTIMEO: {}", WSAGetLastError()));
            return;
        }
        setsockopt(
            socket.0,
            SOL_SOCKET,
            SO_RCVBUF,
            (&receive_buffer as *const i32).cast(),
            4,
        );
        let mode = RCVALL_IPLEVEL;
        let mut returned = 0;
        if WSAIoctl(
            socket.0,
            SIO_RCVALL,
            (&mode as *const i32).cast(),
            4,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            None,
        ) != 0
        {
            status.error = Some(format!("SIO_RCVALL: {}", WSAGetLastError()));
            return;
        }
        status.error = None;
        crate::httpdebug::passive::capture_opened(local);
        let mut packet = vec![0u8; 65536];
        let mut streams = HashMap::new();
        let mut http = crate::httpdebug::passive::Observer::new();
        let mut cleanup = Instant::now();
        let mut adapter_check = Instant::now();
        while alive(generation) {
            let length = recv(socket.0, packet.as_mut_ptr(), packet.len() as i32, 0);
            if length > 0 {
                http.observe(&packet[..length as usize], local);
                if let Some((key, name)) = inspect(&packet[..length as usize], local, &mut streams)
                {
                    let mut hosts = hosts().lock().unwrap_or_else(|e| e.into_inner());
                    if hosts.len() < HOST_MAX || hosts.contains_key(&key) {
                        hosts.insert(
                            key,
                            Host {
                                name,
                                observed: super::now(),
                            },
                        );
                    }
                }
            } else if WSAGetLastError() != WSAETIMEDOUT && WSAGetLastError() != WSAEWOULDBLOCK {
                status.error = Some(format!(
                    "Системный захват остановлен: {}",
                    WSAGetLastError()
                ));
                break;
            }
            if cleanup.elapsed() >= Duration::from_secs(2) {
                streams.retain(|_, header| header.last.elapsed() < STREAM_TTL);
                http.cleanup();
                cleanup = Instant::now();
            }
            if adapter_check.elapsed() >= Duration::from_secs(10) {
                if !addresses().contains(&local) {
                    break;
                }
                adapter_check = Instant::now();
            }
        }
    }
}

pub(super) fn start() {
    if RUNNING.swap(true, Ordering::Relaxed) {
        return;
    }
    let generation = GENERATION.fetch_add(1, Ordering::Relaxed) + 1;
    std::thread::spawn(move || {
        unsafe {
            let mut data: WSADATA = std::mem::zeroed();
            if WSAStartup(0x0202, &mut data) != 0 {
                crate::httpdebug::passive::capture_unavailable(
                    "Не удалось запустить Winsock для системного HTTP-захвата".into(),
                );
                if generation == GENERATION.load(Ordering::Relaxed) {
                    RUNNING.store(false, Ordering::Relaxed);
                }
                return;
            }
        }
        let mut workers: HashMap<Ipv4Addr, std::thread::JoinHandle<()>> = HashMap::new();
        while alive(generation) {
            workers.retain(|_, worker| !worker.is_finished());
            let available = addresses();
            crate::httpdebug::passive::capture_addresses_changed(&available);
            for address in available {
                workers
                    .entry(address)
                    .or_insert_with(|| std::thread::spawn(move || capture(address, generation)));
            }
            for _ in 0..10 {
                if !alive(generation) {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        for (_, worker) in workers {
            let _ = worker.join();
        }
        unsafe {
            WSACleanup();
        }
    });
}

pub(super) fn stop() {
    RUNNING.store(false, Ordering::Relaxed);
    // Новое поколение: старый супервизор и его воркеры завершатся сами.
    GENERATION.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(name: &str) -> Vec<u8> {
        let mut sni = vec![0];
        sni.extend((name.len() as u16).to_be_bytes());
        sni.extend(name.as_bytes());
        let mut extension = Vec::new();
        extension.extend(0u16.to_be_bytes());
        extension.extend(((sni.len() + 2) as u16).to_be_bytes());
        extension.extend((sni.len() as u16).to_be_bytes());
        extension.extend(sni);
        let mut body = vec![3, 3];
        body.extend([0; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        body.extend((extension.len() as u16).to_be_bytes());
        body.extend(extension);
        let mut handshake = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
        handshake.extend(body);
        handshake
    }

    fn record(handshake: &[u8]) -> Vec<u8> {
        let mut data = vec![22, 3, 1];
        data.extend((handshake.len() as u16).to_be_bytes());
        data.extend(handshake);
        data
    }

    fn packet(data: &[u8], seq: u32) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((40 + data.len()) as u16).to_be_bytes());
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&[203, 0, 113, 44]);
        packet[20..22].copy_from_slice(&50000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[24..28].copy_from_slice(&seq.to_be_bytes());
        packet[32] = 0x50;
        packet.extend(data);
        packet
    }

    #[test]
    fn complete_sni_with_all_subdomains_and_multiple_records() {
        let name = "rr4---sn-aj5go5-53.googlevideo.com";
        let hello = hello(name);
        assert_eq!(tls_host(&record(&hello)).as_deref(), Some(name));
        let mut split = record(&hello[..17]);
        split.extend(record(&hello[17..]));
        assert_eq!(tls_host(&split).as_deref(), Some(name));
        for len in 0..split.len() {
            assert!(tls_host(&split[..len]).is_none());
        }
    }

    #[test]
    fn split_tcp_and_retransmission_keep_the_same_remote_endpoint() {
        let local = Ipv4Addr::new(192, 0, 2, 1);
        let data = record(&hello("full.subdomain.example.org"));
        let mut streams = HashMap::new();
        assert!(inspect(&packet(&data[..30], 100), local, &mut streams).is_none());
        assert!(inspect(&packet(&data[..30], 100), local, &mut streams).is_none());
        let (endpoint, name) = inspect(&packet(&data[20..], 120), local, &mut streams).unwrap();
        assert_eq!(name, "full.subdomain.example.org");
        assert_eq!(endpoint.rip, "203.0.113.44".parse::<IpAddr>().unwrap());
        assert_eq!((endpoint.rport, endpoint.lport), (443, 50000));
        assert!(streams.is_empty());
    }

    #[test]
    fn ech_outer_name_is_not_a_confirmed_hostname() {
        let mut hello = hello("cover.example.org");
        let extensions = u16::from_be_bytes(hello[45..47].try_into().unwrap());
        hello[45..47].copy_from_slice(&(extensions + 4).to_be_bytes());
        hello.extend([0xfe, 0x0d, 0, 0]);
        let size = hello.len() - 4;
        hello[1..4].copy_from_slice(&[0, (size >> 8) as u8, size as u8]);
        assert!(tls_host(&record(&hello)).is_none());
    }

    #[test]
    fn http_full_hostname_and_wrong_directions() {
        let local = Ipv4Addr::new(192, 0, 2, 1);
        let request = b"GET / HTTP/1.1\r\nhOsT: very.long.subdomain.example.com:8080\r\n\r\n";
        let mut streams = HashMap::new();
        assert_eq!(
            inspect(&packet(request, 10), local, &mut streams)
                .unwrap()
                .1,
            "very.long.subdomain.example.com"
        );
        assert!(inspect(
            &packet(request, 10),
            Ipv4Addr::new(192, 0, 2, 2),
            &mut streams
        )
        .is_none());
        for len in 0..40 {
            assert!(inspect(&packet(request, 10)[..len], local, &mut streams).is_none());
        }
        assert!(http_host(b"GET / HTTP/1.1\r\nHost: 203.0.113.44\r\n\r\n").is_none());
        assert!(hostname("example.com/other").is_none());
        assert!(hostname("1.113.0.203.in-addr.arpa").is_none());
    }
}
