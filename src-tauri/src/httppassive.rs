// Пассивный HTTP/1.x: читаем копии TCP-пакетов, не принимаем и не перенаправляем
// соединения. Тела только считаются; в памяти остаются ограниченные заголовки.
use super::{safe_headers, RequestDetail, RequestInfo, REQUEST_MAX};
use hyper::header::{HeaderMap, HeaderName, HeaderValue, HOST};
use hyper::{Method, Uri};
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const FLOW_MAX: usize = 512;
const PIPELINE_MAX: usize = 64;
const HEADER_WIRE_MAX: usize = 65536;
const REORDER_MAX: usize = 32;
const REORDER_BYTES_MAX: usize = 131072;
const FLOW_IDLE: Duration = Duration::from_secs(120);
const GAP_TIMEOUT: Duration = Duration::from_secs(3);

// Зеркало journal.recording/generation для горячего пути: observe() вызывается
// на каждый принятый пакет, а глобальный мьютекс журнала на пакет сериализовал
// захват с UI-потоками. Значения обновляются под тем же мьютексом в start/stop.
static RECORDING: AtomicBool = AtomicBool::new(true);
static GENERATION: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
pub(crate) static TEST_JOURNAL_LOCK: Mutex<()> = Mutex::new(());

#[derive(Serialize)]
pub struct StateInfo {
    running: bool,
    address: Option<String>,
    mode: &'static str,
    capture_interfaces: usize,
    capture_addresses: Vec<String>,
    revision: u64,
    limit: usize,
    evicted: u64,
    requests: Vec<RequestInfo>,
    error: Option<String>,
}

struct Journal {
    recording: bool,
    generation: u64,
    serial: u64,
    revision: u64,
    evicted: u64,
    requests: VecDeque<RequestDetail>,
    interfaces: HashSet<Ipv4Addr>,
    errors: HashMap<Ipv4Addr, String>,
    startup_error: Option<String>,
}

fn journal() -> &'static Mutex<Journal> {
    static JOURNAL: OnceLock<Mutex<Journal>> = OnceLock::new();
    JOURNAL.get_or_init(|| {
        Mutex::new(Journal {
            recording: true,
            generation: 1,
            serial: 0,
            revision: 0,
            evicted: 0,
            requests: VecDeque::new(),
            interfaces: HashSet::new(),
            errors: HashMap::new(),
            startup_error: None,
        })
    })
}

pub fn state_info() -> StateInfo {
    let journal = journal().lock().unwrap_or_else(|e| e.into_inner());
    let mut addresses: Vec<_> = journal.interfaces.iter().map(ToString::to_string).collect();
    addresses.sort();
    let error = journal.startup_error.clone().or_else(|| {
        if journal.errors.is_empty() { None }
        else if journal.interfaces.is_empty() {
            Some("Системный захват недоступен. Запусти Sentor с правами администратора и проверь сетевой адаптер.".into())
        } else {
            Some("Захват доступен не на всех IPv4-адресах адаптеров. Часть HTTP-запросов может не попасть в журнал.".into())
        }
    });
    StateInfo {
        running: journal.recording,
        address: None,
        mode: "system",
        capture_interfaces: addresses.len(),
        capture_addresses: addresses,
        revision: journal.revision,
        limit: REQUEST_MAX,
        evicted: journal.evicted,
        requests: journal
            .requests
            .iter()
            .map(|detail| detail.request.clone())
            .collect(),
        error,
    }
}

pub fn start() -> Result<StateInfo, String> {
    let mut journal = journal().lock().unwrap_or_else(|e| e.into_inner());
    if !journal.recording {
        journal.recording = true;
        journal.generation += 1;
        journal.revision += 1;
    }
    GENERATION.store(journal.generation, Ordering::Release);
    RECORDING.store(true, Ordering::Release);
    drop(journal);
    Ok(state_info())
}

pub fn stop() -> StateInfo {
    let mut journal = journal().lock().unwrap_or_else(|e| e.into_inner());
    if journal.recording {
        journal.recording = false;
        journal.generation += 1;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        for detail in &mut journal.requests {
            if matches!(detail.request.state, "sending" | "receiving" | "tunnel") {
                detail.request.state = "partial";
                detail.request.duration_ms = Some(now.saturating_sub(detail.request.started_at));
                detail.request.capture_note = Some(
                    "Наблюдение приостановлено; соединение приложения продолжает работать".into(),
                );
            }
        }
        journal.revision += 1;
    }
    RECORDING.store(false, Ordering::Release);
    GENERATION.store(journal.generation, Ordering::Release);
    drop(journal);
    state_info()
}

pub fn clear() -> StateInfo {
    let mut journal = journal().lock().unwrap_or_else(|e| e.into_inner());
    journal.requests.clear();
    journal.evicted = 0;
    journal.revision += 1;
    drop(journal);
    state_info()
}

pub fn detail(id: u64) -> Result<RequestDetail, String> {
    journal()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .requests
        .iter()
        .find(|detail| detail.request.id == id)
        .cloned()
        .ok_or_else(|| "Запрос уже удалён из журнала".into())
}

pub(crate) fn capture_opened(local: Ipv4Addr) {
    let mut journal = journal().lock().unwrap_or_else(|e| e.into_inner());
    journal.interfaces.insert(local);
    journal.errors.remove(&local);
    journal.startup_error = None;
    journal.revision += 1;
}

pub(crate) fn capture_closed(local: Ipv4Addr, error: Option<String>) {
    let mut journal = journal().lock().unwrap_or_else(|e| e.into_inner());
    journal.interfaces.remove(&local);
    if let Some(error) = error {
        journal.errors.insert(local, error);
    }
    journal.revision += 1;
}

pub(crate) fn capture_unavailable(error: String) {
    let mut journal = journal().lock().unwrap_or_else(|e| e.into_inner());
    journal.startup_error = Some(error);
    journal.revision += 1;
}

pub(crate) fn capture_addresses_changed(available: &HashSet<Ipv4Addr>) {
    let mut journal = journal().lock().unwrap_or_else(|e| e.into_inner());
    let previous = (
        journal.interfaces.len(),
        journal.errors.len(),
        journal.startup_error.clone(),
    );
    journal
        .interfaces
        .retain(|address| available.contains(address));
    journal
        .errors
        .retain(|address, _| available.contains(address));
    journal.startup_error = available
        .is_empty()
        .then(|| "Нет активного IPv4-адаптера для системного HTTP-захвата".into());
    if previous
        != (
            journal.interfaces.len(),
            journal.errors.len(),
            journal.startup_error.clone(),
        )
    {
        journal.revision += 1;
    }
}

fn generation() -> Option<u64> {
    RECORDING.load(Ordering::Acquire).then(|| GENERATION.load(Ordering::Acquire))
}

pub(crate) fn recording_generation() -> Option<u64> { generation() }

// The TLS bridge shares IDs, retention, pause and clear with passive HTTP.
pub(crate) fn decrypted_request(
    expected_generation: u64,
    method: String,
    url: String,
    version: String,
    started_at: u64,
    headers: Vec<(String, String)>,
    truncated: bool,
    owner: Option<(u32, String, String)>,
    note: Option<String>,
    connection: Option<super::ConnectionInfo>,
) -> Option<u64> {
    let mut journal = journal().lock().unwrap_or_else(|e| e.into_inner());
    if !journal.recording || journal.generation != expected_generation { return None; }
    journal.serial += 1;
    let id = journal.serial;
    let (pid, app, path) = owner.map(|(pid, name, path)| (Some(pid), name, path))
        .unwrap_or_else(|| (None, "Процесс не определён".into(), String::new()));
    if journal.requests.len() >= REQUEST_MAX {
        journal.requests.pop_front();
        journal.evicted += 1;
    }
    let (headers, clipped) = decrypted_headers(headers);
    journal.requests.push_back(RequestDetail {
        request: RequestInfo {
            id, app, path, pid, method, url, version, kind: "https", status: None,
            started_at, duration_ms: None, request_bytes: 0, response_bytes: 0,
            state: "sending", error: None, capture_note: note,
            connection,
        },
        request_headers: headers, response_headers: Vec::new(),
        request_headers_truncated: truncated || clipped, response_headers_truncated: false,
    });
    journal.revision += 1;
    Some(id)
}

fn decrypted_headers(headers: Vec<(String, String)>) -> (Vec<super::Header>, bool) {
    let mut parsed = HeaderMap::new();
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) {
            parsed.append(name, value);
        }
    }
    safe_headers(&parsed)
}

pub(crate) fn decrypted_response(id: u64, status: u16, headers: Vec<(String, String)>, truncated: bool) {
    let (headers, clipped) = decrypted_headers(headers);
    update(id, |detail| {
        detail.request.status = Some(status);
        detail.request.state = "receiving";
        detail.response_headers = headers;
        detail.response_headers_truncated = truncated || clipped;
    });
}

pub(crate) fn decrypted_progress(id: u64, request_bytes: u64, response_bytes: u64, finish: Option<u64>, error: Option<String>) {
    update(id, |detail| {
        detail.request.request_bytes = request_bytes;
        detail.request.response_bytes = response_bytes;
        if finish.is_some() || error.is_some() {
            let end = finish.unwrap_or_else(|| SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64);
            detail.request.duration_ms = Some(end.saturating_sub(detail.request.started_at));
            detail.request.state = if error.is_some() { "error" } else { "complete" };
            detail.request.error = error;
        }
    });
}

pub(crate) fn decrypted_interrupted(reason: &str) {
    let mut journal = journal().lock().unwrap_or_else(|e| e.into_inner());
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
    for detail in &mut journal.requests {
        if detail.request.kind == "https" && matches!(detail.request.state, "sending" | "receiving") {
            detail.request.state = "partial";
            detail.request.capture_note = Some(reason.into());
            detail.request.duration_ms = Some(now.saturating_sub(detail.request.started_at));
        }
    }
    journal.revision += 1;
}

pub(crate) fn decrypted_partial(id: u64, reason: &str) {
    update(id, |detail| {
        detail.request.state = "partial";
        detail.request.capture_note = Some(reason.into());
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
        detail.request.duration_ms = Some(now.saturating_sub(detail.request.started_at));
    });
}

fn update(id: u64, change: impl FnOnce(&mut RequestDetail)) {
    let mut journal = journal().lock().unwrap_or_else(|e| e.into_inner());
    if !journal.recording {
        return;
    }
    if let Some(detail) = journal
        .requests
        .iter_mut()
        .find(|detail| detail.request.id == id)
    {
        if !matches!(detail.request.state, "partial" | "error") {
            change(detail);
            journal.revision += 1;
        }
    }
}

fn request(
    generation: u64,
    parsed: &Parsed,
    owner: &Option<(u32, String, String)>,
    begin: Instant,
    key: &Key,
    connection_id: &str,
) -> Option<u64> {
    let (headers, truncated) = safe_headers(&parsed.headers);
    let mut journal = journal().lock().unwrap_or_else(|e| e.into_inner());
    if !journal.recording || generation != journal.generation {
        return None;
    }
    journal.serial += 1;
    let id = journal.serial;
    let (pid, app, path) = owner
        .as_ref()
        .map(|(pid, name, path)| (Some(*pid), name.clone(), path.clone()))
        .unwrap_or_else(|| (None, "Процесс не определён".into(), String::new()));
    if journal.requests.len() >= REQUEST_MAX {
        journal.requests.pop_front();
        journal.evicted += 1;
    }
    journal.requests.push_back(RequestDetail {
        request: RequestInfo {
            id,
            app,
            path,
            pid,
            method: parsed.method.clone(),
            url: parsed.url.clone(),
            version: parsed.version.clone(),
            kind: if parsed.method == "CONNECT" {
                "tunnel"
            } else {
                "http"
            },
            status: None,
            started_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
                .saturating_sub(begin.elapsed().as_millis()) as u64,
            duration_ms: None,
            request_bytes: 0,
            response_bytes: 0,
            state: "sending",
            error: None,
            capture_note: parsed.note.clone(),
            connection: Some(super::ConnectionInfo {
                id: connection_id.into(), local_ip: key.local.ip().to_string(), local_port: key.local.port(),
                remote_ip: key.remote.ip().to_string(), remote_port: key.remote.port(),
            }),
        },
        request_headers: headers,
        response_headers: Vec::new(),
        request_headers_truncated: truncated,
        response_headers_truncated: false,
    });
    journal.revision += 1;
    Some(id)
}

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
struct Key {
    local: SocketAddr,
    remote: SocketAddr,
}

struct Packet<'a> {
    key: Key,
    outgoing: bool,
    seq: u32,
    ack: Option<u32>,
    flags: u8,
    data: &'a [u8],
}

fn packet(bytes: &[u8], local: Ipv4Addr) -> Option<Packet<'_>> {
    if bytes.len() < 40 || bytes[0] >> 4 != 4 || bytes[9] != 6 {
        return None;
    }
    let read16 = |offset| {
        Some(u16::from_be_bytes(
            bytes.get(offset..offset + 2)?.try_into().ok()?,
        ))
    };
    let ihl = (bytes[0] & 15) as usize * 4;
    let total = read16(2)? as usize;
    if ihl < 20 || total > bytes.len() || total < ihl + 20 || read16(6)? & 0x3fff != 0 {
        return None;
    }
    let source = Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[12..16]).ok()?);
    let destination = Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[16..20]).ok()?);
    let outgoing = source == local;
    if !outgoing && destination != local {
        return None;
    }
    let tcp_end = ihl + (bytes[ihl + 12] >> 4) as usize * 4;
    if tcp_end < ihl + 20 || tcp_end > total {
        return None;
    }
    let source_port = read16(ihl)?;
    let destination_port = read16(ihl + 2)?;
    let key = if outgoing {
        Key {
            local: (local, source_port).into(),
            remote: (destination, destination_port).into(),
        }
    } else {
        Key {
            local: (local, destination_port).into(),
            remote: (source, source_port).into(),
        }
    };
    let flags = bytes[ihl + 13];
    Some(Packet {
        key,
        outgoing,
        flags,
        seq: u32::from_be_bytes(bytes[ihl + 4..ihl + 8].try_into().ok()?)
            .wrapping_add(u32::from(flags & 2 != 0)),
        ack: (flags & 0x10 != 0)
            .then(|| u32::from_be_bytes(bytes[ihl + 8..ihl + 12].try_into().unwrap())),
        data: &bytes[tcp_end..total],
    })
}

fn request_prefix(bytes: &[u8]) -> bool {
    // Разрешаем разбиение метода между пакетами и расширенные HTTP-методы.
    // TLS/HTTP2/прочие двоичные протоколы не становятся HTTP-запросами.
    let token = bytes.split(|byte| *byte == b' ').next().unwrap_or_default();
    !token.is_empty()
        && token.len() <= 32
        && token
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || *byte == b'-')
        && !bytes.starts_with(b"PRI ")
}

pub(crate) struct Observer {
    flows: HashMap<Key, Flow>,
    generation: Option<u64>,
}

impl Observer {
    pub(crate) fn new() -> Self {
        Self {
            flows: HashMap::new(),
            generation: None,
        }
    }

    pub(crate) fn observe(&mut self, bytes: &[u8], local: Ipv4Addr) {
        let Some(packet) = packet(bytes, local) else {
            return;
        };
        let current = generation();
        if current != self.generation {
            self.flows.clear();
            self.generation = current;
        }
        let Some(generation) = current else {
            return;
        };
        if packet.outgoing && packet.flags & 2 != 0 {
            let retransmission = self
                .flows
                .get(&packet.key)
                .is_some_and(|flow| flow.syn_seq == Some(packet.seq));
            if !retransmission {
                if let Some(mut old) = self.flows.remove(&packet.key) {
                    old.partial("Началось новое TCP-соединение");
                }
            }
        }
        if !self.flows.contains_key(&packet.key) {
            // Без начала соединения нельзя отличить заголовок от похожего
            // текста внутри тела и надёжно сопоставить первый ответ.
            if !packet.outgoing || packet.flags & 2 == 0 {
                return;
            }
            if self.flows.len() >= FLOW_MAX {
                if let Some(key) = self
                    .flows
                    .iter()
                    .min_by_key(|(_, flow)| flow.last)
                    .map(|(key, _)| *key)
                {
                    if let Some(mut old) = self.flows.remove(&key) {
                        old.partial("Достигнут лимит наблюдаемых соединений");
                    }
                }
            }
            self.flows
                .insert(packet.key, Flow::new(packet.key, generation));
        }
        let Some(flow) = self.flows.get_mut(&packet.key) else {
            return;
        };
        flow.last = Instant::now();
        if packet.flags & 2 != 0 {
            if packet.outgoing {
                flow.syn_seq = Some(packet.seq);
            }
            let stream = if packet.outgoing {
                &mut flow.client
            } else {
                &mut flow.server
            };
            stream.next.get_or_insert(packet.seq);
        }
        if packet.outgoing {
            if let Some(ack) = packet.ack {
                if flow
                    .server_acked
                    .is_none_or(|previous| ack.wrapping_sub(previous) as i32 > 0)
                {
                    flow.server_acked = Some(ack);
                }
            }
        }
        let result = flow.feed(packet.outgoing, packet.seq, packet.data);
        if let Err(reason) = result {
            flow.partial(reason);
            flow.disabled = true;
        }
        flow.refresh_server_gap();
        if flow.disabled {
            flow.client = Stream::default();
            flow.server = Stream::default();
        }
        if packet.flags & 4 != 0 {
            flow.partial("TCP-соединение сброшено до завершения наблюдения");
            self.flows.remove(&packet.key);
        } else if packet.flags & 1 != 0 {
            flow.closed(
                packet.outgoing,
                packet.seq.wrapping_add(packet.data.len() as u32),
            );
            if flow.client_closed && flow.server_closed {
                self.flows.remove(&packet.key);
            }
        }
    }

    pub(crate) fn cleanup(&mut self) {
        let current = generation();
        if current != self.generation {
            self.flows.clear();
            self.generation = current;
        }
        self.flows.retain(|_, flow| {
            if flow.last.elapsed() > FLOW_IDLE {
                // keep-alive поток без активных запросов тоже не держим вечно:
                // иначе карта заполняется до FLOW_MAX и вытесняет живые
                if flow.disabled || !flow.inflight.is_empty() || !flow.recognized {
                    flow.partial("Истекло время ожидания новых пакетов");
                }
                return false;
            }
            if flow.client.gap_expired() || flow.server.gap_expired() {
                flow.partial("В захвате потеряны TCP-пакеты; ответ показан частично");
                flow.disabled = true;
                flow.client = Stream::default();
                flow.server = Stream::default();
            }
            if !flow.disabled
                && !flow.inflight.is_empty()
                && flow
                    .server_gap_since
                    .is_some_and(|begin| begin.elapsed() > GAP_TIMEOUT)
            {
                flow.partial("Входящие TCP-пакеты не попали в захват. Проверь разрешение Sentor в брандмауэре; VPN или сетевой адаптер также может ограничивать видимость ответа. Результат запроса приложением неизвестен.");
                flow.disabled = true;
                flow.client = Stream::default();
                flow.server = Stream::default();
            }
            true
        });
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        for flow in self.flows.values_mut() {
            flow.partial("Захват сетевого адаптера завершён");
        }
    }
}

struct Pending {
    method: String,
    begin: Instant,
    request_done: bool,
    response_done: bool,
}

struct Flow {
    key: Key,
    connection_id: String,
    generation: u64,
    owner: Option<(u32, String, String)>,
    owner_checked: bool,
    client: Stream,
    server: Stream,
    waiting: VecDeque<u64>,
    inflight: HashMap<u64, Pending>,
    last: Instant,
    disabled: bool,
    recognized: bool,
    client_closed: bool,
    server_closed: bool,
    syn_seq: Option<u32>,
    server_acked: Option<u32>,
    server_gap_since: Option<Instant>,
}

impl Flow {
    fn new(key: Key, generation: u64) -> Self {
        Self {
            key,
            connection_id: format!("http-{}-{}-{}", key.local, key.remote,
                SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos()),
            generation,
            owner: None,
            owner_checked: false,
            client: Stream::default(),
            server: Stream::default(),
            waiting: VecDeque::new(),
            inflight: HashMap::new(),
            last: Instant::now(),
            disabled: false,
            recognized: false,
            client_closed: false,
            server_closed: false,
            syn_seq: None,
            server_acked: None,
            server_gap_since: None,
        }
    }

    fn refresh_server_gap(&mut self) {
        // ACK показывает, какие входящие байты приложение уже получило.
        // На некоторых VPN raw-сокет видит только исходящее направление.
        // Даём захвату время восстановить порядок; медленный ответ без
        // продвижения ACK сам по себе не считается потерей пакетов.
        let missing = self.server_acked.is_some_and(|ack| {
            self.server
                .next
                .is_none_or(|next| ack.wrapping_sub(next) as i32 > 0)
        });
        if missing {
            self.server_gap_since.get_or_insert_with(Instant::now);
        } else {
            self.server_gap_since = None;
        }
    }

    fn feed(&mut self, outgoing: bool, seq: u32, data: &[u8]) -> Result<(), &'static str> {
        if self.disabled || data.is_empty() {
            return Ok(());
        }
        if !outgoing && self.server.next.is_none() {
            return Err("Начало ответа не попало в захват; заголовки ответа не восстановлены");
        }
        if self.client_closed
            && self
                .client
                .next
                .is_some_and(|next| seq.wrapping_sub(next) as i32 >= 0)
            && outgoing
        {
            return Err("После завершения TCP-потока получены новые данные");
        }
        if outgoing
            && self.inflight.is_empty()
            && self.waiting.is_empty()
            && self.client.next == Some(seq)
            && matches!(&self.client.framing, Framing::Headers(header) if header.is_empty())
            && !request_prefix(data)
        {
            self.disabled = true;
            return Ok(());
        }
        let mut stream = if outgoing {
            std::mem::take(&mut self.client)
        } else {
            std::mem::take(&mut self.server)
        };
        let result = stream.feed(seq, data, outgoing, self);
        if outgoing {
            self.client = stream;
        } else {
            self.server = stream;
        }
        result
    }

    fn header(
        &mut self,
        outgoing: bool,
        data: &[u8],
        begin: Instant,
    ) -> Result<Framing, &'static str> {
        let parsed = parse_head(data, outgoing, self.key.remote)?;
        if outgoing {
            let framing = body_plan(&parsed.headers, false)?;
            if self.inflight.len() >= PIPELINE_MAX {
                return Err("Слишком много запросов без ответа в одном соединении");
            }
            if !self.owner_checked {
                self.owner = crate::trafsys::local_tcp_owner(self.key.local, self.key.remote);
                self.owner_checked = true;
            }
            let id = request(self.generation, &parsed, &self.owner, begin, &self.key, &self.connection_id)
                .ok_or("Наблюдение приостановлено")?;
            self.recognized = true;
            self.inflight.insert(
                id,
                Pending {
                    method: parsed.method,
                    begin,
                    request_done: matches!(framing, BodyPlan::None | BodyPlan::Fixed(0)),
                    response_done: false,
                },
            );
            self.waiting.push_back(id);
            Ok(framing.start(id))
        } else {
            let status = parsed.status.ok_or("Не найден статус HTTP")?;
            if (100..200).contains(&status) && status != 101 {
                return Ok(Framing::default());
            }
            let id = self
                .waiting
                .pop_front()
                .ok_or("Ответ не удалось сопоставить с запросом")?;
            let pending = self.inflight.get(&id).ok_or("Запрос уже завершён")?;
            let tunnel =
                status == 101 || (pending.method == "CONNECT" && (200..300).contains(&status));
            let framing = if tunnel || pending.method == "HEAD" || status == 204 || status == 304 {
                BodyPlan::None
            } else {
                body_plan(&parsed.headers, true)?
            };
            let (headers, truncated) = safe_headers(&parsed.headers);
            update(id, |detail| {
                detail.request.status = Some(status);
                detail.request.state = "receiving";
                detail.response_headers = headers;
                detail.response_headers_truncated = truncated;
            });
            if matches!(framing, BodyPlan::None | BodyPlan::Fixed(0)) {
                self.finished(id, false);
            }
            if tunnel {
                update(id, |detail| {
                    detail.request.capture_note = Some(
                        "Установлен туннель или обновлён протокол; дальнейшие байты не разбираются"
                            .into(),
                    )
                });
                self.partial(
                    "Соединение перешло в другой протокол; дальнейшие байты не разбираются",
                );
                self.disabled = true;
                return Ok(Framing::Disabled);
            }
            Ok(framing.start(id))
        }
    }

    fn bytes(&self, outgoing: bool, id: u64, count: usize) {
        if count == 0 {
            return;
        }
        update(id, |detail| {
            if outgoing {
                detail.request.request_bytes += count as u64;
            } else {
                detail.request.response_bytes += count as u64;
            }
        });
    }

    fn finished(&mut self, id: u64, outgoing: bool) {
        let done = if let Some(pending) = self.inflight.get_mut(&id) {
            if outgoing {
                pending.request_done = true;
            } else {
                pending.response_done = true;
            }
            pending.request_done && pending.response_done
        } else {
            false
        };
        if done {
            let pending = self.inflight.remove(&id).unwrap();
            update(id, |detail| {
                detail.request.duration_ms = Some(pending.begin.elapsed().as_millis() as u64);
                detail.request.state = "complete";
            });
        }
    }

    fn partial(&mut self, reason: &str) {
        for (id, pending) in self.inflight.drain() {
            update(id, |detail| {
                detail.request.duration_ms = Some(pending.begin.elapsed().as_millis() as u64);
                detail.request.state = "partial";
                detail.request.capture_note = Some(reason.into());
            });
        }
        self.waiting.clear();
    }

    fn closed(&mut self, outgoing: bool, fin_at: u32) {
        if outgoing {
            self.client_closed = true;
            if !self.client.pending.is_empty()
                || self.client.next != Some(fin_at)
                || !matches!(&self.client.framing, Framing::Headers(header) if header.is_empty())
            {
                self.partial("Запрос передан не полностью или часть исходящих пакетов потеряна");
                self.disabled = true;
            }
        } else {
            self.server_closed = true;
            if let Framing::UntilClose { id } = self.server.framing {
                if self.server.pending.is_empty() && self.server.next == Some(fin_at) {
                    self.finished(id, false);
                }
            }
            self.partial("Соединение закрыто; полный ответ не попал в захват");
            self.disabled = true;
        }
    }
}

#[derive(Default)]
struct Stream {
    next: Option<u32>,
    pending: Vec<(u32, Vec<u8>)>,
    pending_bytes: usize,
    gap_since: Option<Instant>,
    framing: Framing,
    header_begin: Option<Instant>,
}

impl Stream {
    fn gap_expired(&self) -> bool {
        self.gap_since
            .is_some_and(|begin| begin.elapsed() > GAP_TIMEOUT)
    }

    fn feed(
        &mut self,
        seq: u32,
        data: &[u8],
        outgoing: bool,
        flow: &mut Flow,
    ) -> Result<(), &'static str> {
        let next = *self.next.get_or_insert(seq);
        let offset = seq.wrapping_sub(next) as i32;
        if offset > 0 {
            if !self
                .pending
                .iter()
                .any(|(start, bytes)| *start == seq && bytes.as_slice() == data)
            {
                if self.pending.len() >= REORDER_MAX
                    || self.pending_bytes + data.len() > REORDER_BYTES_MAX
                {
                    return Err("В захвате слишком большой пробел между TCP-пакетами");
                }
                self.pending.push((seq, data.to_vec()));
                self.pending_bytes += data.len();
            }
            self.gap_since.get_or_insert_with(Instant::now);
            return Ok(());
        }
        let overlap = next.wrapping_sub(seq) as usize;
        if overlap < data.len() {
            self.consume(&data[overlap..], outgoing, flow)?;
            self.next = Some(seq.wrapping_add(data.len() as u32));
        }
        loop {
            let next = self.next.unwrap();
            let Some(index) = self
                .pending
                .iter()
                .position(|(start, _)| start.wrapping_sub(next) as i32 <= 0)
            else {
                break;
            };
            let (start, bytes) = self.pending.swap_remove(index);
            self.pending_bytes -= bytes.len();
            let overlap = next.wrapping_sub(start) as usize;
            if overlap < bytes.len() {
                self.consume(&bytes[overlap..], outgoing, flow)?;
                self.next = Some(start.wrapping_add(bytes.len() as u32));
            }
        }
        if self.pending.is_empty() {
            self.gap_since = None;
        }
        Ok(())
    }

    fn consume(
        &mut self,
        mut bytes: &[u8],
        outgoing: bool,
        flow: &mut Flow,
    ) -> Result<(), &'static str> {
        while !bytes.is_empty() && !flow.disabled {
            match std::mem::take(&mut self.framing) {
                Framing::Headers(mut header) => {
                    let begin = *self.header_begin.get_or_insert_with(Instant::now);
                    let mut used = 0;
                    while used < bytes.len() && !header.ends_with(b"\r\n\r\n") {
                        if header.len() >= HEADER_WIRE_MAX {
                            return Err("Заголовки превышают лимит захвата");
                        }
                        header.push(bytes[used]);
                        used += 1;
                    }
                    bytes = &bytes[used..];
                    if header.ends_with(b"\r\n\r\n") {
                        self.framing = flow.header(outgoing, &header, begin)?;
                        self.header_begin = None;
                    } else {
                        self.framing = Framing::Headers(header);
                    }
                }
                Framing::Fixed { id, left } => {
                    let size = left.min(bytes.len() as u64) as usize;
                    flow.bytes(outgoing, id, size);
                    bytes = &bytes[size..];
                    if size as u64 == left {
                        flow.finished(id, outgoing);
                        self.framing = Framing::default();
                    } else {
                        self.framing = Framing::Fixed {
                            id,
                            left: left - size as u64,
                        };
                    }
                }
                Framing::ChunkSize { id, mut line } => {
                    let used = append_line(&mut line, bytes, 4096)?;
                    bytes = &bytes[used..];
                    if line.ends_with(b"\r\n") {
                        let size = std::str::from_utf8(&line[..line.len() - 2])
                            .ok()
                            .and_then(|line| line.split(';').next())
                            .filter(|size| {
                                !size.is_empty()
                                    && size.bytes().all(|byte| byte.is_ascii_hexdigit())
                            })
                            .and_then(|size| u64::from_str_radix(size, 16).ok())
                            .ok_or("Некорректная длина HTTP chunk")?;
                        self.framing = if size == 0 {
                            Framing::Trailers {
                                id,
                                line: Vec::new(),
                                total: 0,
                            }
                        } else {
                            Framing::ChunkData { id, left: size }
                        };
                    } else {
                        self.framing = Framing::ChunkSize { id, line };
                    }
                }
                Framing::ChunkData { id, left } => {
                    let size = left.min(bytes.len() as u64) as usize;
                    flow.bytes(outgoing, id, size);
                    bytes = &bytes[size..];
                    self.framing = if size as u64 == left {
                        Framing::ChunkEnd { id, read: 0 }
                    } else {
                        Framing::ChunkData {
                            id,
                            left: left - size as u64,
                        }
                    };
                }
                Framing::ChunkEnd { id, mut read } => {
                    while read < 2 && !bytes.is_empty() {
                        if bytes[0] != b"\r\n"[read] {
                            return Err("Потеряна граница HTTP chunk");
                        }
                        read += 1;
                        bytes = &bytes[1..];
                    }
                    self.framing = if read == 2 {
                        Framing::ChunkSize {
                            id,
                            line: Vec::new(),
                        }
                    } else {
                        Framing::ChunkEnd { id, read }
                    };
                }
                Framing::Trailers {
                    id,
                    mut line,
                    mut total,
                } => {
                    let used = append_line(&mut line, bytes, HEADER_WIRE_MAX)?;
                    total += used;
                    bytes = &bytes[used..];
                    if total > HEADER_WIRE_MAX {
                        return Err("HTTP trailers превышают лимит захвата");
                    }
                    if line == b"\r\n" {
                        flow.finished(id, outgoing);
                        self.framing = Framing::default();
                    } else {
                        if line.ends_with(b"\r\n") {
                            line.clear();
                        }
                        self.framing = Framing::Trailers { id, line, total };
                    }
                }
                Framing::UntilClose { id } => {
                    flow.bytes(outgoing, id, bytes.len());
                    self.framing = Framing::UntilClose { id };
                    break;
                }
                Framing::Disabled => {
                    self.framing = Framing::Disabled;
                    break;
                }
            }
        }
        Ok(())
    }
}

fn append_line(line: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<usize, &'static str> {
    let mut used = 0;
    while used < bytes.len() && !line.ends_with(b"\r\n") {
        if line.len() >= limit {
            return Err("Слишком длинная строка HTTP chunk/trailer");
        }
        line.push(bytes[used]);
        used += 1;
    }
    Ok(used)
}

enum Framing {
    Headers(Vec<u8>),
    Fixed {
        id: u64,
        left: u64,
    },
    ChunkSize {
        id: u64,
        line: Vec<u8>,
    },
    ChunkData {
        id: u64,
        left: u64,
    },
    ChunkEnd {
        id: u64,
        read: usize,
    },
    Trailers {
        id: u64,
        line: Vec<u8>,
        total: usize,
    },
    UntilClose {
        id: u64,
    },
    Disabled,
}
impl Default for Framing {
    fn default() -> Self {
        Self::Headers(Vec::new())
    }
}

enum BodyPlan {
    None,
    Fixed(u64),
    Chunked,
    UntilClose,
}
impl BodyPlan {
    fn start(self, id: u64) -> Framing {
        match self {
            Self::None | Self::Fixed(0) => Framing::default(),
            Self::Fixed(left) => Framing::Fixed { id, left },
            Self::Chunked => Framing::ChunkSize {
                id,
                line: Vec::new(),
            },
            Self::UntilClose => Framing::UntilClose { id },
        }
    }
}

fn body_plan(headers: &HeaderMap, response: bool) -> Result<BodyPlan, &'static str> {
    let mut length = None;
    for value in headers.get_all("content-length") {
        for item in value
            .to_str()
            .map_err(|_| "Некорректный Content-Length")?
            .split(',')
        {
            let item = item.trim();
            if item.is_empty() || !item.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err("Некорректный Content-Length");
            }
            let current = item
                .parse::<u64>()
                .map_err(|_| "Некорректный Content-Length")?;
            if length.is_some_and(|previous| previous != current) {
                return Err("Неоднозначный Content-Length");
            }
            length = Some(current);
        }
    }
    let mut encodings = Vec::new();
    for value in headers.get_all("transfer-encoding") {
        for encoding in value
            .to_str()
            .map_err(|_| "Некорректный Transfer-Encoding")?
            .split(',')
        {
            encodings.push(encoding.trim().to_ascii_lowercase());
        }
    }
    if !encodings.is_empty() {
        if length.is_some() {
            return Err("Неоднозначная граница тела HTTP: Transfer-Encoding и Content-Length");
        }
        if encodings
            .last()
            .is_some_and(|encoding| encoding == "chunked")
            && encodings
                .iter()
                .filter(|encoding| encoding.as_str() == "chunked")
                .count()
                == 1
        {
            return Ok(BodyPlan::Chunked);
        }
        return if response && !encodings.iter().any(|encoding| encoding == "chunked") {
            Ok(BodyPlan::UntilClose)
        } else {
            Err("Не удалось определить границу HTTP-тела")
        };
    }
    Ok(if let Some(length) = length {
        BodyPlan::Fixed(length)
    } else if response {
        BodyPlan::UntilClose
    } else {
        BodyPlan::None
    })
}

struct Parsed {
    method: String,
    url: String,
    version: String,
    headers: HeaderMap,
    status: Option<u16>,
    note: Option<String>,
}

fn header_map(headers: &[httparse::Header<'_>]) -> Result<HeaderMap, &'static str> {
    let mut result = HeaderMap::new();
    for header in headers {
        let name = HeaderName::from_bytes(header.name.as_bytes())
            .map_err(|_| "Некорректное имя HTTP-заголовка")?;
        let value = HeaderValue::from_bytes(header.value)
            .map_err(|_| "Некорректное значение HTTP-заголовка")?;
        result.append(name, value);
    }
    Ok(result)
}

fn parse_head(bytes: &[u8], outgoing: bool, remote: SocketAddr) -> Result<Parsed, &'static str> {
    let mut storage = [httparse::EMPTY_HEADER; 200];
    if outgoing {
        let mut request = httparse::Request::new(&mut storage);
        if !request
            .parse(bytes)
            .map_err(|_| "Не удалось разобрать HTTP-запрос")?
            .is_complete()
        {
            return Err("Неполные заголовки HTTP-запроса");
        }
        let method: Method = request
            .method
            .ok_or("Нет HTTP-метода")?
            .parse()
            .map_err(|_| "Некорректный HTTP-метод")?;
        let version = request.version.ok_or("Нет версии HTTP")?;
        let headers = header_map(request.headers)?;
        let mut target_headers = headers.clone();
        if headers.get_all(HOST).iter().count() > 1 {
            return Err("Несколько заголовков Host");
        }
        let mut note = None;
        if version == 0 && !headers.contains_key(HOST) {
            target_headers.insert(
                HOST,
                HeaderValue::from_str(&remote.to_string())
                    .map_err(|_| "Некорректный адрес сервера")?,
            );
            note = Some("HTTP/1.0 без Host: URL восстановлен по адресу назначения".into());
        }
        let path = request.path.ok_or("Нет цели HTTP-запроса")?;
        if path == "*" && method != Method::OPTIONS {
            return Err("Цель * допустима только для OPTIONS");
        }
        let uri: Uri = if path == "*" {
            Uri::from_static("/")
        } else {
            path.parse().map_err(|_| "Некорректная цель HTTP-запроса")?
        };
        let target = super::target(&method, &uri, &target_headers)?;
        let url = if path == "*" {
            note = Some("Цель запроса OPTIONS: *".into());
            format!("http://{}", target.authority)
        } else {
            target.url
        };
        Ok(Parsed {
            method: method.to_string(),
            url,
            version: format!("HTTP/1.{version}"),
            headers,
            status: None,
            note,
        })
    } else {
        let mut response = httparse::Response::new(&mut storage);
        if !response
            .parse(bytes)
            .map_err(|_| "Не удалось разобрать HTTP-ответ")?
            .is_complete()
        {
            return Err("Неполные заголовки HTTP-ответа");
        }
        let status = response
            .code
            .filter(|status| (100..600).contains(status))
            .ok_or("Некорректный статус HTTP")?;
        Ok(Parsed {
            method: String::new(),
            url: String::new(),
            version: format!("HTTP/1.{}", response.version.ok_or("Нет версии HTTP")?),
            headers: header_map(response.headers)?,
            status: Some(status),
            note: None,
        })
    }
}

#[cfg(test)]
#[path = "httppassive_tests.rs"]
mod tests;
