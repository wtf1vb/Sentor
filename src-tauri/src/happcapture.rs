// Перехват запросов подписки Happ: временный mitm-прокси на базе движка
// HTTPS-захвата и импорт пойманного тела. Тело подписки содержит токены,
// поэтому оно не пишется ни в логи, ни на диск дольше времени перехвата.
// Incy сюда не входит: он не использует системный прокси, его подписки
// импортируются из локальной базы incy.db (модуль incyimport).
//
// Два режима:
//   • сессия (happ_capture_*): перехват живёт в фоновом потоке до конца времени
//     или до остановки, копит НЕСКОЛЬКО пойманных подписок, UI опрашивает
//     состояние и импортирует любую строку целиком или выбранные серверы;
//   • одиночный перехват (vpn_happ_capture) — прежний контракт для старого UI:
//     один вызов возвращает первую пойманную подписку.
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, Read};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::logging::log_add;

const ADDON: &str = include_str!("happ_capture_addon.py");
// максимальная недописанная JSONL-строка в памяти (тело аддон режет до 4 МБ
// в байтах UTF-8, остальное — заголовки и JSON-обвязка)
const MAX_PENDING: usize = 16 * 1024 * 1024;
// за один опрос хвоста разбираем не больше пачки строк: остальные ждут
const TAIL_BATCH: usize = 16;
// один перехват за раз: два mitmdump делили бы системный прокси
static CAPTURE: Mutex<()> = Mutex::new(());
// Отмена одиночного перехвата из старого UI
static CAPTURE_CANCEL: AtomicBool = AtomicBool::new(false);
// Номер сессии: UI получает его от happ_capture_start
static SESSION_SEQ: AtomicU64 = AtomicU64::new(0);
// Маркер аварийного остатка: если прокси остался включённым на мёртвый порт,
// при следующем старте его снимет cleanup_stale (вызов встроен в стартовую
// уборку системного прокси).
const MARKER: &str = "happ_proxy_marker.json";
const TEMP_PREFIX: &str = "sentor-happ-";
// как часто переснимать таблицу TCP для атрибуции источника
const PEER_REFRESH: Duration = Duration::from_millis(500);

#[tauri::command]
pub fn vpn_happ_capture_cancel() {
    CAPTURE_CANCEL.store(true, Ordering::Relaxed);
}

// ================= сессия перехвата =================

// один сервер из пойманной подписки (для списка в UI)
#[derive(Serialize)]
struct ServerRow {
    index: usize,
    proto: String,
    host: String,
    port: i32,
    name: String,
}

// одна пойманная подписка. body хранится в памяти для превью/импорта и
// НЕ попадает в журнал приложения; key — служебный ключ дедупликации.
#[derive(Serialize)]
struct CaptureRow {
    id: String,
    at: u64,
    url: String,
    host: String,
    source: String,
    title: String,
    info: serde_json::Value,
    configs: usize,
    protocols: BTreeMap<String, usize>,
    servers: Vec<ServerRow>,
    body: String,
    imported: bool,
    // импорт идёт прямо сейчас (наружу не отдаётся): защита от двойного клика
    #[serde(skip)]
    importing: bool,
    #[serde(skip)]
    key: String,
}

struct Session {
    running: bool,
    // выставляется потоком перехвата, когда прокси уже поднят
    started_at: Option<Instant>,
    seconds: u64,
    rows: Vec<CaptureRow>,
    error: String,
    // нейтральное пояснение (кто пришёл на прокси, почему ответ не распознан) —
    // это не ошибка и не должно показываться красным «Ошибка перехвата»
    note: String,
    next_id: u64,
    cancel: bool,
}

static SESSION: Mutex<Session> = Mutex::new(Session {
    running: false,
    started_at: None,
    seconds: 0,
    rows: Vec::new(),
    error: String::new(),
    note: String::new(),
    next_id: 1,
    cancel: false,
});

fn session() -> MutexGuard<'static, Session> {
    SESSION.lock().unwrap_or_else(|e| e.into_inner())
}

impl Session {
    // состояние для UI: остаток считается из времени, тело строки отдаётся
    // фронтенду для превью и импорта
    fn state_json(&self) -> serde_json::Value {
        let remaining = if self.running {
            match self.started_at {
                Some(started) => self.seconds.saturating_sub(started.elapsed().as_secs()),
                None => self.seconds,
            }
        } else {
            0
        };
        let rows = serde_json::to_value(&self.rows).unwrap_or(serde_json::Value::Array(Vec::new()));
        serde_json::json!({
            "running": self.running,
            "remaining": remaining,
            "error": self.error,
            "note": self.note,
            "rows": rows,
        })
    }
}

fn normalize_seconds(seconds: u64) -> u64 {
    // seconds: 0 = по умолчанию 120, иначе 10..=300
    match seconds {
        0 => 120,
        s => s.clamp(10, 300),
    }
}

// happ_capture_start запускает перехват в фоне и сразу возвращает номер
// сессии; состояние и строки UI забирает через happ_capture_state.
#[tauri::command(async)]
pub fn happ_capture_start(seconds: u64) -> Result<String, String> {
    let seconds = normalize_seconds(seconds);
    // проба наперёд: второй перехват не должен трогать системный прокси
    match CAPTURE.try_lock() {
        Ok(guard) => drop(guard),
        Err(_) => return Err("перехват уже идёт".to_string()),
    }
    let id = {
        let mut s = session();
        if s.running {
            return Err("перехват уже идёт".to_string());
        }
        s.running = true;
        s.started_at = None;
        s.seconds = seconds;
        s.rows.clear();
        s.error.clear();
        s.note.clear();
        s.cancel = false;
        s.next_id = 1;
        SESSION_SEQ.fetch_add(1, Ordering::Relaxed) + 1
    };
    std::thread::spawn(move || capture_session(seconds));
    Ok(id.to_string())
}

// happ_capture_stop просит поток закончить работу и ждёт, пока он вернёт
// системный прокси (Drop стража выполняется в том же потоке).
#[tauri::command(async)]
pub fn happ_capture_stop() -> Result<(), String> {
    {
        let mut s = session();
        if !s.running {
            return Ok(());
        }
        s.cancel = true;
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if !session().running {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err("перехват не остановился за 20 с".to_string())
}

#[tauri::command(async)]
pub fn happ_capture_state() -> serde_json::Value {
    session().state_json()
}

// happ_capture_import берёт пойманную строку сессии и импортирует её целиком
// (indices = None) или только выбранные серверы (indices по полю index).
#[tauri::command(async)]
pub fn happ_capture_import(
    state: tauri::State<'_, std::sync::Arc<crate::state::AppState>>,
    row_id: String,
    name: String,
    indices: Option<Vec<usize>>,
) -> Result<String, String> {
    // строку копируем под локом, а разбор/запись на диск идут без него:
    // UI не должен ждать импорта, чтобы увидеть состояние
    let (body, mut info, url) = {
        let mut s = session();
        let row = s
            .rows
            .iter_mut()
            .find(|r| r.id == row_id)
            .ok_or_else(|| format!("строка {} не найдена: перехват перезапущен?", row_id))?;
        if row.imported || row.importing {
            return Err("эта строка уже импортирована".to_string());
        }
        // Занимаем строку на время импорта: двойной клик не должен
        // импортировать дважды. imported выставится только после успеха.
        row.importing = true;
        (row.body.clone(), row.info.clone(), row.url.clone())
    };
    // пойманный URL даёт подписке рабочее «обновить»
    if let Some(object) = info.as_object_mut() {
        object.insert("url".into(), serde_json::Value::String(url));
    }
    let tools = state.tools();
    let parsed = crate::subparse::parse_subscription_body(&tools, &body);
    let selected = match indices {
        Some(list) => match select_indices(parsed, &list) {
            Ok(selected) => selected,
            Err(e) => {
                finish_import(&row_id, false);
                return Err(e);
            }
        },
        None => parsed,
    };
    let result = crate::commands::vpn_import_parsed_impl(&state, selected, &name, Some(info));
    finish_import(&row_id, result.is_ok());
    result
}

// снять «идёт импорт» и отметить строку импортированной только при успехе
fn finish_import(row_id: &str, ok: bool) {
    let mut s = session();
    if let Some(row) = s.rows.iter_mut().find(|r| r.id == row_id) {
        row.importing = false;
        if ok {
            row.imported = true;
        }
    }
}

// выбрать серверы по index из списка servers строки
fn select_indices(parsed: Vec<crate::models::VpnProxy>, indices: &[usize]) -> Result<Vec<crate::models::VpnProxy>, String> {
    if indices.is_empty() {
        return Err("не выбрано ни одного сервера".to_string());
    }
    let wanted: std::collections::BTreeSet<usize> = indices.iter().copied().collect();
    if let Some(bad) = wanted.iter().find(|index| **index >= parsed.len()) {
        return Err(format!(
            "сервер с index {} не найден (в подписке {} серверов)",
            bad,
            parsed.len()
        ));
    }
    Ok(parsed
        .into_iter()
        .enumerate()
        .filter(|(index, _)| wanted.contains(index))
        .map(|(_, proxy)| proxy)
        .collect())
}

// фоновый поток сессии: перехват до конца времени или до остановки
fn capture_session(seconds: u64) {
    let result = run_session(seconds);
    // прокси уже восстановлен: run_session вернул результат после Drop стража
    let mut s = session();
    s.running = false;
    s.started_at = None;
    s.cancel = false;
    if let Err(e) = result {
        s.error = e;
    }
}

fn run_session(seconds: u64) -> Result<(), String> {
    // сериализация с одиночным перехватом: оба используют системный прокси
    let serial = match CAPTURE.try_lock() {
        Ok(guard) => guard,
        Err(_) => return Err("перехват уже идёт".to_string()),
    };
    // отмена могла остаться от предыдущего одиночного перехвата
    CAPTURE_CANCEL.store(false, Ordering::Relaxed);
    let mut runtime = match start_runtime(seconds, serial) {
        Ok(runtime) => runtime,
        // остановка во время запуска — не ошибка, прокси уже возвращён
        Err(e) if e == "перехват отменён" => return Ok(()),
        Err(e) => return Err(e),
    };
    {
        let mut s = session();
        if s.cancel {
            // остановили во время запуска: runtime упадёт и вернёт прокси
            return Ok(());
        }
        s.started_at = Some(Instant::now());
    }
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut peers = PeerMap::new(runtime.port);
    // имена процессов, которые реально подключались к нашему прокси
    let mut clients: Vec<String> = Vec::new();
    loop {
        if session().cancel {
            break;
        }
        // таблица TCP обновляется раз в PEER_REFRESH, пока идёт перехват
        peers.refresh();
        for line in runtime.tail.poll() {
            // Кто вообще пришёл на прокси: если тут нет Happ, он не использует
            // системный прокси и перехватить его этим способом нельзя.
            if let Some(source) = client_source(&line, &mut peers) {
                if !source.is_empty() && !clients.contains(&source) {
                    clients.push(source);
                    let note = format!("Клиенты через прокси: {}", clients.join(", "));
                    session().note = note.clone();
                    log_add("happ", &note);
                }
                continue;
            }
            // Диагностика аддона (клиент отклонил сертификат, сбой соединения):
            // показываем причину, иначе пустой перехват неотличим от «Happ молчит».
            if let Some((is_error, note)) = diagnostic(&line) {
                {
                    let mut s = session();
                    if is_error {
                        s.error = note.clone();
                    } else {
                        s.note = note.clone();
                    }
                }
                log_add("happ", &note);
                continue;
            }
            let Some(mut entry) = parse_entry(&line) else { continue };
            let source = entry.peer.as_deref().map(|peer| peers.source(peer)).unwrap_or_default();
            // Тело Happ-подписки может быть зашифровано (AES-128-GCM, Encrypt-Tag,
            // ключ по ?key=keyNN) — расшифровываем до распознавания формата.
            let decrypt_error =
                match crate::happbody::decrypt_if_encrypted(&entry.headers, &entry.url, &entry.body) {
                    Ok(plain) => {
                        entry.body = plain;
                        None
                    }
                    Err(error) => Some(error),
                };
            if !entry_is_subscription(&entry) {
                // Ответ пришёл от опознанного приложения, но не похож на подписку:
                // поясняем нейтрально, без URL и тела (там токены).
                if !source.is_empty() && entry.status != 0 && !entry.body.trim().is_empty() {
                    let note = match decrypt_error {
                        Some(error) => format!("Ответ {} не расшифрован: {}", source, error),
                        None => {
                            let ctype = if entry.content_type.trim().is_empty() {
                                "без Content-Type".to_string()
                            } else {
                                entry.content_type.trim().to_string()
                            };
                            format!(
                                "Ответ {} не распознан как подписка: HTTP {}, {}, {} байт",
                                source,
                                entry.status,
                                ctype,
                                entry.body.len()
                            )
                        }
                    };
                    session().note = note.clone();
                    log_add("happ", &note);
                }
                continue;
            }
            push_row(entry, source);
        }
        if let Some(child) = runtime.restore.child.as_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("движок перехвата завершился ({})", status));
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    Ok(())
}

// Строка «клиент подключился» → имя процесса (пусто, если не определили).
fn client_source(line: &str, peers: &mut PeerMap) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    if v.get("kind")?.as_str()? != "client" {
        return None;
    }
    let peer = v.get("peer")?.as_str()?;
    Some(peers.source(peer))
}

// Строка-диагностика аддона → (это ошибка?, текст для состояния сессии).
// Пусто, если это обычная запись ответа.
fn diagnostic(line: &str) -> Option<(bool, String)> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let kind = v.get("kind")?.as_str()?;
    let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("");
    let url = v.get("url").and_then(|x| x.as_str()).unwrap_or("");
    let name = if !host.is_empty() { host.to_string() } else { url_host(url) };
    let suffix = if name.is_empty() { String::new() } else { format!(" ({})", name) };
    match kind {
        // Отказ TLS объясняет, почему приложение не перехватилось
        // (pin/свой CA), — это ошибка перехвата.
        "tls_error" => Some((true, format!("TLS: клиент не принял сертификат Sentor{}", suffix))),
        // Сбой вышестоящего соединения через прокси: нейтральная подсказка,
        // чтобы пустой перехват не выглядел как «Happ молчит».
        "net_error" => {
            let error = v.get("error").and_then(|x| x.as_str()).unwrap_or("").trim();
            let detail = if error.is_empty() { "соединение не установлено" } else { error };
            Some((false, format!("Сбой соединения через прокси{}: {}", suffix, detail)))
        }
        _ => None,
    }
}

// добавить пойманную подписку в сессию с дедупликацией по url + первые
// 200 символов тела
fn push_row(entry: Entry, source: String) {
    let info = subscription_info(&entry.headers);
    let (configs, protocols, servers) = describe_body(&entry.body);
    if configs == 0 {
        // Ответ прошёл предварительную проверку, но разобрать серверы не удалось:
        // не заводим пустую строку, а показываем нейтральную подсказку.
        let ctype = if entry.content_type.trim().is_empty() {
            "без Content-Type".to_string()
        } else {
            entry.content_type.trim().to_string()
        };
        let note = format!(
            "Ответ {} не содержит распознанных серверов: HTTP {}, {}, {} байт",
            if source.is_empty() { "Happ" } else { source.as_str() },
            entry.status,
            ctype,
            entry.body.len()
        );
        session().note = note.clone();
        log_add("happ", &note);
        return;
    }
    let mut title = info.get("title").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if title.is_empty() {
        // без Profile-Title показываем remarks первого сервера
        title = servers.first().map(|s| s.name.clone()).unwrap_or_default();
    }
    let host = url_host(&entry.url);
    let key = row_key(&entry.url, &entry.body);
    let at = now_unix();
    {
        let mut s = session();
        if s.rows.iter().any(|row| row.key == key) {
            return;
        }
        // подписка распознана — прежние пояснения о неудаче больше не актуальны
        s.note.clear();
        let id = s.next_id.to_string();
        s.next_id += 1;
        s.rows.push(CaptureRow {
            id,
            at,
            url: entry.url,
            host: host.clone(),
            source,
            title,
            info,
            configs,
            protocols,
            servers,
            body: entry.body,
            imported: false,
            importing: false,
            key,
        });
    }
    // в журнал только хост: URL и тело содержат токен подписки
    log_add("happ", &format!("поймана подписка с хоста {}", host));
}

// разбор тела подписки тем же парсером, что и обычная загрузка: число
// конфигов, счётчик протоколов и список серверов с index
fn describe_body(body: &str) -> (usize, BTreeMap<String, usize>, Vec<ServerRow>) {
    let tools = crate::paths::find_tools_dir();
    let parsed = crate::subparse::parse_subscription_body(&tools, body);
    let mut protocols: BTreeMap<String, usize> = BTreeMap::new();
    let servers = parsed
        .iter()
        .enumerate()
        .map(|(index, proxy)| {
            let proto = if proxy.proto.is_empty() { "?".to_string() } else { proxy.proto.clone() };
            *protocols.entry(proto.clone()).or_insert(0) += 1;
            ServerRow {
                index,
                proto,
                host: proxy.host.clone(),
                port: proxy.port,
                name: proxy.name.clone(),
            }
        })
        .collect();
    (parsed.len(), protocols, servers)
}

fn row_key(url: &str, body: &str) -> String {
    let prefix: String = body.chars().take(200).collect();
    format!("{}\n{}", url, prefix)
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn url_host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "?".to_string())
}

// ================= атрибуция источника =================

// карта local_port → pid и кэш имён процессов: по peer клиента из JSONL
// узнаём, кто запросил подписку (Happ, ...)
struct PeerMap {
    port: u16,
    owners: HashMap<u16, u32>,
    names: HashMap<u32, String>,
    at: Option<Instant>,
}

impl PeerMap {
    fn new(port: u16) -> Self {
        Self { port, owners: HashMap::new(), names: HashMap::new(), at: None }
    }

    fn refresh(&mut self) {
        if self.at.is_some_and(|t| t.elapsed() < PEER_REFRESH) {
            return;
        }
        self.owners = tcp_owner_map(self.port);
        self.at = Some(Instant::now());
    }

    // имя exe без расширения по адресу клиента "ip:port"
    fn source(&mut self, peer: &str) -> String {
        let Some(port) = peer_port(peer) else { return String::new() };
        let Some(&pid) = self.owners.get(&port) else { return String::new() };
        if let Some(name) = self.names.get(&pid) {
            return name.clone();
        }
        let name = process_exe_name(pid);
        self.names.insert(pid, name.clone());
        name
    }
}

// "127.0.0.1:54321" или "[::1]:54321" → порт
fn peer_port(peer: &str) -> Option<u16> {
    let (_, port) = peer.rsplit_once(':')?;
    port.trim().parse().ok()
}

fn tcp_owner_map(prefer_remote: u16) -> HashMap<u16, u32> {
    let mut out = HashMap::new();
    collect_owners4(&mut out, prefer_remote);
    collect_owners6(&mut out, prefer_remote);
    out
}

// локальный порт может встречаться у нескольких соединений; строка, чей
// удалённый порт совпадает с портом mitm, надёжнее прочих
fn put_owner(out: &mut HashMap<u16, u32>, local: u16, remote: u16, pid: u32, prefer: u16) {
    if pid == 0 || local == 0 {
        return;
    }
    match out.get(&local) {
        Some(&existing) if existing == pid => {}
        Some(_) if remote != prefer => {}
        _ => {
            out.insert(local, pid);
        }
    }
}

fn collect_owners4(out: &mut HashMap<u16, u32>, prefer: u16) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    let mut bytes = 0u32;
    for _ in 0..3 {
        // Таблица и строки требуют выравнивания DWORD.
        let mut buffer = vec![0u32; (bytes as usize).div_ceil(4)];
        let pointer = if buffer.is_empty() { std::ptr::null_mut() } else { buffer.as_mut_ptr().cast() };
        let result =
            unsafe { GetExtendedTcpTable(pointer, &mut bytes, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0) };
        if result == 122 {
            continue; // ERROR_INSUFFICIENT_BUFFER
        }
        if result != 0 || buffer.is_empty() {
            return;
        }
        let table = buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        let rows = unsafe { (*table).table.as_ptr() };
        let count = unsafe { (*table).dwNumEntries as usize };
        if count > (buffer.len() * 4 - 4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>() {
            return;
        }
        for index in 0..count {
            let row = unsafe { &*rows.add(index) };
            put_owner(
                out,
                u16::from_be(row.dwLocalPort as u16),
                u16::from_be(row.dwRemotePort as u16),
                row.dwOwningPid,
                prefer,
            );
        }
        return;
    }
}

fn collect_owners6(out: &mut HashMap<u16, u32>, prefer: u16) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;
    let mut bytes = 0u32;
    for _ in 0..3 {
        let mut buffer = vec![0u32; (bytes as usize).div_ceil(4)];
        let pointer = if buffer.is_empty() { std::ptr::null_mut() } else { buffer.as_mut_ptr().cast() };
        let result =
            unsafe { GetExtendedTcpTable(pointer, &mut bytes, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0) };
        if result == 122 {
            continue; // ERROR_INSUFFICIENT_BUFFER
        }
        if result != 0 || buffer.is_empty() {
            return;
        }
        let table = buffer.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
        let rows = unsafe { (*table).table.as_ptr() };
        let count = unsafe { (*table).dwNumEntries as usize };
        if count > (buffer.len() * 4 - 4) / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>() {
            return;
        }
        for index in 0..count {
            let row = unsafe { &*rows.add(index) };
            put_owner(
                out,
                u16::from_be(row.dwLocalPort as u16),
                u16::from_be(row.dwRemotePort as u16),
                row.dwOwningPid,
                prefer,
            );
        }
        return;
    }
}

// имя exe без расширения для pid: "C:\...\Happ.exe" → "Happ"
fn process_exe_name(pid: u32) -> String {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return String::new();
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return String::new();
        }
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return String::new();
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        let file = path.rsplit(['\\', '/']).next().unwrap_or(&path);
        if file.to_ascii_lowercase().ends_with(".exe") {
            file[..file.len() - 4].to_string()
        } else {
            file.to_string()
        }
    }
}

// ================= одиночный перехват (старый контракт) =================

#[tauri::command]
pub async fn vpn_happ_capture(seconds: u64) -> Result<serde_json::Value, String> {
    // Цикл перехвата блокирующий (сон, чтение файла, ожидание движка):
    // в async-команде он занимал бы рабочий поток tokio.
    tauri::async_runtime::spawn_blocking(move || capture(seconds))
        .await
        .map_err(|e| format!("перехват прерван: {}", e))?
}

fn capture(seconds: u64) -> Result<serde_json::Value, String> {
    let seconds = normalize_seconds(seconds);
    // сериализация: второй одновременный вызов не должен трогать прокси
    let serial = match CAPTURE.try_lock() {
        Ok(guard) => guard,
        Err(_) => return Err("перехват уже идёт".to_string()),
    };
    CAPTURE_CANCEL.store(false, Ordering::Relaxed);
    let mut runtime = start_runtime(seconds, serial)?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        // отмена из UI: закрытый диалог не держит перехват до таймаута
        if CAPTURE_CANCEL.load(Ordering::Relaxed) {
            return Err("перехват отменён".into());
        }
        for line in runtime.tail.poll() {
            let Some((url, body, info)) = subscription(&line) else { continue };
            // в лог только хост: сам URL и тело содержат токен подписки
            log_add("happ", &format!("найден ответ с хоста {}", url_host(&url)));
            return Ok(serde_json::json!({ "url": url, "body": body, "info": info }));
        }
        if let Some(child) = runtime.restore.child.as_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("движок перехвата завершился ({})", status));
            }
        }
        if Instant::now() >= deadline {
            // Последний шанс: аддон мог дописать строку между опросами, или
            // Happ уже забрал подписку раньше начала перехвата.
            if let Some((url, body, info)) = scan_log(&runtime.log_path) {
                log_add("happ", "ответ подписки найден при финальном просмотре журнала");
                return Ok(serde_json::json!({ "url": url, "body": body, "info": info }));
            }
            return Err(format!(
                "за {} с Happ не запросил подписку. Нажми в Happ «обновить» у подписки и повтори",
                seconds
            ));
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

// ================= общий запуск прокси =================

#[derive(Serialize, Deserialize)]
struct ProxyMarker {
    // прежние настройки пользователя
    enabled: bool,
    server: String,
    // что именно поставили мы, чтобы не трогать чужие изменения
    applied: String,
}

fn marker_path(tools: &Path) -> PathBuf {
    crate::sysproxy::proxy_backup_path(tools).with_file_name(MARKER)
}

// ProxyRestore — RAII-страж: при любом выходе (успех, ошибка, таймаут)
// убивает mitmdump, возвращает ровно прежние настройки системного прокси
// и удаляет временные файлы.
struct ProxyRestore {
    // None: реестр не прочитан — прокси не меняем и ничего не затираем
    previous: Option<(bool, String)>,
    changed: bool,
    child: Option<Child>,
    // KILL_ON_JOB_CLOSE: mitmdump умрёт и при аварийном завершении Sentor
    #[allow(dead_code)] // дескриптор держится ради Drop
    job: Option<crate::httphttps::CaptureJob>,
    addon: PathBuf,
    log: PathBuf,
    marker: PathBuf,
}

impl Drop for ProxyRestore {
    fn drop(&mut self) {
        // 1) движок: mitmdump.exe запускает дочерний рабочий процесс, который
        // и держит порт, поэтому гасим всё дерево (/T), а не только лаунчер
        if let Some(mut child) = self.child.take() {
            let _ = crate::tools::run_hidden("taskkill", &["/F", "/T", "/PID", &child.id().to_string()]);
            let _ = child.kill();
            let _ = child.wait();
        }
        // 2) реестр: возвращаем прежние ProxyEnable/ProxyServer как были
        // (в том числе если прокси уже был включён на другой сервер)
        if self.changed {
            if let Some((enabled, server)) = self.previous.clone() {
                match crate::sysproxy::write_system_proxy(enabled, &server) {
                    Ok(()) => {
                        crate::sysproxy::refresh_wininet();
                        // маркер больше не нужен: настройки возвращены
                        let _ = std::fs::remove_file(&self.marker);
                        log_add("happ", "прокси восстановлен");
                    }
                    Err(e) => log_add("happ", &format!("не удалось вернуть системный прокси: {}", e)),
                }
            }
        }
        // 3) временные файлы: аддон и журнал пойманных ответов (в теле секреты)
        let _ = std::fs::remove_file(&self.addon);
        let _ = std::fs::remove_file(&self.log);
    }
}

// Всё, что нужно циклу перехвата: страж прокси (живёт до конца), порт mitm,
// хвост JSONL и путь журнала. _serial держит одиночность перехвата.
struct CaptureRuntime {
    _serial: MutexGuard<'static, ()>,
    restore: ProxyRestore,
    port: u16,
    tail: JsonlTail,
    log_path: PathBuf,
}

// Подготовка и включение перехвата: движок, CA, Job Object, порт из stdout,
// маркер, системный прокси. Любая ошибка ниже возвращает реестр и удаляет
// временные файлы через Drop стража.
fn start_runtime(seconds: u64, serial: MutexGuard<'static, ()>) -> Result<CaptureRuntime, String> {
    let root = crate::httphttps::directory();
    let engine = crate::httphttps::engine_path(&root);
    if !engine.is_file() {
        return Err("Движок перехвата не установлен: включи HTTPS-захват в Sentor один раз".to_string());
    }
    // CA: тот же сертификат, что у HTTPS-захвата (он уже в хранилище), но
    // СВОЙ confdir: два mitmdump не должны одновременно писать certstore.
    let ca_source = root.join("ca");
    if !ca_source.join("mitmproxy-ca.pem").is_file() {
        return Err("Локальный CA не создан: включи HTTPS-захват в Sentor один раз".to_string());
    }
    let ca_dir = root.join("ca-happ");
    std::fs::create_dir_all(&ca_dir).map_err(|e| format!("не удалось подготовить CA перехвата: {}", e))?;
    for name in ["mitmproxy-ca.pem", "mitmproxy-ca-cert.pem", "mitmproxy-ca-cert.cer", "mitmproxy-ca.p12"] {
        let source = ca_source.join(name);
        if !source.is_file() {
            continue;
        }
        let target = ca_dir.join(name);
        let same = match (std::fs::read(&source), std::fs::read(&target)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if !same {
            std::fs::copy(&source, &target).map_err(|e| format!("не удалось скопировать CA перехвата: {}", e))?;
        }
    }
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    let base = format!("{}{}-{}", TEMP_PREFIX, std::process::id(), stamp);
    let addon_path = std::env::temp_dir().join(format!("{}.py", base));
    let log_path = std::env::temp_dir().join(format!("{}.jsonl", base));
    let tools = crate::paths::find_tools_dir();
    let marker = marker_path(&tools);
    // страж создаётся ДО изменения прокси: любая ошибка ниже вернёт реестр
    // и удалит временные файлы
    let mut restore = ProxyRestore {
        previous: None,
        changed: false,
        child: None,
        job: None,
        addon: addon_path.clone(),
        log: log_path.clone(),
        marker,
    };
    // Реестр читаем до всего остального: при сбое ничего не меняем, иначе
    // восстановление записало бы пустую строку поверх настройки пользователя.
    restore.previous = Some(crate::sysproxy::read_system_proxy_result()?);
    std::fs::write(&addon_path, ADDON)
        .map_err(|e| format!("не удалось подготовить аддон перехвата: {}", e))?;
    // журнал создаём заранее: читатель открывает его сразу после запуска
    std::fs::File::create(&log_path).map_err(|e| format!("не удалось создать журнал перехвата: {}", e))?;
    let mut command = Command::new(&engine);
    command
        // без -q: порт выбирает сам mitmdump и сообщает его в stderr
        .args(["--set", &format!("confdir={}", ca_dir.display()), "-s"])
        .arg(&addon_path)
        .args(["--listen-host", "127.0.0.1", "--listen-port", "0"])
        .env("HAPP_CAPTURE_LOG", &log_path)
        .stdin(Stdio::null())
        // mitmdump печатает «listening at …» в stdout: его и читаем
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(0x08000000); // CREATE_NO_WINDOW
    let child = command.spawn().map_err(|e| format!("не удалось запустить движок перехвата: {}", e))?;
    restore.child = Some(child);
    // Привязка к Job Object сразу после запуска: если Sentor упадёт или его
    // закроют, mitmdump не останется сиротой. Ошибка привязки не глотается:
    // без гарантии «умрёт вместе с Sentor» перехват не начинаем.
    {
        let child = restore.child.as_ref().expect("движок только что запущен");
        restore.job = Some(crate::httphttps::CaptureJob::attach(child)?);
    }
    // Порт берём из сообщения самого mitmdump: подбор свободного порта заранее
    // давал гонку (порт успевал достаться чужому процессу, и прокси направлялся
    // не туда). Теперь порт занят нашим же процессом по определению.
    let port = {
        let child = restore.child.as_mut().expect("движок только что запущен");
        read_listen_port(child, Duration::from_secs(30))?
    };
    if let Some(child) = restore.child.as_mut() {
        wait_ready(child, port, Duration::from_secs(10))?;
    }
    // Порт сообщил сам mitmdump, поэтому отдельная сверка владельца не нужна:
    // он же и занял порт перед тем, как напечатать строку.
    // Маркер с прежними настройками пишем ДО смены прокси: если процесс убьют,
    // следующий старт вернёт пользователю его прокси, а не оставит мёртвый порт.
    let (previous_enabled, previous_server) = restore.previous.clone().expect("прочитан выше");
    if let Some(parent) = restore.marker.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    crate::store::atomic_write_json(
        &restore.marker,
        &ProxyMarker { enabled: previous_enabled, server: previous_server, applied: format!("127.0.0.1:{}", port) },
    )
    .map_err(|e| format!("не удалось сохранить прежние настройки прокси: {}", e))?;
    // системный прокси → наш mitm: Happ ходит за подпиской через него.
    // changed ставим ДО записи: при частичном сбое реестр всё равно вернём.
    restore.changed = true;
    crate::sysproxy::write_system_proxy(true, &format!("127.0.0.1:{}", port))
        .map_err(|e| format!("не удалось включить системный прокси: {}", e))?;
    crate::sysproxy::refresh_wininet();
    // Страж системного прокси: если Sentor убьют (диспетчер задач, крах,
    // антивирус) или выход пойдёт мимо graceful_exit, отдельный процесс
    // дождётся смерти родителя и вернёт настройки прокси по маркеру — иначе
    // в реестре остался бы мёртвый 127.0.0.1:<port> и браузер показывал бы
    // ошибку прокси-сервера до следующего запуска Sentor.
    crate::sysproxy::spawn_proxy_guard(&tools);
    log_add("happ", &format!("перехват включён (127.0.0.1:{}, {} с)", port, seconds));
    let tail = JsonlTail::open(&log_path).map_err(|e| format!("не удалось открыть журнал перехвата: {}", e))?;
    Ok(CaptureRuntime { _serial: serial, restore, port, tail, log_path })
}

// Стартовая уборка: вернуть прокси, оставленный аварийно завершённым перехватом,
// и удалить журналы/аддоны перехватов, чей процесс уже мёртв (в них секреты).
pub fn cleanup_stale(tools: &Path) {
    let marker = marker_path(tools);
    if let Ok(data) = std::fs::read(&marker) {
        match serde_json::from_slice::<ProxyMarker>(&data) {
            Ok(saved) => match crate::sysproxy::read_system_proxy_result() {
                Ok((enabled, server)) => {
                    // Возвращаем только наш мёртвый адрес; ручные изменения
                    // пользователя не трогаем.
                    if enabled && server.eq_ignore_ascii_case(&saved.applied) {
                        if crate::sysproxy::write_system_proxy(saved.enabled, &saved.server).is_ok() {
                            let _ = std::fs::remove_file(&marker);
                        }
                    } else {
                        let _ = std::fs::remove_file(&marker);
                    }
                }
                // реестр не прочитан (права/политики): маркер оставляем до следующего старта
                Err(_) => {}
            },
            Err(_) => {
                let _ = std::fs::remove_file(&marker);
            }
        }
    }
    cleanup_temp_files();
}

// Остановить активный перехват при выходе Sentor и гарантированно вернуть
// системный прокси. Штатно поток сессии снимает прокси сам (Drop ProxyRestore),
// но при выходе приложения ждать его бесконечно нельзя: если поток не успел
// за отведённое время, возвращаем настройки по маркеру (cleanup_stale).
pub fn shutdown(tools: &Path) {
    CAPTURE_CANCEL.store(true, Ordering::Relaxed);
    let was_running = {
        let mut s = session();
        if s.running {
            s.cancel = true;
            true
        } else {
            false
        }
    };
    if was_running {
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline && session().running {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    // Повторная уборка безопасна: если прокси уже восстановлен и маркер удалён,
    // cleanup_stale ничего не меняет; если нет — вернёт настройки пользователя.
    cleanup_stale(tools);
}

fn cleanup_temp_files() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(TEMP_PREFIX) || !(name.ends_with(".jsonl") || name.ends_with(".py")) {
            continue;
        }
        // имя: sentor-happ-<pid>-<stamp>.<ext>; файл живого процесса (другое
        // окно Sentor) не удаляем
        let pid = name[TEMP_PREFIX.len()..].split('-').next().and_then(|p| p.parse::<u32>().ok());
        if pid.is_some_and(process_alive) {
            continue;
        }
        let _ = std::fs::remove_file(entry.path());
    }
}

fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
    use windows_sys::Win32::System::Threading::OpenProcess;
    if pid == 0 {
        return false;
    }
    unsafe {
        let handle = OpenProcess(SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            false
        } else {
            CloseHandle(handle);
            true
        }
    }
}

// владелец слушающего сокета на порту (IPv4): после запуска проверяем, что это
// именно наш mitmdump, а не процесс, вклинившийся в окно TOCTOU.
#[allow(dead_code)] // оставлено для диагностики: mitmdump.exe = лаунчер + рабочий процесс
fn port_owner(port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    let mut bytes = 0u32;
    for _ in 0..3 {
        // Таблица и строки требуют выравнивания DWORD.
        let mut buffer = vec![0u32; (bytes as usize).div_ceil(4)];
        let pointer = if buffer.is_empty() { std::ptr::null_mut() } else { buffer.as_mut_ptr().cast() };
        let result =
            unsafe { GetExtendedTcpTable(pointer, &mut bytes, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0) };
        if result == 122 {
            continue; // ERROR_INSUFFICIENT_BUFFER
        }
        if result != 0 || buffer.is_empty() {
            return None;
        }
        let table = buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        let rows = unsafe { (*table).table.as_ptr() };
        let count = unsafe { (*table).dwNumEntries as usize };
        if count > (buffer.len() * 4 - 4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>() {
            return None;
        }
        for index in 0..count {
            let row = unsafe { &*rows.add(index) };
            // 2 = MIB_TCP_STATE_LISTEN
            if row.dwState == 2 && u16::from_be(row.dwLocalPort as u16) == port {
                return Some(row.dwOwningPid);
            }
        }
        return None;
    }
    None
}

// То же для IPv6-таблицы: mitmdump может открыть [::], и тогда IPv4-таблица
// о нём ничего не знает (отсюда было ложное «порт занят другим процессом»).
#[allow(dead_code)] // см. port_owner
fn port_owner6(port: u16) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;
    let mut bytes = 0u32;
    for _ in 0..3 {
        let mut buffer = vec![0u32; (bytes as usize).div_ceil(4)];
        let pointer = if buffer.is_empty() { std::ptr::null_mut() } else { buffer.as_mut_ptr().cast() };
        let result =
            unsafe { GetExtendedTcpTable(pointer, &mut bytes, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0) };
        if result == 122 {
            continue; // ERROR_INSUFFICIENT_BUFFER
        }
        if result != 0 || buffer.is_empty() {
            return None;
        }
        let table = buffer.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
        let rows = unsafe { (*table).table.as_ptr() };
        let count = unsafe { (*table).dwNumEntries as usize };
        if count > (buffer.len() * 4 - 4) / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>() {
            return None;
        }
        for index in 0..count {
            let row = unsafe { &*rows.add(index) };
            if row.dwState == 2 && u16::from_be(row.dwLocalPort as u16) == port {
                return Some(row.dwOwningPid);
            }
        }
        return None;
    }
    None
}

// отмена во время запуска прокси: старый UI шлёт CAPTURE_CANCEL, новая
// сессия выставляет cancel в состоянии
fn capture_cancelled() -> bool {
    if CAPTURE_CANCEL.load(Ordering::Relaxed) {
        return true;
    }
    // cancel имеет смысл только пока сессия идёт: после её конца флаг уже
    // сброшен, и запоздавший одиночный перехват не должен отменяться
    let s = session();
    s.running && s.cancel
}

// Порт, который выбрал mitmdump (--listen-port 0): он печатает
// «HTTP(S) proxy listening at 127.0.0.1:57951.» в stdout. Читаем до этой строки
// в отдельном потоке и продолжаем вычитывать stdout, чтобы не забить пайп.
fn read_listen_port(child: &mut Child, timeout: Duration) -> Result<u16, String> {
    let stdout = child.stdout.take().ok_or("движок перехвата не отдал поток вывода")?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead;
        let mut sent = false;
        for line in std::io::BufReader::new(stdout).lines().map_while(Result::ok) {
            if sent {
                continue; // дальше просто вычитываем, чтобы не забить пайп
            }
            if let Some(pos) = line.find("listening at ") {
                let address = line[pos + "listening at ".len()..].trim().trim_end_matches('.');
                if let Some(port) = address.rsplit(':').next().and_then(|value| value.parse::<u16>().ok()) {
                    sent = true;
                    let _ = tx.send(port);
                }
            }
        }
    });
    let deadline = Instant::now() + timeout;
    loop {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(port) => return Ok(port),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // остановка из UI не должна ждать полный таймаут движка
                if capture_cancelled() {
                    return Err("перехват отменён".to_string());
                }
                if Instant::now() >= deadline {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    match child.try_wait() {
        Ok(Some(status)) => Err(format!("движок перехвата завершился ({})", status)),
        _ => Err("движок перехвата не сообщил порт".to_string()),
    }
}

// готовность прокси: подключение к порту с ретраями; смерть движка
// распознаём сразу, чтобы не ждать впустую
fn wait_ready(child: &mut Child, port: u16, timeout: Duration) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + timeout;
    loop {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return Ok(());
        }
        if capture_cancelled() {
            return Err("перехват отменён".to_string());
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("движок перехвата завершился ({})", status));
        }
        if Instant::now() >= deadline {
            return Err("движок перехвата не запустился".to_string());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// JsonlTail — хвост JSONL-файла: читает только дописанное и отдаёт цельные
// строки; недописанная строка ждёт следующего опроса. За один опрос отдаём
// не больше TAIL_BATCH строк, чтобы не держать в памяти весь прирост.
struct JsonlTail {
    file: std::fs::File,
    pending: Vec<u8>,
    skipping: bool,
}

impl JsonlTail {
    fn open(path: &Path) -> std::io::Result<Self> {
        Ok(JsonlTail { file: std::fs::File::open(path)?, pending: Vec::new(), skipping: false })
    }

    fn poll(&mut self) -> Vec<String> {
        let mut buf = [0u8; 65536];
        loop {
            match self.file.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => self.pending.extend_from_slice(&buf[..n]),
            }
        }
        let mut out = Vec::new();
        let mut start = 0;
        while out.len() < TAIL_BATCH {
            let Some(pos) = self.pending[start..].iter().position(|&b| b == b'\n') else { break };
            let end = start + pos;
            let line = &self.pending[start..end];
            start = end + 1;
            if self.skipping {
                // хвост выброшенной строки-гиганта
                self.skipping = false;
                continue;
            }
            if line.len() > MAX_PENDING {
                // цельная, но непомерно длинная строка: она не может быть подпиской
                continue;
            }
            if !line.is_empty() {
                out.push(String::from_utf8_lossy(line).into_owned());
            }
        }
        self.pending.drain(..start);
        if self.pending.len() > MAX_PENDING {
            // строка без перевода строки больше лимита: выбрасываем,
            // её остаток пропустим до ближайшего '\n'
            self.pending.clear();
            self.skipping = true;
        }
        out
    }
}

// разбор одной JSONL-строки аддона
struct Entry {
    url: String,
    content_type: String,
    status: u16,
    body: String,
    headers: Vec<(String, String)>,
    // адрес клиента соединения ("ip:port"): по нему определяется источник
    peer: Option<String>,
}

fn parse_entry(line: &str) -> Option<Entry> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let headers = v
        .get("headers")
        .and_then(|h| h.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|pair| {
                    let pair = pair.as_array()?;
                    Some((pair.first()?.as_str()?.to_string(), pair.get(1)?.as_str()?.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Entry {
        url: v.get("url")?.as_str()?.to_string(),
        content_type: v.get("content_type").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        status: v.get("status").and_then(|x| x.as_u64()).unwrap_or(0).min(u16::MAX as u64) as u16,
        body: v.get("body")?.as_str()?.to_string(),
        headers,
        peer: v.get("peer").and_then(|x| x.as_str()).map(str::to_string),
    })
}

// метаданные панели из заголовков ответа: название, описание, срок и трафик.
// Те же поля, что читает обычная загрузка подписки (SubFetchInfo).
fn subscription_info(headers: &[(String, String)]) -> serde_json::Value {
    let get = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let (upload, download, total, expire) =
        crate::subparse::parse_sub_userinfo(&get("subscription-userinfo"));
    serde_json::json!({
        "title": crate::subparse::sub_maybe_b64(&get("profile-title")),
        "announce": crate::subparse::sub_maybe_b64(&get("announce")),
        "web_page_url": get("profile-web-page-url"),
        "support_url": get("support-url"),
        "upload": upload,
        "download": download,
        "total": total,
        "expire": expire,
    })
}

// ответ похож на подписку: успешный статус и тело, которое разбирает импорт
fn entry_is_subscription(entry: &Entry) -> bool {
    // ошибки сервера и редиректы подпиской не являются
    if entry.status != 0 && !(200..300).contains(&entry.status) {
        return false;
    }
    looks_like_subscription(&entry.body, &entry.content_type)
}

// одна строка журнала → запись ответа, если это похоже на подписку
fn subscription_entry(line: &str) -> Option<Entry> {
    let mut entry = parse_entry(line)?;
    if let Ok(plain) = crate::happbody::decrypt_if_encrypted(&entry.headers, &entry.url, &entry.body) {
        entry.body = plain;
    }
    entry_is_subscription(&entry).then_some(entry)
}

// прежний контракт: одна строка журнала → (url, body, метаданные)
fn subscription(line: &str) -> Option<(String, String, serde_json::Value)> {
    let entry = subscription_entry(line)?;
    let info = subscription_info(&entry.headers);
    Some((entry.url, entry.body, info))
}

// финальный просмотр всего журнала: последний шанс при таймауте.
// Файл может быть в сотни мегабайт, поэтому читаем построчно, а не в память.
fn scan_log(path: &Path) -> Option<(String, String, serde_json::Value)> {
    let file = std::fs::File::open(path).ok()?;
    let mut reader = std::io::BufReader::new(file);
    let mut line = Vec::new();
    let mut skipping = false;
    loop {
        line.clear();
        let count = reader.by_ref().take(MAX_PENDING as u64 + 1).read_until(b'\n', &mut line).ok()?;
        if count == 0 {
            return None;
        }
        if skipping {
            if line.last() == Some(&b'\n') {
                skipping = false;
            }
            continue;
        }
        if line.len() > MAX_PENDING {
            // строка больше лимита: остаток пропускаем до ближайшего '\n'
            skipping = line.last() != Some(&b'\n');
            continue;
        }
        if let Some(found) = std::str::from_utf8(&line).ok().and_then(subscription) {
            return Some(found);
        }
    }
}

// looks_like_subscription — похоже ли тело ответа на подписку: ссылки со
// схемами конфигов, JSON sing-box/Xray/массив, Clash YAML с proxies или
// клиентские ссылки happ:// / incy:// / v2raytun:// (обычным или base64-телом).
// HTML-страницы (вход, капча) и пустые/бинарные тела не считаются.
fn looks_like_subscription(body: &str, _content_type: &str) -> bool {
    let body = body.trim();
    if body.is_empty() || body.contains('\0') {
        return false;
    }
    if body.to_ascii_lowercase().contains("<html") {
        return false;
    }
    if looks_like_subscription_text(body) {
        return true;
    }
    // подписки часто приходят в base64 (обычный или URL-safe, без паддинга)
    if let Ok(decoded) = crate::vpnlinks::b64_decode(body) {
        let decoded = decoded.trim();
        if !decoded.is_empty()
            && !decoded.to_ascii_lowercase().contains("<html")
            && looks_like_subscription_text(decoded)
        {
            return true;
        }
    }
    false
}

// Текст похож на подписку в любом формате, который умеет импорт: ссылки,
// JSON (sing-box/Xray/массив), Clash YAML с секцией proxies.
fn looks_like_subscription_text(text: &str) -> bool {
    if has_subscription_scheme(text) || json_has_outbounds(text) {
        return true;
    }
    let trimmed = text.trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if !crate::subparse::proxies_from_json(trimmed).is_empty() {
            return true;
        }
    }
    if trimmed.starts_with("proxies:") || trimmed.contains("\nproxies:") {
        if !crate::subparse::proxies_from_clash(trimmed).is_empty() {
            return true;
        }
    }
    false
}

fn has_subscription_scheme(text: &str) -> bool {
    // Схему распознаём только в начале токена: contains("ss://")
    // ложно срабатывал на "class://" и "less://".
    const SCHEMES: [&str; 11] = [
        "vless://",
        "vmess://",
        "trojan://",
        "ss://",
        "hysteria2://",
        "hy2://",
        "tuic://",
        "wireguard://",
        // клиентские ссылки: импорт умеет их расшифровывать
        "happ://",
        "incy://",
        "v2raytun://",
    ];
    text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '<' | '>'))
        .any(|token| {
            let token = token.trim().to_ascii_lowercase();
            SCHEMES.iter().any(|scheme| token.starts_with(scheme))
        })
}

fn json_has_outbounds(text: &str) -> bool {
    let text = text.trim();
    if !text.starts_with('{') {
        return false;
    }
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(value) => value.get("outbounds").is_some(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    fn b64(text: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(text)
    }

    #[test]
    fn detects_base64_vless() {
        let body = b64("vless://uuid@example.com:443?type=ws#node");
        assert!(looks_like_subscription(&body, "text/plain"));
    }

    #[test]
    fn detects_url_safe_base64_without_padding() {
        let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("vless://a@b:1");
        assert!(looks_like_subscription(&body, "text/plain"));
    }

    #[test]
    fn detects_plain_trojan() {
        assert!(looks_like_subscription(
            "trojan://pass@example.com:443#x",
            "text/plain"
        ));
    }

    #[test]
    fn detects_json_outbounds() {
        assert!(looks_like_subscription(
            r#"{"outbounds":[{"type":"vless"}]}"#,
            "application/json"
        ));
    }

    #[test]
    fn rejects_html() {
        assert!(!looks_like_subscription(
            "<html><body>vless://x@y:1</body></html>",
            "text/html"
        ));
        // HTML по телу отсекается и без правильного content-type
        assert!(!looks_like_subscription("<html>вход</html>", "text/plain"));
    }

    #[test]
    fn rejects_empty() {
        assert!(!looks_like_subscription("", "text/plain"));
        assert!(!looks_like_subscription("   ", "text/plain"));
    }

    #[test]
    fn diagnostics_classify_tls_error_and_net_error() {
        let tls = serde_json::json!({"kind":"tls_error","host":"panel.example","error":"handshake failed"}).to_string();
        let (is_error, note) = diagnostic(&tls).unwrap();
        assert!(is_error);
        assert!(note.contains("panel.example"));
        let net = serde_json::json!({"kind":"net_error","url":"https://panel.example/sub?token=secret","error":"connection closed"}).to_string();
        let (is_error, note) = diagnostic(&net).unwrap();
        assert!(!is_error);
        assert!(note.contains("panel.example"));
        assert!(!note.contains("secret"));
        assert!(diagnostic(r#"{"url":"https://panel.example/sub","status":200,"body":"vless://x@a:1"}"#).is_none());
    }

    #[test]
    fn encrypted_happ_body_is_decrypted_before_recognition() {
        use aead::{Aead, KeyInit};
        let plain = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example:443#A";
        let key = crate::happbody::key_for_id("key02").unwrap();
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(key.as_slice()).unwrap();
        let mut out = cipher
            .encrypt(aead::generic_array::GenericArray::from_slice(b"kkkkkkkkkkkk"), plain.as_bytes())
            .unwrap();
        let tag = out.split_off(out.len() - 16);
        let line = serde_json::json!({
            "url": "https://panel.example/sub/abc?key=key02",
            "status": 200,
            "content_type": "text/plain; charset=utf-8",
            "headers": [["Encrypt-Tag", base64::engine::general_purpose::STANDARD.encode(tag)]],
            "body": base64::engine::general_purpose::STANDARD.encode(out),
        })
        .to_string();
        let entry = subscription_entry(&line).expect("зашифрованная подписка распознана");
        assert_eq!(entry.body, plain);
        // без Encrypt-Tag то же тело не считается подпиской
        let broken = line.replace("Encrypt-Tag", "X-Other");
        assert!(subscription_entry(&broken).is_none());
    }

    #[test]
    fn detects_hy2_and_client_links() {
        assert!(looks_like_subscription("hy2://pass@example.com:443#x", "text/plain"));
        assert!(looks_like_subscription(
            "happ://crypt5/AAAA",
            "text/plain"
        ));
    }

    #[test]
    fn detects_clash_yaml() {
        let clash = r#"proxies:
  - name: A
    type: vless
    server: a.example
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
"#;
        assert!(looks_like_subscription(clash, "text/yaml"));
        let encoded = base64::engine::general_purpose::STANDARD.encode(clash.as_bytes());
        assert!(looks_like_subscription(&encoded, "text/plain"));
    }

    #[test]
    fn detects_json_array_of_outbounds() {
        let body = r#"[{"type":"vless","server":"a.example","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811"}]"#;
        assert!(looks_like_subscription(body, "application/json"));
    }

    #[test]
    fn rejects_binary_and_plain_json() {
        assert!(!looks_like_subscription("\0\u{1}binary", "application/octet-stream"));
        assert!(!looks_like_subscription(r#"{"proxies":[]}"#, "application/json"));
    }

    #[test]
    fn scheme_must_start_a_token() {
        // "class://" и "less://" содержат "ss://", но это не shadowsocks
        assert!(!has_subscription_scheme("class://vendor.example/item"));
        assert!(!has_subscription_scheme("less://style.example/file.css"));
        assert!(has_subscription_scheme("ss://YWVzOnBhc3M@example.com:8388#node"));
        assert!(has_subscription_scheme("VLESS://uuid@example.com:443"));
        assert!(has_subscription_scheme("vmess://eyJ2IjoiMiJ9"));
    }

    #[test]
    fn non_2xx_response_is_not_a_subscription() {
        let line = serde_json::json!({
            "url": "https://panel.example/sub",
            "status": 500,
            "content_type": "text/plain",
            "headers": [],
            "body": "vless://uuid@example.com:443",
        })
        .to_string();
        assert!(subscription(&line).is_none());
        let ok = line.replace("\"status\":500", "\"status\":200");
        assert!(subscription(&ok).is_some());
    }

    #[test]
    fn parses_peer_from_jsonl() {
        let line = serde_json::json!({
            "method": "GET",
            "url": "https://panel.example/sub",
            "peer": "127.0.0.1:54321",
            "status": 200,
            "content_type": "text/plain",
            "headers": [],
            "body": "vless://uuid@example.com:443",
        })
        .to_string();
        let entry = parse_entry(&line).unwrap();
        assert_eq!(entry.peer.as_deref(), Some("127.0.0.1:54321"));
        assert_eq!(peer_port("127.0.0.1:54321"), Some(54321));
        // IPv6-адрес: порт берём после последнего ':'
        assert_eq!(peer_port("[::1]:8080"), Some(8080));
        assert_eq!(peer_port("без порта"), None);
    }

    #[test]
    fn dedup_key_uses_url_and_first_200_chars() {
        let tail_a = format!("{}TAIL-A", "x".repeat(200));
        let tail_b = format!("{}TAIL-B", "x".repeat(200));
        // хвост после 200-го символа на ключ не влияет
        assert_eq!(row_key("https://p/sub", &tail_a), row_key("https://p/sub", &tail_b));
        // другой URL или другое начало тела — другая строка
        assert_ne!(row_key("https://p/sub", &tail_a), row_key("https://p/other", &tail_a));
        assert_ne!(row_key("https://p/sub", "short-a"), row_key("https://p/sub", "short-b"));
        // счёт идёт по символам, а не байтам: кириллица не рвётся посередине
        let cyrillic: String = "я".repeat(300);
        assert_eq!(row_key("u", &cyrillic).chars().skip(2).count(), 200);
    }

    #[test]
    fn describe_body_counts_servers_and_protocols() {
        let body = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example:443#A\n\
                    trojan://pass@b.example:8443#B\n\
                    vless://b831381d-6324-4d53-ad4f-8cda48b30812@c.example:443#C\n";
        let (configs, protocols, servers) = describe_body(body);
        assert_eq!(configs, 3);
        assert_eq!(protocols.get("vless"), Some(&2));
        assert_eq!(protocols.get("trojan"), Some(&1));
        assert_eq!(servers.len(), 3);
        assert_eq!(servers[0].index, 0);
        assert_eq!(servers[0].host, "a.example");
        assert_eq!(servers[0].port, 443);
        assert_eq!(servers[2].name, "C");
    }

    #[test]
    fn select_indices_keeps_only_requested_servers() {
        let body = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example:443#A\n\
                    trojan://pass@b.example:8443#B\n\
                    vless://b831381d-6324-4d53-ad4f-8cda48b30812@c.example:443#C";
        let tools = std::env::temp_dir();
        let parsed = crate::subparse::parse_subscription_body(&tools, body);
        assert_eq!(parsed.len(), 3);
        // порядок результата — порядок серверов в подписке, не список индексов
        let picked = select_indices(parsed, &[2, 0]).unwrap();
        assert_eq!(picked.len(), 2);
        assert_eq!(picked[0].name, "A");
        assert_eq!(picked[1].name, "C");
        // неизвестный index и пустой выбор — понятные ошибки
        assert!(select_indices(vec![], &[0]).is_err());
        let parsed = crate::subparse::parse_subscription_body(&tools, body);
        assert!(select_indices(parsed, &[9]).is_err());
        let parsed = crate::subparse::parse_subscription_body(&tools, body);
        assert!(select_indices(parsed, &[]).is_err());
    }

    #[test]
    fn state_json_has_contract_fields() {
        let s = Session {
            running: true,
            started_at: Some(Instant::now()),
            seconds: 60,
            rows: vec![CaptureRow {
                id: "1".into(),
                at: 1700000000,
                url: "https://panel.example/sub".into(),
                host: "panel.example".into(),
                source: "Happ".into(),
                title: "Моя подписка".into(),
                info: serde_json::json!({ "title": "Моя подписка" }),
                configs: 1,
                protocols: BTreeMap::from([("vless".to_string(), 1)]),
                servers: vec![ServerRow {
                    index: 0,
                    proto: "vless".into(),
                    host: "a.example".into(),
                    port: 443,
                    name: "A".into(),
                }],
                body: "vless://x@a.example:443".into(),
                imported: false,
                importing: false,
                key: "k".into(),
            }],
            error: String::new(),
            note: String::new(),
            next_id: 2,
            cancel: false,
        };
        let state = s.state_json();
        assert_eq!(state["running"], true);
        assert!(state["remaining"].as_u64().unwrap() <= 60);
        assert_eq!(state["error"], "");
        assert_eq!(state["note"], "");
        assert_eq!(state["rows"][0]["id"], "1");
        assert_eq!(state["rows"][0]["source"], "Happ");
        assert_eq!(state["rows"][0]["imported"], false);
        assert_eq!(state["rows"][0]["protocols"]["vless"], serde_json::json!(1));
        assert_eq!(state["rows"][0]["servers"][0]["index"], serde_json::json!(0));
        // служебный ключ дедупликации наружу не отдаётся
        assert!(state["rows"][0].get("key").is_none());
    }

    #[test]
    fn jsonl_tail_keeps_unprocessed_lines_and_skips_giant() {
        let path = std::env::temp_dir().join(format!("sentor-happ-tail-test-{}.jsonl", std::process::id()));
        let mut file = std::fs::File::create(&path).unwrap();
        use std::io::Write;
        for index in 0..(TAIL_BATCH + 5) {
            writeln!(file, "line-{}", index).unwrap();
        }
        file.sync_all().unwrap();
        let mut tail = JsonlTail::open(&path).unwrap();
        let first = tail.poll();
        assert_eq!(first.len(), TAIL_BATCH);
        let second = tail.poll();
        assert_eq!(second.len(), 5);
        assert_eq!(second[4], format!("line-{}", TAIL_BATCH + 4));
        // строка без '\n' больше лимита выбрасывается, следующая целая сохраняется
        file.write_all(&vec![b'x'; MAX_PENDING + 10]).unwrap();
        file.write_all(b"\nnext\n").unwrap();
        file.sync_all().unwrap();
        assert_eq!(tail.poll(), vec!["next".to_string()]);
        assert!(tail.poll().is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn port_owner_finds_our_own_listener() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(port_owner(port), Some(std::process::id()), "слушающий сокет на порту принадлежит нашему процессу");
    }

    #[test]
    fn port_owner6_finds_our_own_listener() {
        // IPv6 может быть отключён в системе — тогда проверять нечего
        let Ok(listener) = std::net::TcpListener::bind(("::1", 0)) else { return };
        let port = listener.local_addr().unwrap().port();
        assert_eq!(port_owner6(port), Some(std::process::id()), "IPv6-слушатель тоже принадлежит нашему процессу");
    }

    #[test]
    fn tcp_owner_map_knows_our_listener() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let map = tcp_owner_map(0);
        assert_eq!(map.get(&port), Some(&std::process::id()));
    }

    #[test]
    fn process_name_of_self_is_known() {
        let name = process_exe_name(std::process::id());
        assert!(!name.is_empty());
        assert!(!name.to_ascii_lowercase().ends_with(".exe"), "расширение отбрасывается");
    }
}
