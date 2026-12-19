// DNS-защита «всегда»: локальный резолвер в отдельном процессе
// `sentor.exe --adsdns <toolsDir>` слушает 127.0.0.1/[::1]:53. Сам движок —
// dnsengine: профили Sentor DNS, списки категорий, «Блокировать всегда»,
// шифрованные апстримы с резервами. Здесь — только обвязка: DNS адаптеров
// переключается на 127.0.0.1 (netsh) с бэкапом в ads_dns_backup.json.
// Защита от «интернет отвалится»:
// 1) включение — только после успешного тестового запроса к резолверу;
// 2) restore трогает только адаптеры, где DNS всё ещё НАШ (127.0.0.1/::1);
// 3) страж (--proxy-guard <pid> <tools> dns) возвращает исходные DNS при
//    смерти резолвера; 4) тумблер OFF восстанавливает DNS немедленно;
// 5) цепочка апстримов резолвера заканчивается исходными DNS адаптеров из
//    бэкапа: прямой UDP 53 наружу операторы часто перекрывают.
use std::net::UdpSocket;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::logging::log_add;
use crate::paths;

const PORT: u16 = 53;
const STATE_TTL_SECS: u64 = 6; // heartbeat старше этого = резолвер мёртв
const PROBE_STEP: Duration = Duration::from_secs(3);
const PROBE_TRIES: usize = 5;

// ---------- state / heartbeat ----------

#[derive(Serialize, Deserialize, Clone, Default)]
pub(crate) struct DnsState {
    pid: u32,
    at: u64,
    // канал управления резолвером (вкладка Sentor DNS); у резолверов версий до
    // его появления эти поля пусты
    #[serde(default)]
    port: u16,
    #[serde(default)]
    token: String,
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn read_state(tools: &Path) -> Option<DnsState> {
    let data = std::fs::read(paths::adsdns_state_file(tools)).ok()?;
    serde_json::from_slice(&data).ok()
}

pub fn adsdns_running(tools: &Path) -> bool {
    match read_state(tools) {
        Some(s) => now_unix().saturating_sub(s.at) <= STATE_TTL_SECS,
        None => false,
    }
}

// heartbeat пишет сам резолвер (dnsengine::run) каждые 2 с
pub(crate) fn write_heartbeat(tools: &Path, port: u16, token: &str) {
    let st = DnsState { pid: std::process::id(), at: now_unix(), port, token: token.to_string() };
    let _ = crate::store::atomic_write_json(&paths::adsdns_state_file(tools), &st);
}

// Порт и токен канала управления живого резолвера текущей версии
pub(crate) fn control_endpoint(tools: &Path) -> Option<(u16, String)> {
    let s = read_state(tools)?;
    let fresh = now_unix().saturating_sub(s.at) <= STATE_TTL_SECS;
    (fresh && s.port > 0 && !s.token.is_empty()).then(|| (s.port, s.token.clone()))
}

// причина, по которой резолвер не смог стартовать (dnsengine::run пишет её
// перед выходом — из мёртвого процесса её иначе не узнать)
pub(crate) fn startup_error(tools: &Path) -> Option<String> {
    std::fs::read_to_string(paths::adsdns_last_error_file(tools))
        .ok()?
        .lines()
        .last()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
}

// Последнее сообщение включения/выключения защиты, если оно о сбое. Тумблеры
// поднимают резолвер в фоне и отвечают сразу: вкладке Sentor DNS нужно знать,
// что попытка кончилась неудачей, — иначе она вечно пишет «запускается»
static START_RESULT: Mutex<Option<String>> = Mutex::new(None);

fn note_start_result(message: &str) {
    let failed = message.starts_with("❌") || message.starts_with("⚠️");
    *START_RESULT.lock().unwrap_or_else(|e| e.into_inner()) = failed.then(|| message.to_string());
}

pub(crate) fn last_start_error() -> Option<String> {
    START_RESULT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

// тело sentor.exe --adsdns <toolsDir>
pub fn run_dns_process(tools_dir: &str) {
    crate::dnsengine::run(Path::new(tools_dir).to_path_buf());
}

// тестовый запрос к резолверу: он реально отвечает, прежде чем мы посмеем
// переключать DNS адаптеров. Первый обмен может занять несколько секунд
// (холодное TLS-рукопожатие DoH/DoT, перебор резервных серверов), поэтому
// запрос повторяется, пока не истечёт общий бюджет.
fn dns_probe() -> bool {
    // помеченный запрос (SELF_TEST_ID / SELF_TEST_NAME): резолвер узнаёт его
    // и не показывает в журнале среди запросов системы
    let req = crate::dnsupstream::build_query(crate::dnsengine::SELF_TEST_ID, crate::dnsengine::SELF_TEST_NAME, 1);
    let sock = match UdpSocket::bind(("127.0.0.1", 0)) {
        Ok(s) => s,
        Err(_) => return false,
    };
    if sock.set_read_timeout(Some(PROBE_STEP)).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    for _ in 0..PROBE_TRIES {
        if sock.send_to(&req, ("127.0.0.1", PORT)).is_err() {
            return false;
        }
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            if crate::dnsupstream::query_id(&buf[..n]) == Some(crate::dnsengine::SELF_TEST_ID) {
                return true;
            }
        }
    }
    false
}

// последние события резолвера одной строкой — почему тестовый запрос не прошёл
fn failure_reason(tools: &Path) -> String {
    let events = crate::dns::recent_events(tools);
    let tail: Vec<String> = events
        .iter()
        .rev()
        .take(2)
        .rev()
        // событие начинается со времени «ЧЧ:ММ:СС текст»
        .map(|event| event.split_once(' ').map(|(_, text)| text).unwrap_or(event).to_string())
        .collect();
    if tail.is_empty() {
        String::new()
    } else {
        format!(" ({})", tail.join(" · "))
    }
}

// ---------- адаптеры / netsh ----------

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
struct AdapterDns {
    name: String,
    dns: Vec<String>,
    // DNS получался автоматически (DHCP/RA), а не был задан вручную: так его и
    // вернуть. В бэкапах прежних версий полей нет — там всё статическое
    #[serde(default)]
    dhcp: bool,
    #[serde(default)]
    dhcp6: bool,
    // туннель VPN: у него свой DNS, не переключаем (в бэкап не пишется)
    #[serde(skip)]
    tunnel: bool,
}

// Туннель — не по типу 131: wintun-адаптеры Sentor приходят обычным Ethernet.
// Поэтому смотрим и описание: свои туннели («Sentor», «Sentor Tunnel»,
// «CSQTT Tunnel» — как в cqstt_session::cleanup_routing), WireGuard, WARP, TAP
fn is_tunnel(kind: u32, description: &str) -> bool {
    kind == 131 || description == "Sentor" || ["Tunnel", "TAP-", "WARP"].iter().any(|mark| description.contains(mark))
}

// wide-строка из IP_ADAPTER_ADDRESSES_LH (UTF-16 с завершающим нулём)
unsafe fn wide_text(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

// only_up — только подключённые адаптеры: на них переключаем DNS. Для
// восстановления нужны все, включая отключённые: наш DNS на выдернутом
// USB-модеме должен вернуться на свой, иначе после включения модем останется
// без имён (резолвера-то нет)
fn list_adapters(only_up: bool) -> Vec<AdapterDns> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH};
    let mut out = Vec::new();
    unsafe {
        let mut size: u32 = 0;
        let _ = GetAdaptersAddresses(0, 0, std::ptr::null_mut(), std::ptr::null_mut(), &mut size);
        if size == 0 {
            return out;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = GetAdaptersAddresses(
            0,
            0,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        );
        if rc != 0 {
            return out;
        }
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let a = &*cur;
            // loopback (24) не трогаем; туннели только помечаем: их DNS не
            // переключаем, но вернуть им свой, если где-то остался наш, нужно
            if (!only_up || a.OperStatus == 1) && a.IfType != 24 {
                let name = wide_text(a.FriendlyName);
                if !name.is_empty() {
                    let mut dns = Vec::new();
                    let mut d = a.FirstDnsServerAddress;
                    while !d.is_null() {
                        let da = &*d;
                        let sa = da.Address.lpSockaddr;
                        if !sa.is_null() && da.Address.iSockaddrLength >= 16 {
                            let family = *(sa as *const u16);
                            if family == 2 {
                                // AF_INET: IPv4 по смещению 4
                                let ip = std::slice::from_raw_parts((sa as *const u8).add(4), 4);
                                dns.push(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]));
                            } else if family == 23 {
                                // AF_INET6: IPv6 по смещению 8 (16 байт)
                                let ip = std::slice::from_raw_parts((sa as *const u8).add(8), 16);
                                let seg: Vec<String> =
                                    (0..8).map(|k| format!("{:x}", ((ip[k * 2] as u16) << 8) | ip[k * 2 + 1] as u16)).collect();
                                dns.push(seg.join(":"));
                            }
                        }
                        d = da.Next;
                    }
                    let guid = if a.AdapterName.is_null() {
                        String::new()
                    } else {
                        std::ffi::CStr::from_ptr(a.AdapterName.cast()).to_string_lossy().into_owned()
                    };
                    out.push(AdapterDns {
                        name,
                        dns,
                        tunnel: is_tunnel(a.IfType, &wide_text(a.Description)),
                        dhcp: static_dns(&guid, false).is_empty(),
                        dhcp6: static_dns(&guid, true).is_empty(),
                    });
                }
            }
            cur = a.Next;
        }
    }
    out
}

// DNS адаптера смотрит только на наш резолвер
fn ours(dns: &[String]) -> bool {
    !dns.is_empty() && dns.iter().all(|d| d == "127.0.0.1" || d == "::1")
}

// адаптеры, через которые Windows может резолвить мимо нас: не туннель (у
// VPN свой DNS), с настроенными DNS (адаптер без DNS — виртуальный
// коммутатор, WSL — не в счёт: в пустой список запросы не уходят) и не наш
fn foreign(adapters: &[AdapterDns]) -> Vec<&AdapterDns> {
    adapters.iter().filter(|a| !a.tunnel && !a.dns.is_empty() && !ours(&a.dns)).collect()
}

fn describe(a: &AdapterDns) -> String {
    format!("«{}» — {}", a.name, a.dns.join(", "))
}

// подключённые адаптеры, всё ещё смотрящие на чужие DNS: текст для сообщения
pub fn foreign_dns() -> Option<String> {
    let adapters = list_adapters(true);
    let left = foreign(&adapters);
    (!left.is_empty()).then(|| left.iter().map(|a| describe(a)).collect::<Vec<_>>().join("; "))
}

// netsh: команды DNS живут в контексте interface. Без него («netsh ip set
// dns …») netsh отвечает «Команда не найдена» — так DNS и не переключался,
// пока результат команд не проверялся
fn dns_args(v6: bool, args: &[&str]) -> Vec<String> {
    let mut full = vec!["interface".to_string(), if v6 { "ipv6" } else { "ipv4" }.to_string()];
    full.extend(args.iter().map(|s| s.to_string()));
    full
}

// имя адаптера — одним аргументом (name=Ethernet 2): std::process::Command
// закавычит его целиком, и netsh его поймёт. Кавычки внутри аргумента
// (name="Ethernet 2") Command экранирует обратными слэшами — netsh такого не
// разбирает, печатает «Недопустимый синтаксис» и выходит с кодом 0, т.е.
// выглядит успешным
fn adapter_arg(name: &str) -> String {
    format!("name={}", name)
}

// validate=no: резолвер только что проверен тестовым запросом, а сама
// команда — перечитыванием адаптеров. Иначе netsh шлёт запрос новому серверу
// сам (лишняя строка в журнале) и при его неудаче настройку откатывает
fn set_static_args(name: &str, ip: &str, v6: bool) -> Vec<String> {
    dns_args(v6, &["set", "dns", &adapter_arg(name), "source=static", &format!("address={}", ip), "register=primary", "validate=no"])
}

fn add_dns_args(name: &str, ip: &str, v6: bool) -> Vec<String> {
    dns_args(v6, &["add", "dns", &adapter_arg(name), &format!("address={}", ip), "index=2", "validate=no"])
}

fn dhcp_args(name: &str, v6: bool) -> Vec<String> {
    dns_args(v6, &["set", "dns", &adapter_arg(name), "source=dhcp"])
}

// итог команды netsh: об успехе set/add netsh молчит. Код возврата здесь мало
// что значит — на «Недопустимый синтаксис» netsh выходит с нулём, напечатав
// объяснение и справку. Ошибка по коду — последняя непустая строка (выше
// бывает заголовок), успех с текстом — первая: само объяснение
fn netsh_result(text: &str, code: Option<i32>) -> Result<(), String> {
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    match code {
        Some(0) | None => lines.next().map_or(Ok(()), |line| Err(line.to_string())),
        code => Err(lines.last().map_or_else(|| format!("код возврата {}", code.unwrap_or(0)), |line| line.to_string())),
    }
}

// netsh без окна (таймаут как у run_hidden); команды set/add при успехе молчат
fn run_netsh(args: &[String]) -> Result<(), String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (bytes, code) = crate::tools::run_hidden_code("netsh", &args)?;
    netsh_result(&from_oem(&bytes), code)
}

// вывод netsh — в OEM-кодировке (cp866): заглавные А–Я, строчные а–п и р–я
// занимают непрерывные диапазоны; псевдографика и прочее выше ASCII заменяются
fn from_oem(bytes: &[u8]) -> String {
    fn letter(b: u8, base: u8, start: u32) -> char {
        char::from_u32(start + u32::from(b - base)).unwrap_or('?')
    }
    bytes
        .iter()
        .map(|&b| match b {
            0x80..=0x9F => letter(b, 0x80, 0x0410),
            0xA0..=0xAF => letter(b, 0xA0, 0x0430),
            0xE0..=0xEF => letter(b, 0xE0, 0x0440),
            0xF0 => 'Ё',
            0xF1 => 'ё',
            0x7F..=0xFF => '?',
            _ => char::from_u32(u32::from(b)).unwrap_or('?'),
        })
        .collect()
}

// статические DNS адаптера из реестра: вручную заданные серверы лежат в
// NameServer, полученные от DHCP — в DhcpNameServer. Пусто — DNS автоматический
fn static_dns(guid: &str, v6: bool) -> String {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE,
    };
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let service = if v6 { "Tcpip6" } else { "Tcpip" };
    let subkey = format!("SYSTEM\\CurrentControlSet\\Services\\{}\\Parameters\\Interfaces\\{{{}}}", service, guid);
    let mut text = String::new();
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(&subkey).as_ptr(), 0, KEY_QUERY_VALUE, &mut key) == 0 {
            let mut buf = [0u16; 512];
            let mut size = std::mem::size_of_val(&buf) as u32;
            let mut kind = 0;
            if RegQueryValueExW(key, wide("NameServer").as_ptr(), std::ptr::null_mut(), &mut kind, buf.as_mut_ptr().cast(), &mut size) == 0 {
                let len = (size as usize / 2).saturating_sub(1).min(buf.len());
                text = String::from_utf16_lossy(&buf[..len]);
            }
            RegCloseKey(key);
        }
    }
    text.trim().to_string()
}

// бэкап исходных DNS: при первом переключении — все адаптеры, позже — только
// появившиеся (защита работала, а адаптер поднялся): иначе восстановление
// вернёт новый адаптер в DHCP вместо серверов пользователя. Адаптеры без DNS
// и с нашим DNS в бэкап не попадают — восстановить наш значило бы оставить
// всё как есть
fn backup_dns(tools: &Path, adapters: &[AdapterDns]) -> Result<(), String> {
    let path = paths::adsdns_backup_file(tools);
    let mut backup: Vec<AdapterDns> =
        std::fs::read(&path).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_default();
    let mut added = false;
    for a in foreign(adapters) {
        if !backup.iter().any(|b| b.name == a.name) {
            backup.push(a.clone());
            added = true;
        }
    }
    if added {
        crate::store::atomic_write_json(&path, &backup).map_err(|e| format!("бэкап DNS не записан: {} — переключение отменено", e))?;
    }
    Ok(())
}

fn set_adapter_dns(tools: &Path) -> Result<(), String> {
    let adapters = list_adapters(true);
    if adapters.is_empty() {
        return Err("активные сетевые адаптеры не найдены".into());
    }
    backup_dns(tools, &adapters)?;
    let mut changed = 0;
    // что ответил netsh: итог решает перечитывание, но объяснить сбой может
    // только его ответ — «DNS остался прежним» об этом ничего не говорит
    let mut notes: Vec<String> = Vec::new();
    for a in foreign(&adapters) {
        // отказ одного семейства или адаптера не прерывает: остальные могут переключиться
        for (family, args) in [("IPv4", set_static_args(&a.name, "127.0.0.1", false)), ("IPv6", set_static_args(&a.name, "::1", true))] {
            if let Err(e) = run_netsh(&args) {
                log_add("adsdns", &format!("netsh {} {}: {}", a.name, family, e));
                notes.push(format!("{} {}: {}", a.name, family, e));
            }
        }
        changed += 1;
    }
    // настройки перечитываются: netsh мог отказаться (нет прав) или не успеть
    let mut left = foreign_dns();
    for _ in 0..8 {
        if left.is_none() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
        left = foreign_dns();
    }
    if let Some(left) = left {
        let text = if notes.is_empty() { left } else { format!("{} (netsh: {})", left, notes.join("; ")) };
        log_add("adsdns", &format!("DNS адаптеров не переключён: {}", text));
        return Err(format!("DNS адаптеров не переключён: {}", text));
    }
    log_add("adsdns", &format!("DNS адаптеров переключён на 127.0.0.1 (адаптеров: {})", changed));
    if changed > 0 {
        // кэш Windows сбрасывается: ответы, полученные без фильтров, дальше не используются
        let _ = crate::tools::run_hidden("ipconfig", &["/flushdns"]);
    }
    Ok(())
}

// команды восстановления одного адаптера: автоматически полученный DNS
// возвращается на автоматический (адрес из DHCP мог устареть — смена сети,
// телефона), заданный вручную — вписывается обратно
fn restore_commands(name: &str, entry: Option<&AdapterDns>) -> Vec<Vec<String>> {
    let Some(entry) = entry else {
        // адаптера не было в бэкапе = мы его DNS не меняли — на всякий случай возвращаем DHCP
        return vec![dhcp_args(name, false), dhcp_args(name, true)];
    };
    let mut out = Vec::new();
    for (v6, automatic) in [(false, entry.dhcp), (true, entry.dhcp6)] {
        let servers: Vec<&String> = entry.dns.iter().filter(|d| d.contains(':') == v6).collect();
        match servers.first() {
            Some(ip) if !automatic => {
                out.push(set_static_args(name, ip, v6));
                for d in &servers[1..] {
                    out.push(add_dns_args(name, d, v6));
                }
            }
            _ => out.push(dhcp_args(name, v6)),
        }
    }
    out
}

// восстановление исходных DNS. Идемпотентно и безопасно: трогает только
// адаптеры, где DNS всё ещё НАШ (127.0.0.1/::1); чужие настройки не читает.
// Смотрим и отключённые адаптеры: наш DNS мог остаться на выдернутом модеме
pub fn restore_dns(tools: &Path) {
    let backup_path = paths::adsdns_backup_file(tools);
    let backup: Vec<AdapterDns> = std::fs::read(&backup_path)
        .ok()
        .and_then(|d| serde_json::from_slice(&d).ok())
        .unwrap_or_default();
    let mut restored = 0;
    for a in list_adapters(false).into_iter().filter(|a| ours(&a.dns)) {
        for args in restore_commands(&a.name, backup.iter().find(|b| b.name == a.name)) {
            if let Err(e) = run_netsh(&args) {
                log_add("adsdns", &format!("исходный DNS адаптера «{}» не возвращён: {}", a.name, e));
            }
        }
        restored += 1;
    }
    if restored > 0 {
        log_add("adsdns", &format!("исходные DNS адаптеров восстановлены: {}", restored));
    }
    let left: Vec<String> = list_adapters(false).into_iter().filter(|a| ours(&a.dns)).map(|a| a.name).collect();
    if left.is_empty() {
        let _ = std::fs::remove_file(&backup_path);
    } else {
        // бэкап остаётся: исходные серверы ещё пригодятся, чтобы вернуть их при следующей попытке
        log_add("adsdns", &format!("⚠️ DNS адаптеров не восстановлен: {}", left.join(", ")));
    }
    let _ = crate::tools::run_hidden("ipconfig", &["/flushdns"]);
}

// ---------- включение/выключение ----------

pub fn adsdns_start(tools: &Path) -> String {
    // маркер действия: пока резолвер поднимается и DNS переключается, вкладка
    // Sentor DNS пишет «запускается», а не «не запущена»
    crate::dns::power_action_started();
    let message = start_resolver(tools);
    note_start_result(&message);
    crate::dns::power_action_finished();
    message
}

fn start_resolver(tools: &Path) -> String {
    if adsdns_running(tools) {
        // уже работает (пережил закрытие окна) — вернуть DNS адаптеров, если слетели
        if let Err(e) = set_adapter_dns(tools) {
            return format!("⚠️ DNS-защита работает, но DNS не переключён: {}", e);
        }
        return "✅ DNS-защита уже работает".into();
    }
    let _ = std::fs::remove_file(paths::adsdns_state_file(tools));
    let Ok(exe) = std::env::current_exe() else {
        return "❌ Не нашёл путь исполняемого файла".into();
    };
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(["--adsdns", &tools.display().to_string()]);
    use std::os::windows::process::CommandExt;
    // DETACHED: переживает закрытие окна приложения — защита «всегда»
    cmd.creation_flags(0x00000008);
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return format!("❌ Не смог запустить DNS-резолвер: {}", e),
    };
    let pid = child.id();
    // ждём живого heartbeat: резолвер пишет его сразу после открытия портов,
    // списки категорий грузятся уже в фоне
    let mut alive = false;
    for _ in 0..24 {
        if let Some(s) = read_state(tools) {
            if s.pid == pid && now_unix().saturating_sub(s.at) <= STATE_TTL_SECS {
                alive = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    if !alive {
        let _ = std::fs::remove_file(paths::adsdns_state_file(tools));
        let why = startup_error(tools).map(|e| format!(" — {}", e)).unwrap_or_default();
        return format!("❌ DNS-резолвер не запустился{}. Смотри панель «Логи» (компонент adsdns)", why);
    }
    // тестовый запрос ДО переключения DNS: не сможем резолвить — не переключаем
    if !dns_probe() {
        let why = failure_reason(tools);
        kill_blocker_quiet(pid);
        let _ = std::fs::remove_file(paths::adsdns_state_file(tools));
        return format!("❌ Тестовый запрос к DNS-резолверу не прошёл{} — DNS адаптеров НЕ переключены", why);
    }
    if let Err(e) = set_adapter_dns(tools) {
        // часть адаптеров могла переключиться: им возвращается их DNS, пока
        // резолвер ещё поднят, — иначе они остались бы смотреть на пустой порт
        restore_dns(tools);
        kill_blocker_quiet(pid);
        let _ = std::fs::remove_file(paths::adsdns_state_file(tools));
        return format!("❌ DNS адаптеров НЕ переключены: {}", e);
    }
    // страж: смерть резолвера (краш/taskkill) → восстановление DNS
    spawn_dns_guard(tools, pid);
    log_add("adsdns", "DNS-защита включена во всей системе (в т.ч. без VPN)");
    "✅ DNS-защита включена во всей системе — даже без VPN (локальный резолвер)".into()
}

fn kill_blocker_quiet(pid: u32) {
    // Проверяем имя образа перед taskkill /PID: heartbeat-файл мог остаться от
    // умершего резолвера, а его PID переиспользован ОС — вслепую мы убили
    // бы посторонний процесс.
    if crate::tools::pid_image_is_self(pid) {
        let _ = crate::tools::run_hidden("taskkill", &["/PID", &pid.to_string(), "/F"]);
    } else {
        log_add("adsdns", &format!("PID {} больше не наш резолвер — taskkill отменён", pid));
    }
    std::thread::sleep(Duration::from_millis(400));
}

fn spawn_dns_guard(tools: &Path, dns_pid: u32) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["--proxy-guard", &dns_pid.to_string(), &tools.display().to_string(), "dns"]);
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    let _ = cmd.spawn();
}

pub fn adsdns_stop(tools: &Path) -> String {
    crate::dns::power_action_started();
    let message = stop_resolver(tools);
    note_start_result(&message);
    crate::dns::power_action_finished();
    message
}

fn stop_resolver(tools: &Path) -> String {
    if !adsdns_running(tools) {
        // хвост прошлого падения: backup есть, DNS могли остаться нашими
        restore_dns(tools);
        let _ = std::fs::remove_file(paths::adsdns_state_file(tools));
        return "DNS-защита и так не запущена".into();
    }
    let pid = read_state(tools).map(|s| s.pid).unwrap_or(0);
    if pid > 0 {
        kill_blocker_quiet(pid);
    }
    let _ = std::fs::remove_file(paths::adsdns_state_file(tools));
    restore_dns(tools);
    log_add("adsdns", "остановлено");
    "✅ DNS-защита выключена, DNS адаптеров восстановлены".into()
}

// при старте приложения: тумблер ON → поднять резолвер (если умер) и
// вернуть наши DNS; тумблер OFF → убрать хвосты прошлого падения
// Осиротевшие NRPT-правила: убитый тасккилом WARP/туннель мог оставить
// catch-all правило "." с ПУСТЫМ списком серверов — тогда системный
// резолвер отправляет ВСЕ домены в пустоту (google из кэша работает,
// всё остальное — «хост неизвестен»). Такое правило по определению
// битое — чистим на старте приложения.
pub fn cleanup_orphan_nrpt() {
    let ps = "Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Namespace -eq '.' -and (-not $_.DnsServers -or $_.DnsServers.Count -eq 0) } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue }";
    if let Ok(out) = crate::tools::run_hidden("powershell", &["-NoProfile", "-Command", ps]) {
        let t = out.trim();
        if !t.is_empty() {
            log_add("adsdns", &format!("NRPT-чистка: {}", t));
        }
    }
}

pub fn ensure_on_startup(tools: &Path) {
    cleanup_orphan_nrpt();
    let on = crate::store::load_vpn_settings(tools)
        .normalize()
        .ads_block
        .unwrap_or(false);
    if on {
        if adsdns_running(tools) && control_endpoint(tools).is_none() {
            // пережил закрытие окна резолвер прошлой версии — без канала
            // управления вкладке DNS не с чем работать: заменяем на текущий
            log_add("adsdns", "работает резолвер прошлой версии — перезапускаю");
            log_add("adsdns", &adsdns_stop(tools));
        }
        if adsdns_running(tools) {
            // резолвер пережил закрытие окна — вернуть DNS, если слетели
            if let Err(e) = set_adapter_dns(tools) {
                log_add("adsdns", &format!("DNS не переключён: {}", e));
            }
            return;
        }
        log_add("adsdns", "DNS-защита включена — поднимаю DNS-резолвер");
        let msg = adsdns_start(tools);
        log_add("adsdns", &msg);
    } else if paths::adsdns_backup_file(tools).exists() {
        log_add("adsdns", "хвост прошлого падения: тумблер OFF, а DNS наши — восстанавливаю");
        restore_dns(tools);
        let _ = std::fs::remove_file(paths::adsdns_state_file(tools));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(name: &str, dns: &[&str], automatic: bool) -> AdapterDns {
        AdapterDns { name: name.into(), dns: dns.iter().map(|s| s.to_string()).collect(), dhcp: automatic, dhcp6: automatic, tunnel: false }
    }

    #[test]
    fn tunnels_keep_their_own_dns() {
        // wintun-адаптеры Sentor приходят обычным Ethernet — тип 131 их не выдаёт
        assert!(is_tunnel(6, "CSQTT Tunnel") && is_tunnel(6, "Sentor Tunnel") && is_tunnel(6, "Sentor"));
        assert!(is_tunnel(131, "Что угодно") && is_tunnel(6, "WireGuard Tunnel") && is_tunnel(6, "Cloudflare WARP Tunnel"));
        assert!(is_tunnel(6, "TAP-Windows Adapter V9"));
        assert!(!is_tunnel(6, "Realtek PCIe GBE Family Controller") && !is_tunnel(71, "Intel(R) Wi-Fi 6 AX201 160MHz"));
        // туннель не переключается, не попадает в бэкап и не считается пропуском мимо резолвера
        let tunnel = AdapterDns { tunnel: true, ..adapter("csqtt", &["10.70.0.1"], false) };
        assert!(foreign(&[tunnel.clone()]).is_empty());
        let dir = std::env::temp_dir().join(format!("sentor-adsdns-tunnel-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        backup_dns(&dir, &[tunnel]).unwrap();
        assert!(!paths::adsdns_backup_file(&dir).exists(), "туннель в бэкап не попадает");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn netsh_commands_stay_in_the_interface_context() {
        // «netsh ip set dns …» netsh не находит — так DNS адаптеров и не переключался.
        // Имя адаптера — одним аргументом (name=Ethernet 2): кавычки внутри аргумента
        // Command экранирует «\»», netsh такой синтаксис не разбирает и при set/add
        // выходит с кодом 0, напечатав «Недопустимый синтаксис»
        assert_eq!(adapter_arg("Ethernet 2"), "name=Ethernet 2");
        assert_eq!(set_static_args("Ethernet 3", "127.0.0.1", false), ["interface", "ipv4", "set", "dns", "name=Ethernet 3", "source=static", "address=127.0.0.1", "register=primary", "validate=no"]);
        assert_eq!(set_static_args("Ethernet 3", "::1", true), ["interface", "ipv6", "set", "dns", "name=Ethernet 3", "source=static", "address=::1", "register=primary", "validate=no"]);
        assert_eq!(add_dns_args("Wi-Fi", "8.8.4.4", false), ["interface", "ipv4", "add", "dns", "name=Wi-Fi", "address=8.8.4.4", "index=2", "validate=no"]);
        assert_eq!(dhcp_args("Wi-Fi", true), ["interface", "ipv6", "set", "dns", "name=Wi-Fi", "source=dhcp"]);
    }

    #[test]
    fn netsh_takes_silence_for_success_and_text_for_failure() {
        // set/add при успехе ничего не печатают: молчание с кодом 0 — успех, любой
        // текст — отказ. По одному коду отличить нельзя: на «Недопустимый синтаксис»
        // netsh выходит с нулём; на правах без админа отвечает текстом с кодом 1
        assert!(netsh_result("", Some(0)).is_ok());
        assert!(netsh_result("  \n\t\n", Some(0)).is_ok());
        assert!(netsh_result("", None).is_ok());
        let e = netsh_result("Недопустимый синтаксис использованной команды.\n\nИспользование: set dnsservers [name=]<строка>", Some(0)).unwrap_err();
        assert!(e.starts_with("Недопустимый"), "{}", e);
        let e = netsh_result("Синтаксическая ошибка в имени файла, имени папки или метке тома.\nЕщё строка", Some(1)).unwrap_err();
        assert_eq!(e, "Ещё строка");
        assert_eq!(netsh_result("", Some(2)).unwrap_err(), "код возврата 2");
        // реальный netsh: несуществующий адаптер — отказ с текстом, ничего не меняет
        let error = run_netsh(&set_static_args("No-such-adapter-777", "1.1.1.1", false)).unwrap_err();
        assert!(!error.is_empty() && !error.contains('\u{fffd}'), "{}", error);
        let error = run_netsh(&add_dns_args("No-such-adapter-777", "1.1.1.1", false)).unwrap_err();
        assert!(!error.is_empty() && !error.contains('\u{fffd}'), "{}", error);
    }

    #[test]
    fn netsh_text_is_decoded_from_oem() {
        // ответ netsh на несуществующий адаптер в cp866: lossy-UTF-8 оставил бы от него знаки вопроса
        let bytes = [
            0x91, 0xa8, 0xad, 0xe2, 0xa0, 0xaa, 0xe1, 0xa8, 0xe7, 0xa5, 0xe1, 0xaa, 0xa0, 0xef, 0x20, 0xae, 0xe8, 0xa8, 0xa1, 0xaa, 0xa0,
            0x20, 0xa2, 0x20, 0xa8, 0xac, 0xa5, 0xad, 0xa8, 0x20, 0xe4, 0xa0, 0xa9, 0xab, 0xa0, 0x2c, 0x20, 0xa8, 0xac, 0xa5, 0xad, 0xa8,
            0x20, 0xaf, 0xa0, 0xaf, 0xaa, 0xa8, 0x20, 0xa8, 0xab, 0xa8, 0x20, 0xac, 0xa5, 0xe2, 0xaa, 0xa5, 0x20, 0xe2, 0xae, 0xac, 0xa0, 0x2e,
        ];
        assert_eq!(from_oem(&bytes), "Синтаксическая ошибка в имени файла, имени папки или метке тома.");
        assert_eq!(from_oem(&[0xb2, 0xf0, 0xf1, 0xff, b'A']), "?Ёё?A");
    }

    #[test]
    fn restore_returns_automatic_dns_to_automatic_and_manual_to_manual() {
        let manual = adapter("Ethernet 3", &["192.168.42.129", "8.8.8.8", "fe80::1", "fe80::2"], false);
        assert_eq!(
            restore_commands("Ethernet 3", Some(&manual)),
            vec![
                set_static_args("Ethernet 3", "192.168.42.129", false),
                add_dns_args("Ethernet 3", "8.8.8.8", false),
                set_static_args("Ethernet 3", "fe80::1", true),
                add_dns_args("Ethernet 3", "fe80::2", true),
            ]
        );
        // USB-модем: DNS от DHCP — обратно на автоматический, а не на адрес телефона
        let automatic = adapter("Ethernet 3", &["192.168.42.129"], true);
        assert_eq!(restore_commands("Ethernet 3", Some(&automatic)), vec![dhcp_args("Ethernet 3", false), dhcp_args("Ethernet 3", true)]);
        // бэкап прежней версии — без признака DHCP: статикой, как раньше
        let old: AdapterDns = serde_json::from_str(r#"{"name":"Ethernet 3","dns":["192.168.42.129"]}"#).unwrap();
        assert_eq!(restore_commands("Ethernet 3", Some(&old)), vec![set_static_args("Ethernet 3", "192.168.42.129", false), dhcp_args("Ethernet 3", true)]);
        // адаптера не было в бэкапе — на всякий случай DHCP
        assert_eq!(restore_commands("Ethernet 3", None), vec![dhcp_args("Ethernet 3", false), dhcp_args("Ethernet 3", true)]);
    }

    #[test]
    fn only_adapters_with_foreign_dns_are_switched() {
        let switched = adapter("Ethernet 3", &["127.0.0.1", "::1"], true);
        let theirs = adapter("Wi-Fi", &["192.168.1.1"], true);
        let nameless = adapter("vEthernet (WSL)", &[], false);
        let all = vec![switched, theirs.clone(), nameless.clone()];
        assert_eq!(foreign(&all).iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["Wi-Fi"]);
        assert_eq!(describe(&theirs), "«Wi-Fi» — 192.168.1.1");
        assert_eq!(describe(&adapter("Ethernet 3", &["127.0.0.1", "192.168.42.129"], true)), "«Ethernet 3» — 127.0.0.1, 192.168.42.129");
        assert!(!ours(&nameless.dns), "адаптер без DNS — не наш");
    }

    #[test]
    fn backup_keeps_the_first_servers_and_adds_new_adapters() {
        let dir = std::env::temp_dir().join(format!("sentor-adsdns-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let saved = || -> Vec<AdapterDns> { serde_json::from_slice(&std::fs::read(paths::adsdns_backup_file(&dir)).unwrap()).unwrap() };
        backup_dns(
            &dir,
            &[adapter("Ethernet 3", &["192.168.42.129"], true), adapter("vEthernet (WSL)", &[], false), adapter("Old", &["127.0.0.1", "::1"], true)],
        )
        .unwrap();
        assert_eq!(saved(), vec![adapter("Ethernet 3", &["192.168.42.129"], true)], "адаптеры без DNS и с нашим DNS в бэкап не попадают");
        // второй заход: исходные серверы не перезаписываются, новый адаптер дописывается
        backup_dns(&dir, &[adapter("Ethernet 3", &["127.0.0.1", "::1"], true), adapter("Wi-Fi", &["8.8.8.8"], false)]).unwrap();
        let saved = saved();
        assert_eq!(saved.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["Ethernet 3", "Wi-Fi"]);
        assert_eq!(saved[0].dns, ["192.168.42.129"]);
        assert_eq!(saved[1].dns, ["8.8.8.8"]);
        assert!(!saved[1].dhcp, "вручную заданный DNS записан как статический");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
