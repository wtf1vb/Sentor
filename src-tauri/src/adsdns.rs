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
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
    // Токен лежит открытым текстом в adsdns_state.json. Без новых зависимостей
    // сузить ACL нельзя: файл перезаписывается атомарным rename каждые 2 с, и
    // права сбрасываются вместе с inode. Остаются права папки tools: в профиле
    // пользователя (LOCALAPPDATA) файл доступен только ему; если tools оказался
    // в C:\NetTools или ProgramData, доступ шире — известное ограничение.
    // Токен живёт только пока работает резолвер и закрыт от сети (127.0.0.1).
    #[serde(default)]
    token: String,
    // Слушает ли резолвер [::1]:53. В старых heartbeat-файлах поля нет —
    // считаем, что слушает: поведение до согласования не меняется.
    #[serde(default = "default_true")]
    v6: bool,
}

fn default_true() -> bool {
    true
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

// Слушает ли живой резолвер IPv6: старый heartbeat без поля считается «да»
fn resolver_v6(tools: &Path) -> bool {
    read_state(tools).map(|s| s.v6).unwrap_or(true)
}

// heartbeat пишет сам резолвер (dnsengine::run) каждые 2 с; v6 — слушает ли он [::1]:53
pub(crate) fn write_heartbeat(tools: &Path, port: u16, token: &str, v6: bool) {
    let st = DnsState { pid: std::process::id(), at: now_unix(), port, token: token.to_string(), v6 };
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
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            // Ответ должен прийти именно от нашего резолвера: пакет с тем же id
            // от чужого процесса на другом адресе/порту ничего не доказывает
            if from.ip() != std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) || from.port() != PORT {
                continue;
            }
            if probe_response_ok(&buf[..n], &req) {
                return true;
            }
        }
    }
    false
}

// Ответ пригоден, только если это ответ на НАШ вопрос: тот же id, флаг QR,
// совпадающие имя (без учёта регистра), тип и класс, и осмысленный результат.
// Проверки одного id мало: чужой локальный DNS тоже вернёт его в ответе.
fn probe_response_ok(response: &[u8], query: &[u8]) -> bool {
    if response.len() < 12 || query.len() < 16 {
        return false;
    }
    if response[0..2] != query[0..2] || response[2] & 0x80 == 0 {
        return false;
    }
    // build_query кладёт ровно один вопрос в конец пакета
    let q_end = query.len();
    if response.len() < q_end {
        return false;
    }
    let name_end = q_end - 4;
    let same_name = response[12..name_end]
        .iter()
        .zip(&query[12..name_end])
        .all(|(a, b)| a.eq_ignore_ascii_case(b));
    if !same_name || response[name_end..q_end] != query[name_end..q_end] {
        return false;
    }
    match response[3] & 0x0F {
        // Успешный ответ обязан содержать адресные записи (в т.ч. страницу
        // блокировки — 127.0.0.1/0.0.0.0), NXDOMAIN тоже валиден
        0 => !crate::dnsupstream::address_answers(response).is_empty(),
        3 => true,
        // SERVFAIL/REFUSED/мусор не доказывают живого резолвера
        _ => false,
    }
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
    // AdapterName из системы ({GUID}). FriendlyName может смениться (USB-модем,
    // переустановка драйвера), GUID — нет. В бэкапах прежних версий поля нет;
    // пустой GUID не сериализуется, чтобы контрольная сумма старых бэкапов
    // осталась прежней.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    guid: String,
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
    // MAX_PATH: имена и описания адаптеров короткие, а битый указатель без
    // ограничения увёл бы обход в чужую память до случайного нуля
    const MAX: usize = 260;
    let mut len = 0usize;
    while len < MAX && *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

// Канонический вид IPv6 (со сжатием нулей): «::1», а не «0:0:0:0:0:0:0:1».
// Все сравнения «наш/чужой» ниже идут по разобранному адресу, но в netsh и
// бэкап должна попадать нормальная запись.
fn ipv6_text(bytes: &[u8]) -> String {
    let mut octets = [0u8; 16];
    let len = bytes.len().min(16);
    octets[..len].copy_from_slice(&bytes[..len]);
    std::net::Ipv6Addr::from(octets).to_string()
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
                        if !sa.is_null() {
                            let family = *(sa as *const u16);
                            // Размер проверяем для КАЖДОГО семейства: общих 16 байт
                            // мало для SOCKADDR_IN6 (28), чтение 16 байт по смещению 8
                            // выходило за пределы структуры
                            if family == 2 && da.Address.iSockaddrLength >= 16 {
                                // AF_INET: IPv4 по смещению 4
                                let ip = std::slice::from_raw_parts((sa as *const u8).add(4), 4);
                                dns.push(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]));
                            } else if family == 23 && da.Address.iSockaddrLength >= 28 {
                                // AF_INET6 (sizeof(SOCKADDR_IN6) == 28): IPv6 по смещению 8
                                let ip = std::slice::from_raw_parts((sa as *const u8).add(8), 16);
                                dns.push(ipv6_text(ip));
                            }
                        }
                        d = da.Next;
                    }
                    let guid = if a.AdapterName.is_null() {
                        String::new()
                    } else {
                        std::ffi::CStr::from_ptr(a.AdapterName.cast()).to_string_lossy().into_owned()
                    };
                    let dhcp = static_dns(&guid, false).is_empty();
                    let dhcp6 = static_dns(&guid, true).is_empty();
                    out.push(AdapterDns {
                        name,
                        guid,
                        dns,
                        tunnel: is_tunnel(a.IfType, &wide_text(a.Description)),
                        dhcp,
                        dhcp6,
                    });
                }
            }
            cur = a.Next;
        }
    }
    out
}

// Наш ли адрес резолвера: 127.0.0.1 или ::1. Сравниваем разобранные адреса, а
// не строки: система отдаёт IPv6 в своей форме («::1»), а бэкап прежней версии
// мог сохранить «0:0:0:0:0:0:0:1»; IPv4-mapped запись (::ffff:127.0.0.1)
// проверяется как IPv4.
fn is_ours(text: &str) -> bool {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let Ok(ip) = text.trim_matches(['[', ']']).parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => v4 == Ipv4Addr::LOCALHOST,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4 == Ipv4Addr::LOCALHOST,
            None => v6 == Ipv6Addr::LOCALHOST,
        },
    }
}

// Семейство записи: true для IPv6. IPv4-mapped форма считается IPv4 — netsh
// получил бы её как обычный IPv4-адрес.
fn is_v6(text: &str) -> bool {
    match text.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) => v6.to_ipv4_mapped().is_none(),
        _ => false,
    }
}

// Адаптер хоть одной записью смотрит на наш резолвер. Раньше требовались ВСЕ
// записи: если netsh переключил только IPv4, адаптер оставался «смешанным» и
// никогда не восстанавливался (127.0.0.1 навсегда).
fn ours(dns: &[String]) -> bool {
    dns.iter().any(|d| is_ours(d))
}

// То же по семейству: восстанавливаем только то, что действительно наше
fn ours_family(dns: &[String], v6: bool) -> bool {
    dns.iter().any(|d| is_ours(d) && is_v6(d) == v6)
}

// Полностью ли DNS адаптера наш: для переключения нужен именно такой, иначе
// в списке остался бы чужой сервер, которому запросы уйдут мимо резолвера.
// v6=false: резолвер не слушает IPv6 — записи этого семейства не трогаем и
// чужими не считаем.
fn fully_ours(dns: &[String], v6: bool) -> bool {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    !dns.is_empty()
        && dns.iter().all(|d| match d.trim_matches(['[', ']']).parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => v4 == Ipv4Addr::LOCALHOST,
            Ok(IpAddr::V6(addr)) => match addr.to_ipv4_mapped() {
                Some(v4) => v4 == Ipv4Addr::LOCALHOST,
                None => !v6 || addr == Ipv6Addr::LOCALHOST,
            },
            Err(_) => false,
        })
}

// адаптеры, через которые Windows может резолвить мимо нас: не туннель (у
// VPN свой DNS), с настроенными DNS (адаптер без DNS — виртуальный
// коммутатор, WSL — не в счёт: в пустой список запросы не уходят) и не полностью наш
fn foreign(adapters: &[AdapterDns], v6: bool) -> Vec<&AdapterDns> {
    adapters.iter().filter(|a| !a.tunnel && !a.dns.is_empty() && !fully_ours(&a.dns, v6)).collect()
}

fn describe(a: &AdapterDns) -> String {
    format!("«{}» — {}", a.name, a.dns.join(", "))
}

// Тот же адаптер: GUID надёжнее FriendlyName (его можно переименовать, а два
// адаптера могут называться одинаково). Если GUID нет хотя бы с одной стороны
// (старый бэкап), остаётся сравнение по имени.
fn same_adapter(a: &AdapterDns, b: &AdapterDns) -> bool {
    if !a.guid.is_empty() && !b.guid.is_empty() {
        a.guid.eq_ignore_ascii_case(&b.guid)
    } else {
        a.name == b.name
    }
}

// подключённые адаптеры, всё ещё смотрящие на чужие DNS: текст для сообщения
pub fn foreign_dns() -> Option<String> {
    foreign_dns_with(true)
}

// v6=false: IPv6-записи адаптеров не наши и не чужие одновременно
fn foreign_dns_with(v6: bool) -> Option<String> {
    let adapters = list_adapters(true);
    let left = foreign(&adapters, v6);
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

// Имя адаптера уходит в аргумент netsh: NUL и перевод строки в командной
// строке недопустимы (имя приходит извне бэкапа или ОС)
fn usable_name(name: &str) -> bool {
    !name.is_empty() && !name.chars().any(char::is_control)
}

// DNS-сервер из бэкапа попадает в аргумент address=: только настоящий IP
fn usable_ip(ip: &str) -> bool {
    ip.parse::<std::net::IpAddr>().is_ok()
}

// validate=no: резолвер только что проверен тестовым запросом, а сама
// команда — перечитыванием адаптеров. Иначе netsh шлёт запрос новому серверу
// сам (лишняя строка в журнале) и при его неудаче настройку откатывает
fn set_static_args(name: &str, ip: &str, v6: bool) -> Vec<String> {
    dns_args(v6, &["set", "dns", &adapter_arg(name), "source=static", &format!("address={}", ip), "register=primary", "validate=no"])
}

// index=2, 3, …: netsh вставляет каждый следующий сервер на указанную позицию,
// и с постоянным index=2 порядок вторичных DNS переворачивался
fn add_dns_args(name: &str, ip: &str, v6: bool, index: usize) -> Vec<String> {
    dns_args(v6, &["add", "dns", &adapter_arg(name), &format!("address={}", ip), &format!("index={}", index), "validate=no"])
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
            let mut kind = 0;
            let mut size: u32 = 0;
            // Размер узнаём заранее: фиксированные 512 u16 на длинном списке
            // серверов давали ERROR_MORE_DATA, и адаптер ошибочно считался DHCP
            if RegQueryValueExW(key, wide("NameServer").as_ptr(), std::ptr::null_mut(), &mut kind, std::ptr::null_mut(), &mut size) == 0
                && size >= 2
            {
                let mut buf = vec![0u8; size as usize];
                if RegQueryValueExW(key, wide("NameServer").as_ptr(), std::ptr::null_mut(), &mut kind, buf.as_mut_ptr().cast(), &mut size) == 0 {
                    let units: Vec<u16> = buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    let len = units.iter().position(|&u| u == 0).unwrap_or(units.len());
                    text = String::from_utf16_lossy(&units[..len]);
                }
            }
            RegCloseKey(key);
        }
    }
    text.trim().to_string()
}

// Чтение бэкапа исходных DNS. Повреждённый файл НЕ затирается: откладывается
// в .corrupt-<timestamp> с предупреждением, и только потом пишется новый.
// Версия и контрольная сумма бэкапа: повреждённый файл не должен молча
// превращаться в «исходных серверов нет» — это вернуло бы адаптер в DHCP.
// Старый формат (просто массив записей) по-прежнему читается.
const BACKUP_VERSION: u32 = 2;

#[derive(Serialize, Deserialize)]
struct BackupFile {
    version: u32,
    checksum: u64,
    entries: Vec<AdapterDns>,
}

// FNV-1a по сериализованным записям: дешёвая проверка целостности без зависимостей
fn backup_checksum(entries: &[AdapterDns]) -> u64 {
    let bytes = serde_json::to_vec(entries).unwrap_or_default();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    hash
}

fn backup_prev_path(path: &Path) -> PathBuf {
    path.with_extension("json.prev")
}

fn parse_backup(data: &[u8]) -> Result<Vec<AdapterDns>, String> {
    if let Ok(file) = serde_json::from_slice::<BackupFile>(data) {
        if file.version != BACKUP_VERSION {
            return Err(format!("неизвестная версия бэкапа DNS: {}", file.version));
        }
        if backup_checksum(&file.entries) != file.checksum {
            return Err("контрольная сумма бэкапа DNS не совпала".into());
        }
        return Ok(file.entries);
    }
    serde_json::from_slice::<Vec<AdapterDns>>(data).map_err(|e| format!("бэкап DNS не разобран: {}", e))
}

// Исходные DNS адаптеров из бэкапа для цепочки апстримов (dnsupstream):
// разбор общий с восстановлением, поэтому новый формат с версией и контрольной
// суммой читается так же, как старый массив записей. Пустой список при ошибке:
// резервный tier просто не появится, защита продолжит работать без него.
pub(crate) fn backup_servers(tools: &Path) -> Vec<String> {
    let Ok(data) = std::fs::read(paths::adsdns_backup_file(tools)) else {
        return Vec::new();
    };
    match parse_backup(&data) {
        Ok(entries) => entries.into_iter().flat_map(|a| a.dns).collect(),
        Err(error) => {
            log_add("adsdns", &format!("бэкап DNS для цепочки апстримов не прочитан: {}", error));
            Vec::new()
        }
    }
}

fn write_backup(path: &Path, entries: &[AdapterDns]) -> Result<(), String> {
    // Прошлая копия: если основной файл однажды повредится, исходные серверы
    // будет откуда восстановить
    if let Ok(data) = std::fs::read(path) {
        if let Ok(previous) = parse_backup(&data) {
            let prev = BackupFile { version: BACKUP_VERSION, checksum: backup_checksum(&previous), entries: previous };
            let _ = crate::store::atomic_write_json(&backup_prev_path(path), &prev);
        }
    }
    let file = BackupFile { version: BACKUP_VERSION, checksum: backup_checksum(entries), entries: entries.to_vec() };
    crate::store::atomic_write_json(path, &file)
        .map_err(|e| format!("бэкап DNS не записан: {} — переключение отменено", e))
}

// Итог чтения бэкапа. Missing (файла нет вовсе) отличается от Lost (бэкап был,
// но повреждён и отложен без прошлой копии): восстановление в Lost не должно
// уводить адаптеры в DHCP, будто исходных серверов никогда не было.
enum BackupLoad {
    Entries(Vec<AdapterDns>),
    Missing,
    Lost(String),
}

fn load_backup(path: &Path) -> Result<BackupLoad, String> {
    let prev_path = backup_prev_path(path);
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Основной файл пропал, но осталась прошлая копия
            return match std::fs::read(&prev_path).map_err(|e| e.to_string()).and_then(|data| parse_backup(&data)) {
                Ok(entries) => {
                    let _ = write_backup(path, &entries);
                    log_add("adsdns", "бэкап DNS восстановлен из прошлой копии");
                    Ok(BackupLoad::Entries(entries))
                }
                // прошлая копия есть, но не читается: это потеря, а не «серверов нет»
                Err(_) if prev_path.exists() => Ok(BackupLoad::Lost("бэкап DNS пропал, а прошлая копия не прочитана".into())),
                Err(_) => Ok(BackupLoad::Missing),
            };
        }
        Err(error) => return Err(format!("бэкап DNS не прочитан: {} — переключение отменено", error)),
    };
    match parse_backup(&data) {
        Ok(entries) => Ok(BackupLoad::Entries(entries)),
        Err(error) => {
            // Повреждён основной: сначала пробуем прошлую копию
            if let Ok(entries) = std::fs::read(&prev_path).map_err(|e| e.to_string()).and_then(|data| parse_backup(&data)) {
                // ads_dns_backup.json → ads_dns_backup.json.corrupt-<timestamp>
                let corrupt = path.with_extension(format!("json.corrupt-{}", now_unix()));
                let _ = std::fs::rename(path, &corrupt);
                let _ = write_backup(path, &entries);
                log_add("adsdns", &format!("бэкап DNS повреждён ({}): восстановлен из прошлой копии, повреждённый сохранён как {}", error, corrupt.display()));
                return Ok(BackupLoad::Entries(entries));
            }
            // Прошлой копии нет: отложить повреждённый, а не перезаписывать
            let corrupt = path.with_extension(format!("json.corrupt-{}", now_unix()));
            match std::fs::rename(path, &corrupt) {
                Ok(()) => {
                    log_add("adsdns", &format!("бэкап DNS повреждён ({}): сохранён как {}", error, corrupt.display()));
                    Ok(BackupLoad::Lost(format!("бэкап DNS повреждён ({}), прошлой копии нет", error)))
                }
                Err(e) => {
                    log_add("adsdns", &format!("бэкап DNS повреждён ({}), отложить не удалось: {}", error, e));
                    Err(format!("бэкап DNS повреждён и не отложен: {} — переключение отменено", e))
                }
            }
        }
    }
}

// бэкап исходных DNS: при первом переключении — все адаптеры, позже — только
// появившиеся (защита работала, а адаптер поднялся): иначе восстановление
// вернёт новый адаптер в DHCP вместо серверов пользователя. Адаптеры без DNS
// и с нашим DNS в бэкап не попадают — восстановить наш значило бы оставить
// всё как есть
fn backup_dns(tools: &Path, adapters: &[AdapterDns], v6: bool) -> Result<(), String> {
    let path = paths::adsdns_backup_file(tools);
    let mut backup = match load_backup(&path)? {
        BackupLoad::Entries(entries) => entries,
        BackupLoad::Missing => Vec::new(),
        // Повреждённый файл уже отложен в .corrupt-*: начинаем новый бэкап,
        // иначе одна битая копия навсегда мешала бы включить защиту
        BackupLoad::Lost(why) => {
            log_add("adsdns", &format!("{} — начинаю новый бэкап DNS", why));
            Vec::new()
        }
    };
    let mut added = false;
    for a in foreign(adapters, v6) {
        if !backup.iter().any(|b| same_adapter(b, a)) {
            // Наш адрес в «исходные» не пишем: адаптер мог быть переключён
            // частично (только IPv4), и восстановление вернуло бы 127.0.0.1
            let mut entry = a.clone();
            entry.dns.retain(|d| !is_ours(d));
            if entry.dns.is_empty() {
                // исходных серверов не осталось — восстанавливать нечего,
                // restore вернёт такое семейство на DHCP
                continue;
            }
            backup.push(entry);
            added = true;
        }
    }
    if added {
        write_backup(&path, &backup)?;
    }
    Ok(())
}

fn set_adapter_dns(tools: &Path) -> Result<(), String> {
    let adapters = list_adapters(true);
    if adapters.is_empty() {
        return Err("активные сетевые адаптеры не найдены".into());
    }
    // Слушает ли резолвер IPv6: ::1 прописываем только тогда. Старый heartbeat
    // без поля считается «слушает» — прежнее поведение сохраняется.
    let v6 = resolver_v6(tools);
    // Бэкап снимаем со ВСЕХ адаптеров, включая отключённые: если такой адаптер
    // поднимется, пока защита работает, его исходные серверы уже будут известны
    backup_dns(tools, &list_adapters(false), v6)?;
    let mut changed = 0;
    // что ответил netsh: итог решает перечитывание, но объяснить сбой может
    // только его ответ — «DNS остался прежним» об этом ничего не говорит
    let mut notes: Vec<String> = Vec::new();
    for a in foreign(&adapters, v6) {
        if !usable_name(&a.name) {
            log_add("adsdns", "имя адаптера с управляющими символами не передаю в netsh");
            continue;
        }
        // отказ одного семейства или адаптера не прерывает: остальные могут переключиться
        let mut switched = false;
        // IPv6 переключаем только если резолвер слушает [::1]:53, иначе
        // AAAA-запросы уходили бы в мёртвый адрес
        let mut families = vec![("IPv4", set_static_args(&a.name, "127.0.0.1", false))];
        if v6 {
            families.push(("IPv6", set_static_args(&a.name, "::1", true)));
        }
        for (family, args) in families {
            match run_netsh(&args) {
                Ok(()) => switched = true,
                Err(e) => {
                    log_add("adsdns", &format!("netsh {} {}: {}", a.name, family, e));
                    notes.push(format!("{} {}: {}", a.name, family, e));
                }
            }
        }
        // считаем успехи, а не попытки: иначе «переключён (1)» и при полном отказе netsh
        if switched {
            changed += 1;
        }
    }
    // настройки перечитываются: netsh мог отказаться (нет прав) или не успеть
    let mut left = foreign_dns_with(v6);
    for _ in 0..8 {
        if left.is_none() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
        left = foreign_dns_with(v6);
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
fn restore_commands(name: &str, current: &[String], entry: Option<&AdapterDns>) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for v6 in [false, true] {
        // трогаем только семейство, которое действительно смотрит на нас:
        // netsh мог переключить лишь IPv4, а второе семейство — чужое
        if !ours_family(current, v6) {
            continue;
        }
        let Some(entry) = entry else {
            // адаптера не было в бэкапе: исходные серверы неизвестны, остаётся DHCP
            out.push(dhcp_args(name, v6));
            continue;
        };
        let automatic = if v6 { entry.dhcp6 } else { entry.dhcp };
        // Только настоящие IP: строки бэкапа идут в аргумент address= netsh
        let servers: Vec<&String> = entry.dns.iter().filter(|d| d.contains(':') == v6 && usable_ip(d.as_str())).collect();
        match servers.first() {
            Some(ip) if !automatic => {
                out.push(set_static_args(name, ip.as_str(), v6));
                for (i, d) in servers[1..].iter().enumerate() {
                    out.push(add_dns_args(name, d.as_str(), v6, i + 2));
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
    // Нечитаемый или потерянный бэкап — не повод ставить адаптерам DHCP:
    // статические серверы пользователя (корпоративные, VPN, роутер) были бы
    // затёрты. Оставляем DNS как есть и сохраняем бэкап для ручного разбора.
    let backup = match load_backup(&backup_path) {
        Ok(BackupLoad::Entries(entries)) => entries,
        Ok(BackupLoad::Missing) => Vec::new(),
        Ok(BackupLoad::Lost(why)) => {
            log_add("adsdns", &format!("{}: DNS адаптеров не восстанавливаю, чтобы не затереть их настройки", why));
            return;
        }
        Err(error) => {
            log_add("adsdns", &format!("{}: DNS адаптеров не восстанавливаю", error));
            return;
        }
    };
    let mut restored = 0;
    for a in list_adapters(false).into_iter().filter(|a| ours(&a.dns) && usable_name(&a.name)) {
        let entry = backup.iter().find(|b| same_adapter(b, &a));
        if entry.is_none() {
            log_add("adsdns", &format!("адаптера «{}» нет в бэкапе DNS: исходные серверы неизвестны, возвращаю DHCP", a.name));
        }
        for args in restore_commands(&a.name, &a.dns, entry) {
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
        let _ = std::fs::remove_file(backup_prev_path(&backup_path));
    } else {
        // бэкап остаётся: исходные серверы ещё пригодятся, чтобы вернуть их при следующей попытке
        log_add("adsdns", &format!("⚠️ DNS адаптеров не восстановлен: {}", left.join(", ")));
    }
    let _ = crate::tools::run_hidden("ipconfig", &["/flushdns"]);
}

// ---------- включение/выключение ----------

// Межпроцессный замок старта/остановки: два окна приложения (или окно и
// страж) не должны одновременно убивать и поднимать один резолвер. Устаревший
// замок умершего процесса снимается по pid.
struct StartLock {
    path: std::path::PathBuf,
}

impl StartLock {
    fn acquire(tools: &Path) -> Result<StartLock, String> {
        let path = paths::adsdns_state_file(tools).with_file_name("adsdns.lock");
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    use std::io::Write;
                    let _ = write!(file, "{} {}", std::process::id(), now_unix());
                    return Ok(StartLock { path });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let owner = std::fs::read_to_string(&path)
                        .ok()
                        .and_then(|text| text.split_whitespace().next().and_then(|pid| pid.parse::<u32>().ok()));
                    let stale = owner.map(|pid| !crate::tools::pid_image_is_self(pid)).unwrap_or(true);
                    if stale {
                        let _ = std::fs::remove_file(&path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err("другой экземпляр уже меняет DNS-защиту".into());
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(error) => return Err(format!("замок DNS-защиты не создан: {}", error)),
            }
        }
    }
}

impl Drop for StartLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// Живой резолвер: свежий heartbeat И существующий процесс с нашим образом.
// Один heartbeat недостаточен: умерший 5 с назад процесс ещё «свеж» по TTL.
fn resolver_state_alive(tools: &Path) -> Option<DnsState> {
    read_state(tools).filter(|s| now_unix().saturating_sub(s.at) <= STATE_TTL_SECS && crate::tools::pid_image_is_self(s.pid))
}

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
    // второй старт ждёт первый: иначе он мог бы удалить состояние живого резолвера
    let _lock = match StartLock::acquire(tools) {
        Ok(lock) => lock,
        Err(e) => return format!("⚠️ {}", e),
    };
    if resolver_state_alive(tools).is_some() {
        // уже работает (пережил закрытие окна) — вернуть DNS адаптеров, если слетели
        if let Err(e) = set_adapter_dns(tools) {
            return format!("⚠️ DNS-защита работает, но DNS не переключён: {}", e);
        }
        return "✅ DNS-защита уже работает".into();
    }
    // heartbeat устарел или пропал, но процесс мог остаться живым (сон,
    // зависание, сбой записи heartbeat): он держит порт 53, и новый резолвер
    // на нём не поднимется. Убиваем только свой образ (не переиспользованный PID).
    kill_state_process(tools);
    // heartbeat мог остаться от умершего процесса
    let _ = std::fs::remove_file(paths::adsdns_state_file(tools));
    // причина прошлого падения не должна выдаваться за причину нового
    let _ = std::fs::remove_file(paths::adsdns_last_error_file(tools));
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
        // Ребёнок мог открыть порт, но не успеть написать heartbeat: не
        // оставляем его держать порт 53
        kill_blocker_quiet(pid);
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

// Убить живой процесс резолвера, о котором помнит state-файл. Нужен, когда
// heartbeat устарел (сон/зависание), но процесс жив и держит порт 53.
// kill_blocker_quiet сам проверяет, что PID всё ещё наш образ.
fn kill_state_process(tools: &Path) {
    if let Some(state) = read_state(tools) {
        // current_exe того же приложения: свой PID не убиваем никогда
        if state.pid != std::process::id() && crate::tools::pid_image_is_self(state.pid) {
            log_add("adsdns", &format!("резолвер PID {} жив при устаревшем heartbeat — останавливаю", state.pid));
            kill_blocker_quiet(state.pid);
        }
    }
}

fn stop_resolver(tools: &Path) -> String {
    // тот же замок, что у старта: не убиваем резолвер, который сейчас поднимают
    let _lock = match StartLock::acquire(tools) {
        Ok(lock) => lock,
        Err(e) => return format!("⚠️ {}", e),
    };
    if !adsdns_running(tools) {
        // хвост прошлого падения: backup есть, DNS могли остаться нашими.
        // Процесс мог быть жив при устаревшем heartbeat — сначала останавливаем
        // его (он держит порт 53), потом возвращаем DNS
        kill_state_process(tools);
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
fn cleanup_orphan_nrpt() {
    // Только наши «сиротские» правила: '.' без серверов И с маркером Sentor/CSQTT
    // в DisplayName/Comment. Чужие правила администратора или другой программы
    // (например, намеренное исключение для '.') не удаляем.
    let ps = format!(
        "Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object {{ $_.Namespace -eq '.' -and (-not $_.DnsServers -or $_.DnsServers.Count -eq 0) -and ($_.DisplayName -eq '{d}' -or $_.Comment -eq '{c}') }} | ForEach-Object {{ Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue }}",
        d = crate::cqstt_session::NRPT_DISPLAY,
        c = crate::cqstt_session::NRPT_COMMENT
    );
    if let Ok(out) = crate::tools::run_hidden("powershell", &["-NoProfile", "-Command", ps.as_str()]) {
        let t = out.trim();
        if !t.is_empty() {
            log_add("adsdns", &format!("NRPT-чистка: {}", t));
        }
    }
}

// Вызывается из setup в фоне (main.rs): PowerShell, netsh и проба DNS занимают
// секунды и не должны замораживать показ окна.
pub fn ensure_on_startup(tools: &Path) {
    let on = crate::store::load_vpn_settings(tools)
        .normalize()
        .ads_block
        .unwrap_or(false);
    if on {
        // Чистка NRPT нужна только при включённой защите: при OFF это лишний
        // запуск PowerShell на каждый старт
        cleanup_orphan_nrpt();
        // Живость проверяется по процессу, а не только по свежести heartbeat:
        // умерший 5 с назад резолвер иначе считался бы работающим
        if resolver_state_alive(tools).is_some() && control_endpoint(tools).is_none() {
            // пережил закрытие окна резолвер прошлой версии — без канала
            // управления вкладке DNS не с чем работать: заменяем на текущий
            log_add("adsdns", "работает резолвер прошлой версии — перезапускаю");
            log_add("adsdns", &adsdns_stop(tools));
        }
        if resolver_state_alive(tools).is_some() {
            // резолвер пережил закрытие окна — вернуть DNS, если слетели
            if let Err(e) = set_adapter_dns(tools) {
                log_add("adsdns", &format!("DNS не переключён: {}", e));
            }
            return;
        }
        log_add("adsdns", "DNS-защита включена — поднимаю DNS-резолвер");
        let msg = adsdns_start(tools);
        log_add("adsdns", &msg);
    } else {
        // Тумблер OFF: хвост прошлого падения (бэкап есть, DNS могли остаться
        // нашими) и возможный живой процесс с устаревшим heartbeat. Процесс
        // держит порт 53 и продолжает перехватывать DNS — сначала убиваем его.
        let had_backup = paths::adsdns_backup_file(tools).exists();
        if had_backup {
            log_add("adsdns", "хвост прошлого падения: тумблер OFF, а DNS наши — восстанавливаю");
        }
        kill_state_process(tools);
        if had_backup {
            restore_dns(tools);
        }
        let _ = std::fs::remove_file(paths::adsdns_state_file(tools));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(name: &str, dns: &[&str], automatic: bool) -> AdapterDns {
        AdapterDns { name: name.into(), guid: String::new(), dns: dns.iter().map(|s| s.to_string()).collect(), dhcp: automatic, dhcp6: automatic, tunnel: false }
    }

    #[test]
    fn ipv6_is_canonical_and_our_address_is_recognized_in_any_form() {
        // list_adapters раньше склеивал восемь групп без сжатия нулей:
        // «::1» превращался в «0:0:0:0:0:0:0:1» и не сравнивался с литералом
        assert_eq!(ipv6_text(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), "::1");
        let full: [u8; 16] = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53).octets();
        assert_eq!(ipv6_text(&full), "2001:db8::53");
        // Сравнение по разобранному адресу: неканоническая и mapped-формы тоже наши
        for addr in ["127.0.0.1", "::1", "0:0:0:0:0:0:0:1", "::ffff:127.0.0.1"] {
            assert!(is_ours(addr), "{}", addr);
        }
        for theirs in ["127.0.0.2", "2001:db8::1", "fe80::1", "", "junk"] {
            assert!(!is_ours(theirs), "{}", theirs);
        }
        let v6_ours = ["0:0:0:0:0:0:0:1".to_string()];
        assert!(ours_family(&v6_ours, true) && !ours_family(&v6_ours, false));
        assert!(fully_ours(&v6_ours, true));
        // IPv6-записи не трогаем, когда резолвер не слушает IPv6
        assert!(fully_ours(&["2001:db8::1".to_string()], false));
        assert!(!fully_ours(&["2001:db8::1".to_string()], true));
        assert!(fully_ours(&["127.0.0.1".to_string(), "::1".to_string()], true));
        assert!(!fully_ours(&["127.0.0.2".to_string()], true));
    }

    #[test]
    fn backup_servers_reads_both_backup_formats() {
        let dir = std::env::temp_dir().join(format!("sentor-adsdns-servers-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = paths::adsdns_backup_file(&dir);
        // Текущий формат (версия + контрольная сумма), который пишет write_backup
        write_backup(&path, &[adapter("Ethernet", &["192.0.2.53"], false)]).unwrap();
        assert_eq!(backup_servers(&dir), ["192.0.2.53"]);
        // Старый формат — голый массив записей
        std::fs::write(&path, br#"[{"name":"Ethernet","dns":["198.51.100.1"]}]"#).unwrap();
        assert_eq!(backup_servers(&dir), ["198.51.100.1"]);
        // Битый файл не паникует: цепочка просто останется без резерва
        std::fs::write(&path, b"{broken").unwrap();
        assert!(backup_servers(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lost_backup_is_not_mistaken_for_no_backup() {
        let dir = std::env::temp_dir().join(format!("sentor-adsdns-lost-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = paths::adsdns_backup_file(&dir);
        std::fs::write(&path, b"{broken").unwrap();
        match load_backup(&path).unwrap() {
            BackupLoad::Lost(_) => {}
            _ => panic!("повреждённый бэкап без прошлой копии должен быть Lost, а не «серверов нет»"),
        }
        assert!(!path.exists(), "повреждённый файл отложен, а не оставлен на месте");
        // А отсутствие файла вовсе — это Missing, восстановление в DHCP законно
        assert!(matches!(load_backup(&path).unwrap(), BackupLoad::Missing));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adapters_are_matched_by_guid_when_both_sides_have_one() {
        let renamed = AdapterDns { guid: "{AAA}".into(), ..adapter("Ethernet 2", &["192.0.2.1"], false) };
        let same = AdapterDns { guid: "{aaa}".into(), ..adapter("Ethernet 3", &["192.0.2.1"], false) };
        let other = AdapterDns { guid: "{BBB}".into(), ..adapter("Ethernet 2", &["192.0.2.1"], false) };
        assert!(same_adapter(&renamed, &same), "GUID важнее переименования");
        assert!(!same_adapter(&renamed, &other), "одинаковое имя при разных GUID — разные адаптеры");
        // Старый бэкап без GUID сравнивается по имени
        assert!(same_adapter(&adapter("Ethernet 2", &[], false), &renamed));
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
        assert!(foreign(&[tunnel.clone()], true).is_empty());
        let dir = std::env::temp_dir().join(format!("sentor-adsdns-tunnel-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        backup_dns(&dir, &[tunnel], true).unwrap();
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
        assert_eq!(add_dns_args("Wi-Fi", "8.8.4.4", false, 2), ["interface", "ipv4", "add", "dns", "name=Wi-Fi", "address=8.8.4.4", "index=2", "validate=no"]);
        assert_eq!(add_dns_args("Wi-Fi", "8.8.8.8", false, 3), ["interface", "ipv4", "add", "dns", "name=Wi-Fi", "address=8.8.8.8", "index=3", "validate=no"]);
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
        let error = run_netsh(&add_dns_args("No-such-adapter-777", "1.1.1.1", false, 2)).unwrap_err();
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
        let both = ["127.0.0.1".to_string(), "::1".to_string()];
        let manual = adapter("Ethernet 3", &["192.168.42.129", "8.8.8.8", "fe80::1", "fe80::2"], false);
        assert_eq!(
            restore_commands("Ethernet 3", &both, Some(&manual)),
            vec![
                set_static_args("Ethernet 3", "192.168.42.129", false),
                add_dns_args("Ethernet 3", "8.8.8.8", false, 2),
                set_static_args("Ethernet 3", "fe80::1", true),
                add_dns_args("Ethernet 3", "fe80::2", true, 2),
            ]
        );
        // USB-модем: DNS от DHCP — обратно на автоматический, а не на адрес телефона
        let automatic = adapter("Ethernet 3", &["192.168.42.129"], true);
        assert_eq!(restore_commands("Ethernet 3", &both, Some(&automatic)), vec![dhcp_args("Ethernet 3", false), dhcp_args("Ethernet 3", true)]);
        // бэкап прежней версии — без признака DHCP: статикой, как раньше
        let old: AdapterDns = serde_json::from_str(r#"{"name":"Ethernet 3","dns":["192.168.42.129"]}"#).unwrap();
        assert_eq!(restore_commands("Ethernet 3", &both, Some(&old)), vec![set_static_args("Ethernet 3", "192.168.42.129", false), dhcp_args("Ethernet 3", true)]);
        // адаптера не было в бэкапе — на всякий случай DHCP
        assert_eq!(restore_commands("Ethernet 3", &both, None), vec![dhcp_args("Ethernet 3", false), dhcp_args("Ethernet 3", true)]);
        // netsh переключил только IPv4: IPv6 не трогаем, у него чужой рабочий DNS
        assert_eq!(
            restore_commands("Ethernet 3", &["127.0.0.1".to_string()], Some(&manual)),
            vec![set_static_args("Ethernet 3", "192.168.42.129", false), add_dns_args("Ethernet 3", "8.8.8.8", false, 2)]
        );
        // Невалидная строка бэкапа не попадает в аргументы netsh
        let poisoned = adapter("Ethernet 3", &["192.168.42.129", "1.1.1.1 & calc.exe"], false);
        assert_eq!(
            restore_commands("Ethernet 3", &both, Some(&poisoned)),
            vec![set_static_args("Ethernet 3", "192.168.42.129", false), dhcp_args("Ethernet 3", true)]
        );
    }

    #[test]
    fn only_adapters_with_foreign_dns_are_switched() {
        let switched = adapter("Ethernet 3", &["127.0.0.1", "::1"], true);
        let theirs = adapter("Wi-Fi", &["192.168.1.1"], true);
        let nameless = adapter("vEthernet (WSL)", &[], false);
        let all = vec![switched, theirs.clone(), nameless.clone()];
        assert_eq!(foreign(&all, true).iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["Wi-Fi"]);
        assert_eq!(describe(&theirs), "«Wi-Fi» — 192.168.1.1");
        let mixed = adapter("Ethernet 3", &["127.0.0.1", "192.168.42.129"], true);
        assert_eq!(describe(&mixed), "«Ethernet 3» — 127.0.0.1, 192.168.42.129");
        // Одна наша запись уже делает адаптер нашим для ВОССТАНОВЛЕНИЯ (netsh
        // мог переключить только IPv4), но для переключения он ещё не полный
        assert!(ours(&mixed.dns));
        assert_eq!(foreign(&[mixed], true).len(), 1);
        // Резолвер не слушает IPv6: чужие IPv6-записи не считаются пропуском мимо нас
        let v6_theirs = adapter("Ethernet 3", &["127.0.0.1", "2001:db8::1"], true);
        assert!(foreign(&[v6_theirs], false).is_empty());
        assert!(!ours(&nameless.dns), "адаптер без DNS — не наш");
    }

    #[test]
    fn backup_keeps_the_first_servers_and_adds_new_adapters() {
        let dir = std::env::temp_dir().join(format!("sentor-adsdns-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let saved = || -> Vec<AdapterDns> { parse_backup(&std::fs::read(paths::adsdns_backup_file(&dir)).unwrap()).unwrap() };
        backup_dns(
            &dir,
            &[adapter("Ethernet 3", &["192.168.42.129"], true), adapter("vEthernet (WSL)", &[], false), adapter("Old", &["127.0.0.1", "0:0:0:0:0:0:0:1"], true)],
            true,
        )
        .unwrap();
        assert_eq!(saved(), vec![adapter("Ethernet 3", &["192.168.42.129"], true)], "адаптеры без DNS и с нашим DNS в бэкап не попадают");
        // второй заход: исходные серверы не перезаписываются, новый адаптер дописывается
        backup_dns(&dir, &[adapter("Ethernet 3", &["127.0.0.1", "::1"], true), adapter("Wi-Fi", &["8.8.8.8"], false)], true).unwrap();
        let saved = saved();
        assert_eq!(saved.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["Ethernet 3", "Wi-Fi"]);
        assert_eq!(saved[0].dns, ["192.168.42.129"]);
        assert_eq!(saved[1].dns, ["8.8.8.8"]);
        assert!(!saved[1].dhcp, "вручную заданный DNS записан как статический");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_backup_is_moved_aside_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("sentor-adsdns-corrupt-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = paths::adsdns_backup_file(&dir);
        std::fs::write(&path, b"{broken").unwrap();
        backup_dns(&dir, &[adapter("Wi-Fi", &["8.8.8.8"], false)], true).unwrap();
        let corrupt: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("ads_dns_backup.json.corrupt-"))
            .collect();
        assert_eq!(corrupt.len(), 1, "повреждённый бэкап отложен, а не перезаписан");
        assert_eq!(std::fs::read(&corrupt[0]).unwrap(), b"{broken");
        let saved: Vec<AdapterDns> = parse_backup(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved, vec![adapter("Wi-Fi", &["8.8.8.8"], false)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_backup_is_restored_from_the_previous_copy() {
        let dir = std::env::temp_dir().join(format!("sentor-adsdns-prev-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = paths::adsdns_backup_file(&dir);
        backup_dns(&dir, &[adapter("Ethernet 3", &["192.168.42.129"], false)], true).unwrap();
        // Вторая запись: текущий валидный файл уходит в прошлую копию
        backup_dns(&dir, &[adapter("Wi-Fi", &["8.8.8.8"], false)], true).unwrap();
        std::fs::write(&path, b"{broken").unwrap();
        let entries = match load_backup(&path).unwrap() {
            BackupLoad::Entries(entries) => entries,
            _ => panic!("ожидались записи из прошлой копии"),
        };
        assert!(entries.iter().any(|a| a.name == "Ethernet 3"), "исходные серверы восстановлены из прошлой копии: {:?}", entries);
        assert!(parse_backup(&std::fs::read(&path).unwrap()).is_ok(), "основной файл снова валиден");
        assert!(std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains(".corrupt-")), "повреждённый файл сохранён");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_accepts_only_a_real_answer_to_our_question() {
        let query = crate::dnsupstream::build_query(crate::dnsengine::SELF_TEST_ID, crate::dnsengine::SELF_TEST_NAME, 1);
        // эхо вопроса без ответа, SERVFAIL и чужой id не доказывают живого резолвера
        let mut empty = query.clone();
        empty[2] = 0x81; // QR=1, RD=1
        empty[3] = 0x80; // RA=1, rcode 0
        assert!(!probe_response_ok(&empty, &query));
        let mut servfail = empty.clone();
        servfail[3] = 0x82;
        assert!(!probe_response_ok(&servfail, &query));
        let mut wrong_id = empty.clone();
        wrong_id[0] ^= 0xff;
        assert!(!probe_response_ok(&wrong_id, &query));
        // настоящий ответ с A-записью
        let mut good = empty;
        good[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        good.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert!(probe_response_ok(&good, &query));
    }
}
