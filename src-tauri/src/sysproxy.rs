// System proxy via Windows registry - port of Go writeSystemProxy/readSystemProxySettings,
// proxyBackup and the stale-cleanup logic (vpn.go).
use std::path::Path;

use serde::{Deserialize, Serialize};

use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};

use crate::logging::log_add;

const INET_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[derive(Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ProxyBackup {
    pub enabled: bool,
    pub server: String,
    // прежний AutoConfigURL (свой PAC пользователя, если был) — возвращаем
    // при отключении системного прокси
    #[serde(default)]
    pub autoconfig: String,
}

// Строковое значение реестра читается динамическим буфером: фиксированные
// 512 u16 обрезали длинный ProxyServer (http=…;https=…;ftp=…), а вызывающий
// принимал пустую строку за «прокси не настроен» и затирал настройку пользователя.
// None — значения нет; Err — реальный сбой чтения (буфер/права/тип).
fn read_reg_string(hk: HKEY, name: &str) -> Result<Option<String>, String> {
    let wide = to_wide(name);
    let mut ty: u32 = 0;
    let mut size: u32 = 0;
    unsafe {
        let status = RegQueryValueExW(hk, wide.as_ptr(), std::ptr::null(), &mut ty, std::ptr::null_mut(), &mut size);
        if status == 2 {
            return Ok(None); // ERROR_FILE_NOT_FOUND: значения нет
        }
        // 0 — размер возвращён; 234 (ERROR_MORE_DATA) допустим на некоторых системах
        if status != 0 && status != 234 {
            return Err(format!("{}: код {}", name, status));
        }
        if size == 0 {
            return Ok(Some(String::new()));
        }
        let mut buf = vec![0u8; size as usize];
        let mut got = size;
        let mut status = RegQueryValueExW(hk, wide.as_ptr(), std::ptr::null(), &mut ty, buf.as_mut_ptr().cast(), &mut got);
        if status == 234 {
            // значение выросло между запросами размера и чтением
            buf.resize(got as usize, 0);
            status = RegQueryValueExW(hk, wide.as_ptr(), std::ptr::null(), &mut ty, buf.as_mut_ptr().cast(), &mut got);
        }
        if status != 0 {
            return Err(format!("{}: код {}", name, status));
        }
        if ty != REG_SZ && ty != REG_EXPAND_SZ {
            return Err(format!("{}: неожиданный тип {}", name, ty));
        }
        let units: Vec<u16> = buf[..got as usize]
            .chunks_exact(2)
            .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
            .collect();
        let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
        Ok(Some(String::from_utf16_lossy(&units[..end])))
    }
}

pub fn read_system_proxy_result() -> Result<(bool, String), String> {
    unsafe {
        let mut hk: HKEY = std::mem::zeroed();
        if RegOpenKeyExW(HKEY_CURRENT_USER, to_wide(INET_KEY).as_ptr(), 0, KEY_QUERY_VALUE, &mut hk) != 0 {
            return Err("реестр прокси не открылся для чтения".into());
        }
        let mut enabled = false;
        let mut v: u32 = 0;
        let mut sz: u32 = 4;
        let mut ty: u32 = 0;
        let status = RegQueryValueExW(hk, to_wide("ProxyEnable").as_ptr(), std::ptr::null(), &mut ty, (&mut v as *mut u32).cast(), &mut sz);
        if status == 0 && ty == REG_DWORD {
            enabled = v == 1;
        } else if status != 0 && status != 2 {
            RegCloseKey(hk);
            return Err(format!("ProxyEnable: код {}", status));
        }
        let server = match read_reg_string(hk, "ProxyServer") {
            Ok(value) => value.unwrap_or_default(),
            Err(error) => {
                RegCloseKey(hk);
                return Err(error);
            }
        };
        RegCloseKey(hk);
        Ok((enabled, server))
    }
}

pub fn read_system_proxy() -> (bool, String) {
    read_system_proxy_result().unwrap_or((false, String::new()))
}

pub fn write_system_proxy(enabled: bool, server: &str) -> Result<(), String> {
    unsafe {
        let mut hk: HKEY = std::mem::zeroed();
        if RegOpenKeyExW(HKEY_CURRENT_USER, to_wide(INET_KEY).as_ptr(), 0, KEY_SET_VALUE, &mut hk) != 0 {
            let msg = "реестр не открылся на запись".to_string();
            log_add("proxy", &msg);
            return Err(msg);
        }
        let mut err: Option<String> = None;
        // Порядок записей важен. Раньше ProxyEnable=1 писался первым: если вторая
        // запись (ProxyServer) падала, оставался ВКЛЮЧЁННЫЙ прокси на старом
        // (мёртвом) сервере, а страж не запускался — интернет ломался до Stop.
        if enabled {
            // сначала сервер, потом включение
            let rs = write_server_value(hk, server);
            if rs != 0 && rs != 2 {
                err = Some(format!("ProxyServer: код {}", rs));
                // не оставляем ProxyEnable=1 на неизвестном сервере
                let off: u32 = 0;
                let _ = RegSetValueExW(hk, to_wide("ProxyEnable").as_ptr(), 0, REG_DWORD, (&off as *const u32).cast(), 4);
            } else {
                let en: u32 = 1;
                let re = RegSetValueExW(hk, to_wide("ProxyEnable").as_ptr(), 0, REG_DWORD, (&en as *const u32).cast(), 4);
                if re != 0 {
                    err = Some(format!("ProxyEnable: код {}", re));
                }
            }
        } else {
            // сначала выключение, потом сервер: не оставляем ProxyEnable=1 на
            // удалённом/старом сервере. Код 2 (нет значения) при удалении —
            // успех: удалить отсутствующее = оно отсутствует.
            let en: u32 = 0;
            let re = RegSetValueExW(hk, to_wide("ProxyEnable").as_ptr(), 0, REG_DWORD, (&en as *const u32).cast(), 4);
            if re != 0 {
                err = Some(format!("ProxyEnable: код {}", re));
            }
            let rs = write_server_value(hk, server);
            if rs != 0 && rs != 2 && err.is_none() {
                err = Some(format!("ProxyServer: код {}", rs));
            }
        }
        RegCloseKey(hk);
        if let Some(e) = err {
            log_add("proxy", &format!("запись реестра не удалась: {}", e));
            return Err(e);
        }
    }
    refresh_wininet();
    Ok(())
}

// Запись ProxyServer: пустая строка = удалить значение (не оставляем наш
// мёртвый 127.0.0.1:10808 после выключения).
unsafe fn write_server_value(hk: HKEY, server: &str) -> u32 {
    if server.is_empty() {
        RegDeleteValueW(hk, to_wide("ProxyServer").as_ptr())
    } else {
        let s = to_wide(server);
        RegSetValueExW(hk, to_wide("ProxyServer").as_ptr(), 0, REG_SZ, s.as_ptr().cast(), (s.len() * 2) as u32)
    }
}

pub fn refresh_wininet() {
    use windows_sys::Win32::Networking::WinInet::InternetSetOptionW;
    unsafe {
        InternetSetOptionW(std::ptr::null_mut(), 39, std::ptr::null_mut(), 0); // INTERNET_OPTION_SETTINGS_CHANGED
        InternetSetOptionW(std::ptr::null_mut(), 37, std::ptr::null_mut(), 0); // INTERNET_OPTION_REFRESH
    }
}

// ---------- AutoConfigURL (свой PAC пользователя) ----------

// byedpi (YouTube-прокси «только youtube/googlevideo») полностью вырезан из
// приложения: его PAC-сервер на 10809 больше никогда не поднимается, поэтому
// наш старый URL в реестре — всегда мёртвый хвост. Константа и проверка
// file:// нужны только для уборки таких хвостов при старте.
pub(crate) const LEGACY_BYEDPI_PAC_URL: &str = "http://127.0.0.1:10809/proxy.pac";

// легаси file:// URL первых сборок byedpi — опознаём и снимаем так же
fn legacy_byedpi_pac_url(tools: &Path, url: &str) -> bool {
    url.eq_ignore_ascii_case(LEGACY_BYEDPI_PAC_URL)
        || url.eq_ignore_ascii_case(&format!(
            "file:///{}/byedpi/proxy.pac",
            tools.display().to_string().replace('\\', "/")
        ))
}

// Чтение AutoConfigURL из того же ключа Internet Settings (REG_SZ; пусто — нет).
pub fn read_autoconfig_result() -> Result<String, String> {
    unsafe {
        let mut hk: HKEY = std::mem::zeroed();
        if RegOpenKeyExW(HKEY_CURRENT_USER, to_wide(INET_KEY).as_ptr(), 0, KEY_QUERY_VALUE, &mut hk) != 0 {
            return Err("реестр прокси не открылся для чтения (AutoConfigURL)".into());
        }
        let value = read_reg_string(hk, "AutoConfigURL");
        RegCloseKey(hk);
        Ok(value?.unwrap_or_default())
    }
}

// Запись AutoConfigURL; пустая строка = удалить значение (код 2 = и так нет).
pub fn write_autoconfig(url: &str) -> Result<(), String> {
    unsafe {
        let mut hk: HKEY = std::mem::zeroed();
        if RegOpenKeyExW(HKEY_CURRENT_USER, to_wide(INET_KEY).as_ptr(), 0, KEY_SET_VALUE, &mut hk) != 0 {
            let msg = "реестр не открылся на запись (AutoConfigURL)".to_string();
            log_add("proxy", &msg);
            return Err(msg);
        }
        let r = if url.is_empty() {
            RegDeleteValueW(hk, to_wide("AutoConfigURL").as_ptr())
        } else {
            let s = to_wide(url);
            RegSetValueExW(hk, to_wide("AutoConfigURL").as_ptr(), 0, REG_SZ, s.as_ptr().cast(), (s.len() * 2) as u32)
        };
        RegCloseKey(hk);
        if r != 0 && r != 2 {
            let msg = format!("AutoConfigURL: код {}", r);
            log_add("proxy", &format!("запись реестра не удалась: {}", msg));
            return Err(msg);
        }
    }
    refresh_wininet();
    Ok(())
}

// restore_pac_if_unchanged — вернуть сохранённый PAC пользователя, только если
// он не менял его сам: в реестре пусто (мы снимали PAC при включении прокси)
// или стоит ровно тот же URL. true = PAC не требует восстановления или
// восстановлен; false = запись/чтение не удались (бэкап стоит сохранить).
fn restore_pac_if_unchanged(tools: &Path, b: &ProxyBackup) -> bool {
    if b.autoconfig.is_empty() || legacy_byedpi_pac_url(tools, &b.autoconfig) {
        return true;
    }
    match read_autoconfig_result() {
        Ok(ac) if ac.is_empty() || ac.eq_ignore_ascii_case(&b.autoconfig) => match write_autoconfig(&b.autoconfig) {
            Ok(()) => true,
            Err(e) => {
                log_add("proxy", &format!("прежний AutoConfigURL не возвращён: {}", e));
                false
            }
        },
        Ok(_) => true, // пользователь поставил свой новый PAC — не трогаем
        Err(e) => {
            log_add("proxy", &format!("AutoConfigURL не прочитан ({}), прежний PAC не возвращён", e));
            false
        }
    }
}

pub fn proxy_backup_path(tools: &Path) -> std::path::PathBuf {
    tools.join("system_proxy_backup.json")
}

// Целостность бэкапа: битый файл (усечённая запись, сбой диска) при
// восстановлении разбираться не будет — настройки пользователя вернутся
// «глушением» вместо возврата. Проверяем перед каждым включением прокси/PAC;
// битый пересоздаём из актуального реестра, но ТОЛЬКО если там сейчас нет
// наших значений (иначе в бэкап попали бы они и восстановить было бы нечего —
// тогда отказываемся включать: fail-safe вместо потери пользовательских настроек).
fn ensure_backup_integrity(tools: &Path) -> bool {
    let path = proxy_backup_path(tools);
    let Ok(data) = std::fs::read(&path) else {
        return true; // файла нет — не битый, создаст вызывающий
    };
    if serde_json::from_slice::<ProxyBackup>(&data).is_ok() {
        return true;
    }
    let _ = std::fs::remove_file(&path);
    let (enabled, server) = match read_system_proxy_result() {
        Ok(value) => value,
        Err(error) => {
            // Сбой чтения нельзя принять за «прокси не настроен»: бэкап с пустой
            // строкой при восстановлении стёр бы настройку пользователя.
            log_add("proxy", &format!("бэкап прокси повреждён, реестр не прочитан ({}); включение отменено", error));
            return false;
        }
    };
    let ac = match read_autoconfig_result() {
        Ok(value) => value,
        Err(error) => {
            log_add("proxy", &format!("бэкап прокси повреждён, AutoConfigURL не прочитан ({}); включение отменено", error));
            return false;
        }
    };
    let low = server.to_lowercase();
    let ours_manual = enabled && (low.starts_with("127.0.0.1:") || low.starts_with("localhost:"));
    // наш легаси byedpi-PAC в реестре бэкапу не нужен: он мёртв навсегда,
    // восстановить его нельзя — хвост снимет cleanup_stale_system_proxy
    let ac = if legacy_byedpi_pac_url(tools, &ac) { String::new() } else { ac };
    if ours_manual {
        log_add("proxy", "бэкап прокси повреждён, в реестре наши значения — включение отменено");
        return false;
    }
    match crate::store::atomic_write_json(&path, &ProxyBackup { enabled, server, autoconfig: ac }) {
        Ok(()) => {
            log_add("proxy", "бэкап прокси повреждён — пересоздан из текущих настроек");
            true
        }
        Err(e) => {
            log_add(
                "proxy",
                &format!("бэкап прокси пересоздать не удалось ({}), включение отменено", e),
            );
            false
        }
    }
}

// setSystemProxy запоминает прежние настройки пользователя один раз, чтобы
// clearSystemProxy вернул именно их, а не просто выключил прокси.
// Возвращает false, если прокси включить не удалось (для логов вызывающего).
pub fn set_system_proxy(tools: &Path, addr: &str) -> bool {
    // A VPN must never back up or compete with the HTTPS monitor's temporary PAC.
    let Some(_guard) = crate::httphttps::prepare_vpn_proxy() else { return false; };
    // битый бэкап чиним/отказываемся ДО включения — без валидного бэкапа
    // восстановить настройки пользователя после отключения было бы нечем
    if !ensure_backup_integrity(tools) {
        return false;
    }
    let path = proxy_backup_path(tools);
    match std::fs::metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Сбой чтения реестра не должен попасть в бэкап пустыми значениями.
            let (enabled, server) = match read_system_proxy_result() {
                Ok(value) => value,
                Err(error) => {
                    log_add("proxy", &format!("реестр прокси не прочитан ({}), прокси НЕ включён", error));
                    return false;
                }
            };
            let autoconfig = match read_autoconfig_result() {
                Ok(value) => value,
                Err(error) => {
                    log_add("proxy", &format!("AutoConfigURL не прочитан ({}), прокси НЕ включён", error));
                    return false;
                }
            };
            // Бэкап обязателен: без него ставить прокси нельзя — исходные
            // настройки пользователя перезаписались бы без шанса на возврат.
            // AutoConfigURL тоже запоминаем: у пользователя может быть свой
            // PAC (корпоративный), его нужно вернуть при отключении.
            if let Err(e) = crate::store::atomic_write_json(
                &path,
                &ProxyBackup { enabled, server, autoconfig },
            ) {
                log_add(
                    "proxy",
                    &format!("бэкап системного прокси не записан ({}), прокси НЕ включён", e),
                );
                return false;
            }
        }
        Err(e) => {
            // Stat упал не из-за отсутствия файла (права/диск) — бэкап
            // создать не удалось, значит включать прокси НЕЛЬЗЯ: исходные
            // настройки пользователя перезаписались бы без шанса на возврат
            log_add(
                "proxy",
                &format!("не удалось проверить бэкап системного прокси ({}), прокси НЕ включён", e),
            );
            return false;
        }
    }
    let ok = write_system_proxy(true, addr).is_ok();
    if ok {
        // AutoConfigURL имеет приоритет над ручным прокси в WinINET: пока PAC
        // задан, трафик может идти мимо туннеля, хотя UI покажет «прокси
        // включён». Снимок PAC уже в бэкапе (выше) — снимаем его.
        match read_autoconfig_result() {
            Ok(ac) if !ac.is_empty() => {
                if let Err(e) = write_autoconfig("") {
                    log_add("proxy", &format!("AutoConfigURL не снят ({}): PAC может перебивать прокси", e));
                }
            }
            Ok(_) => {}
            Err(e) => log_add("proxy", &format!("AutoConfigURL не прочитан ({}), PAC оставлен", e)),
        }
        // прокси реально включён — ставим стража: убьют процесс (диспетчер,
        // крах, антивирус) — он восстановит настройки пользователя из бэкапа
        spawn_proxy_guard(tools);
    }
    ok
}

// ---------- страж системного прокси (переживает force-kill родителя) ----------

// Если Sentor убивают (диспетчер задач/крах/антивирус) при включённом системном
// прокси, graceful-очистка не успевает: в реестре остаётся ProxyEnable=1 на
// мёртвый 127.0.0.1:<порт> — у пользователя «интернет отвалится» до следующего
// запуска Sentor (а если он не запустится вовсе — навсегда). Страж — отдельный
// процесс sentor.exe --proxy-guard: ждёт смерти родителя и восстанавливает
// настройки из бэкапа. Один на жизнь процесса, Job Object'у НЕ назначается —
// обязан пережить родителя.
static PROXY_GUARD_SPAWNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn spawn_proxy_guard(tools: &Path) {
    use std::sync::atomic::Ordering;
    if PROXY_GUARD_SPAWNED.swap(true, Ordering::SeqCst) {
        return; // страж уже ждёт смерти этого же процесса — порты ему не важны
    }
    let Ok(exe) = std::env::current_exe() else {
        // спавн не состоялся — возвращаем флаг, чтобы попытка повторилась
        PROXY_GUARD_SPAWNED.store(false, Ordering::SeqCst);
        return;
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.args([
        "--proxy-guard",
        &std::process::id().to_string(),
        &tools.display().to_string(),
    ]);
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    if cmd.spawn().is_err() {
        // раньше флаг сгорал даже при неудачном спавне — страж больше не
        // поднимался до конца жизни процесса (антивирус зарезал первый запуск
        // → при падении приложения мёртвый прокси оставался навсегда)
        PROXY_GUARD_SPAWNED.store(false, Ordering::SeqCst);
    }
}

// run_proxy_guard — тело стража (sentor.exe --proxy-guard <pid> <toolsDir> [dns]).
// Режимы:
//  - обычный (VPN): ждёт смерти родителя и возвращает ручной ProxyEnable;
//  - dns: ждёт смерти DNS-блокировщика рекламы; умер нештатно (тумблер OFF
//    восстанавливает DNS сам и стражу всё равно) → вернуть DNS адаптеров.
pub fn run_proxy_guard(parent_pid: u32, tools_dir: &str, mode: &str) {
    let tools = Path::new(tools_dir);
    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, INFINITE};
    unsafe {
        let h = OpenProcess(SYNCHRONIZE, 0, parent_pid);
        if !h.is_null() {
            // держим хендл: wait безопасен относительно переиспользования PID
            WaitForSingleObject(h, INFINITE);
            windows_sys::Win32::Foundation::CloseHandle(h);
        }
        // OpenProcess не удался → процесс уже мёртв, чистим немедленно
    }
    if mode == "dns" {
        // DNS-блокировщик умер (крах/taskkill): вернуть исходные DNS адаптеров.
        // После штатного OFF restore уже отработал и здесь просто no-op —
        // restore трогает только адаптеры с НАШИМ 127.0.0.1/::1.
        std::thread::sleep(std::time::Duration::from_millis(500));
        crate::adsdns::restore_dns(tools);
        return;
    }
    // Дать graceful-очистке родителя (если выход был штатным) добежать:
    // прокси уже снят → cleanup увидит «не наш» и выйдет без изменений
    std::thread::sleep(std::time::Duration::from_millis(800));
    // Сначала перехват Happ: его маркер знает точные прежние настройки прокси.
    // Общая уборка ниже считает любой мёртвый 127.0.0.1:* «нашим» и без этого
    // порядка затёрла бы прежний прокси пользователя.
    crate::happcapture::cleanup_stale(tools);
    cleanup_stale_vpn_proxy(tools);
}

// cleanup_stale_vpn_proxy — уборка стража: вернуть ручной
// ProxyEnable/ProxyServer, если там наш мёртвый 127.0.0.1:vpn_local.
pub fn cleanup_stale_vpn_proxy(tools: &Path) {
    let path = proxy_backup_path(tools);
    let ours = format!("127.0.0.1:{}", crate::conn::vpn_local());
    let legacy_ours = format!("localhost:{}", crate::conn::vpn_local());
    let (enabled, server) = match read_system_proxy_result() {
        Ok(value) => value,
        // не прочитали реестр — не трогаем ни реестр, ни бэкап: повторим позже
        Err(_) => return,
    };
    let low = server.to_lowercase();
    // локальный адрес — наш ТОЛЬКО если порт мёртв: живой локальный прокси
    // может быть чужим (Clash/v2rayN на 127.0.0.1:7890), а также это мог быть
    // УЖЕ ПОДНЯТЫЙ прокси нового инстанса — глушить/перезаписывать нельзя
    let our_local = (low.starts_with("127.0.0.1:") || low.starts_with("localhost:"))
        && match server_port(&server) {
            Some(p) => !port_alive(p as i32),
            None => true, // не распарсили — считаем нашим (как раньше)
        };
    let proxy_ours = enabled
        && (server.eq_ignore_ascii_case(&ours) || server.eq_ignore_ascii_case(&legacy_ours) || our_local);
    if !proxy_ours {
        // ручного нашего прокси нет — бэкап больше не актуален. Но PAC мы
        // могли снять сами при включении: возвращаем, если пользователь его
        // не менял (иначе его новый PAC был бы затёрт). При ЖИВОМ чужом
        // ручном прокси PAC не трогаем: он перебил бы его работу (например,
        // уже поднятый прокси нового инстанса Sentor).
        let manual_active = enabled && !server.is_empty();
        let mut pac_ok = true;
        if !manual_active {
            if let Ok(data) = std::fs::read(&path) {
                if let Ok(b) = serde_json::from_slice::<ProxyBackup>(&data) {
                    pac_ok = restore_pac_if_unchanged(tools, &b);
                }
            }
        }
        if pac_ok {
            let _ = std::fs::remove_file(&path);
        }
        refresh_wininet();
        return;
    }
    let Ok(data) = std::fs::read(&path) else {
        // бэкапа нет (старая версия/крах): глушим мёртвый прокси
        let _ = write_system_proxy(false, "");
        refresh_wininet();
        return;
    };
    let Ok(b) = serde_json::from_slice::<ProxyBackup>(&data) else {
        let _ = write_system_proxy(false, "");
        refresh_wininet();
        return;
    };
    let result = if b.enabled {
        write_system_proxy(true, &b.server)
    } else {
        write_system_proxy(false, &b.server)
    };
    if result.is_ok() && restore_pac_if_unchanged(tools, &b) {
        let _ = std::fs::remove_file(&path);
    }
    refresh_wininet();
}

pub fn clear_system_proxy_for(tools: &Path, ours: &str, legacy_ours: &str) {
    let path = proxy_backup_path(tools);
    if let Ok(data) = std::fs::read(&path) {
        match serde_json::from_slice::<ProxyBackup>(&data) {
            Ok(b) => {
                let (enabled, server) = match read_system_proxy_result() {
                    Ok(value) => value,
                    // реестр не прочитан: бэкап оставляем, восстановим позже
                    Err(_) => { refresh_wininet(); return; }
                };
                // Не затираем то, что пользователь поменял вручную: восстанавливаем
                // бэкап только если в реестре всё ещё НАШ адрес.
                let ours_match = server.eq_ignore_ascii_case(ours) || server.eq_ignore_ascii_case(legacy_ours);
                let mut restored = true;
                if ours_match {
                    let result = if enabled {
                        write_system_proxy(b.enabled, &b.server)
                    } else {
                        // Пользователь сам выключил наш прокси: включать его прежний
                        // прокси за него нельзя, но и терять сохранённый ProxyServer
                        // тоже нечестно — возвращаем его строку с ProxyEnable=0
                        write_system_proxy(false, &b.server)
                    };
                    restored = result.is_ok();
                }
                // AutoConfigURL возвращаем, только если пользователь его не менял
                // (см. restore_pac_if_unchanged): иначе его новый PAC был бы затёрт.
                restored &= restore_pac_if_unchanged(tools, &b);
                // Бэкап удаляем, если всё, что пытались восстановить, прошло.
                // Если реестр уже не наш (пользователь сменил настройки), снимок
                // устарел: хранить его нельзя — следующее отключение затёрло бы
                // актуальные настройки пользователя.
                if restored {
                    let _ = std::fs::remove_file(&path);
                }
            }
            // Бэкап не разбирается (битый) — восстанавливать из него нечего
            Err(_) => {
                let _ = std::fs::remove_file(&path);
            }
        }
        refresh_wininet();
        return;
    }
    // Бэкапа нет (старая версия/крах): выключаем только если в реестре
    // действительно наш мёртвый 127.0.0.1:10808.
    let (enabled, server) = read_system_proxy();
    let ours_match = server.eq_ignore_ascii_case(ours) || server.eq_ignore_ascii_case(legacy_ours);
    if enabled && ours_match {
        let _ = write_system_proxy(false, "");
    }
}

pub fn clear_system_proxy(tools: &Path) {
    let legacy = format!("localhost:{}", crate::conn::vpn_local());
    clear_system_proxy_for(tools, &format!("127.0.0.1:{}", crate::conn::vpn_local()), &legacy);
}

// cleanupStaleSystemProxy вызывается при старте: если прошлый процесс упал
// с включённым системным прокси — возвращаем настройки пользователя. Заодно
// снимаем хвост удалённого byedpi: старые сборки ставили его PAC в реестр,
// PAC-сервера (10809) больше не существует, и мёртвый AutoConfigURL ломал бы
// youtube-домены.
pub fn cleanup_stale_system_proxy(tools: &Path) {
    // Сначала остатки перехвата Happ: его маркер хранит настоящие прежние
    // настройки прокси и умеет вернуть их точно, а общая уборка ниже видит
    // мёртвый локальный порт просто «нашим» и могла бы затереть прежний
    // прокси пользователя (или подставить чужой бэкап VPN).
    crate::happcapture::cleanup_stale(tools);
    cleanup_stale_system_proxy_inner(tools);
}

fn cleanup_stale_system_proxy_inner(tools: &Path) {
    let path = proxy_backup_path(tools);
    let ours = format!("127.0.0.1:{}", crate::conn::vpn_local());
    let legacy_ours = format!("localhost:{}", crate::conn::vpn_local());
    let (enabled, server) = match read_system_proxy_result() {
        Ok(value) => value,
        // реестр не прочитан: не глушим и не удаляем бэкап — повторим на следующем старте
        Err(_) => return,
    };
    let ac = match read_autoconfig_result() {
        Ok(value) => value,
        // не знаем PAC: бэкап не удаляем, повторим на следующем старте
        Err(_) => return,
    };
    // Локальный адрес в реестре — наш ТОЛЬКО если порт мёртв: «любой
    // 127.0.0.1:* — наш» глушил чужой работающий прокси (Clash/v2rayN на
    // 127.0.0.1:7890) и уже поднятый прокси нового инстанса. Мёртвый порт =
    // хвост прошлого падения — глушим как раньше.
    let low = server.to_lowercase();
    let our_local = (low.starts_with("127.0.0.1:") || low.starts_with("localhost:"))
        && match server_port(&server) {
            Some(p) => !port_alive(p as i32),
            None => true, // не распарсили — считаем нашим (как раньше)
        };
    let proxy_ours = enabled
        && (server.eq_ignore_ascii_case(&ours) || server.eq_ignore_ascii_case(&legacy_ours) || our_local);
    // PAC удалённого byedpi (http://…10809/proxy.pac и легаси file://):
    // раздача не поднимется ни при каком раскладе — снимаем всегда
    let pac_ours = legacy_byedpi_pac_url(tools, &ac);
    if !proxy_ours && !pac_ours {
        // в реестре ничего нашего — бэкап больше не актуален
        let _ = std::fs::remove_file(&path);
        refresh_wininet();
        return;
    }
    let Ok(data) = std::fs::read(&path) else {
        // бэкапа нет (старая версия/крах): глушим только то, что реально наше
        if proxy_ours {
            let _ = write_system_proxy(false, "");
        }
        if pac_ours {
            let _ = write_autoconfig("");
        }
        refresh_wininet();
        return;
    };
    let Ok(b) = serde_json::from_slice::<ProxyBackup>(&data) else {
        let _ = std::fs::remove_file(&path);
        if proxy_ours {
            let _ = write_system_proxy(false, "");
        }
        if pac_ours {
            let _ = write_autoconfig("");
        }
        refresh_wininet();
        return;
    };
    // Бэкап удаляем только если восстановление реально прошло: при сбое
    // записи (права/политики) файл оставляем — следующий старт повторит
    let mut restored = true;
    if proxy_ours {
        let result = if b.enabled {
            write_system_proxy(true, &b.server)
        } else {
            // Пользователь сам выключил наш прокси: включать его прежний
            // прокси за него нельзя, но и терять сохранённый ProxyServer
            // тоже нечестно — возвращаем его строку с ProxyEnable=0
            write_system_proxy(false, &b.server)
        };
        restored &= result.is_ok();
    }
    if pac_ours {
        // вместо мёртвого byedpi-PAC возвращаем прежний PAC пользователя,
        // если он был сохранён в бэкапе (и это не наш же мёртвый URL)
        let new_ac = if !b.autoconfig.is_empty() && !legacy_byedpi_pac_url(tools, &b.autoconfig) {
            b.autoconfig.clone()
        } else {
            String::new()
        };
        restored &= write_autoconfig(&new_ac).is_ok();
    } else if proxy_ours {
        // Мы сами снимали PAC при включении прокси, а приложение упало до
        // восстановления: возвращаем сохранённый PAC пользователя (если он его
        // не менял).
        restored &= restore_pac_if_unchanged(tools, &b);
    }
    if restored {
        let _ = std::fs::remove_file(&path);
    }
    refresh_wininet();
}

pub fn system_proxy_enabled() -> bool {
    let local = crate::conn::vpn_local();
    let (enabled, server) = read_system_proxy();
    enabled && server_is_ours(&server, local.clamp(1, 65535) as u16)
}

// ---------- помощники распознавания «наших» значений в реестре ----------

// server_is_ours — указывает ли ProxyServer на наш локальный порт. Понимает
// и точный адрес («127.0.0.1:10808», «localhost:10808»), и формат Windows по
// схемам («http=127.0.0.1:10808;https=127.0.0.1:10808») — раньше второй
// формат не распознавался, и UI показывал «прокси выключен» при включённом.
fn server_is_ours(server: &str, port: u16) -> bool {
    let ours = |addr: &str| {
        addr.eq_ignore_ascii_case(&format!("127.0.0.1:{}", port))
            || addr.eq_ignore_ascii_case(&format!("localhost:{}", port))
    };
    let mut any_web = false;
    for part in server.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (scheme, addr) = match part.split_once('=') {
            Some((sch, addr)) => (sch.trim(), addr.trim()),
            None => ("", part),
        };
        // не-web схемы (ftp=, socks=) на HTTP(S)-трафик не влияют
        let web = scheme.is_empty()
            || scheme.eq_ignore_ascii_case("http")
            || scheme.eq_ignore_ascii_case("https");
        if !web {
            continue;
        }
        any_web = true;
        if !ours(addr) {
            return false;
        }
    }
    any_web
}

fn port_alive(port: i32) -> bool {
    let p = port.clamp(1, 65535) as u16;
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], p));
    std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(500)).is_ok()
}

// Порт из ProxyServer («127.0.0.1:10808», «localhost:10808», «h=1.2.3.4:80;...»)
fn server_port(server: &str) -> Option<u16> {
    server.split(';').next()?.rsplit(':').next()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_is_ours_formats() {
        // простые формы
        assert!(server_is_ours("127.0.0.1:10808", 10808));
        assert!(server_is_ours("LOCALHOST:10808", 10808));
        assert!(!server_is_ours("127.0.0.1:7890", 10808));
        assert!(!server_is_ours("", 10808));
        // формат Windows по схемам
        assert!(server_is_ours("http=127.0.0.1:10808;https=127.0.0.1:10808", 10808));
        assert!(server_is_ours("http=127.0.0.1:10808;https=localhost:10808", 10808));
        assert!(!server_is_ours("http=127.0.0.1:10808;https=127.0.0.1:7890", 10808));
        // не-web схемы игнорируются, но хотя бы одна web должна быть
        assert!(server_is_ours("http=127.0.0.1:10808;ftp=1.2.3.4:21", 10808));
        assert!(!server_is_ours("ftp=127.0.0.1:10808", 10808));
    }
}
