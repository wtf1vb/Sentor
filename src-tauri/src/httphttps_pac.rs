//! A per-user WinINET PAC lease. Never replace a user's configured proxy.
use super::{directory, Child, Command, CommandExt, Deserialize, Serialize, Stdio};
use std::sync::Mutex;
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Networking::WinInet::*;
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject, INFINITE};

pub(super) static LOCK: Mutex<()> = Mutex::new(());
const FILE: &str = "active-pac.json";

// Межпроцессная блокировка: LOCK действует только внутри процесса, а запись
// active-pac.json и восстановление PAC идут ещё и из стража/второго экземпляра.
struct IpcLock(HANDLE);

impl IpcLock {
    fn acquire() -> Self {
        let name: Vec<u16> = "Local\\Sentor-Https-Pac-V1\0".encode_utf16().collect();
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            if !handle.is_null() {
                WaitForSingleObject(handle, INFINITE);
            }
            Self(handle)
        }
    }
}

impl Drop for IpcLock {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                ReleaseMutex(self.0);
                CloseHandle(self.0);
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    url: String,
    old_flags: u32,
    old_url: String,
    // pid владельца аренды: второй экземпляр не должен восстанавливать PAC
    // работающего первого; старые записи без поля считаются чужими (0)
    #[serde(default)]
    pid: u32,
}

pub(super) struct Lease {
    url: String,
    guard: Child,
}

pub(super) fn valid(url: &str) -> bool {
    let Some((port, token)) = url.strip_prefix("http://127.0.0.1:")
        .and_then(|s| s.strip_suffix(".pac"))
        .and_then(|s| s.split_once("/sentor-https-")) else { return false; };
    port.parse::<u16>().is_ok_and(|p| p > 0) && token.len() == 32
        && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn options(items: &mut [INTERNET_PER_CONN_OPTIONW]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        dwOptionCount: items.len() as u32, pOptions: items.as_mut_ptr(), ..Default::default()
    }
}

fn current() -> Result<(u32, String), String> {
    let mut items = [INTERNET_PER_CONN_OPTIONW::default(); 2];
    items[0].dwOption = INTERNET_PER_CONN_FLAGS_UI;
    items[1].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
    let mut list = options(&mut items);
    let mut size = list.dwSize;
    unsafe {
        if InternetQueryOptionW(std::ptr::null(), INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&mut list as *mut INTERNET_PER_CONN_OPTION_LISTW).cast(), &mut size) == 0 {
            return Err(format!("Не удалось прочитать настройки прокси Windows: {}", std::io::Error::last_os_error()));
        }
        let p = items[1].Value.pszValue;
        let mut url = String::new();
        if !p.is_null() {
            let mut len = 0;
            while *p.add(len) != 0 { len += 1; }
            url = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
            windows_sys::Win32::Foundation::GlobalFree(p.cast());
        }
        Ok((items[0].Value.dwValue, url))
    }
}

fn set(flags: u32, url: &str) -> Result<(), String> {
    let mut wide = url.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let mut items = [INTERNET_PER_CONN_OPTIONW::default(); 2];
    items[0].dwOption = INTERNET_PER_CONN_FLAGS;
    items[0].Value.dwValue = flags;
    items[1].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
    items[1].Value.pszValue = wide.as_mut_ptr();
    let list = options(&mut items);
    unsafe {
        if InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&list as *const INTERNET_PER_CONN_OPTION_LISTW).cast(), list.dwSize) == 0 {
            return Err(format!("Не удалось изменить автонастройку HTTPS: {}", std::io::Error::last_os_error()));
        }
    }
    crate::sysproxy::refresh_wininet();
    Ok(())
}

fn free(flags: u32, url: &str) -> bool {
    flags == PROXY_TYPE_DIRECT && (url.is_empty() || url == crate::sysproxy::LEGACY_BYEDPI_PAC_URL)
}

// Чужой ручной прокси или чужой PAC пользователя. Свой собственный адрес аренды
// в AutoConfigURL (он там неизбежно появляется после установки) чужим не считается.
fn foreign_proxy_or_pac(proxy_enabled: bool, autoconfig: &str, own_url: &str) -> bool {
    proxy_enabled || (!autoconfig.is_empty() && !autoconfig.eq_ignore_ascii_case(own_url))
}

// Сбой чтения реестра считаем «занято/неизвестно»: нельзя затирать чужой
// ручной прокси или PAC из-за разовой ошибки.
fn manual_proxy_or_pac() -> Result<bool, String> {
    Ok(crate::sysproxy::read_system_proxy_result()?.0
        || !crate::sysproxy::read_autoconfig_result()?.is_empty())
}

impl Lease {
    pub(super) fn acquire(url: String) -> Result<Option<Self>, String> {
        let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _ipc = IpcLock::acquire();
        if !valid(&url) { return Err("Некорректный адрес автонастройки HTTPS".into()); }
        let (old_flags, old_url) = current()?;
        if !free(old_flags, &old_url) || manual_proxy_or_pac().unwrap_or(true) { return Ok(None); }
        let record = Record { url: url.clone(), old_flags, old_url, pid: std::process::id() };
        // Guard is outside the engine Job and restores only this unique URL.
        let mut guard = Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
            .args(["--https-pac-guard", &url])
            .creation_flags(0x08000000).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().map_err(|e| format!("Не удалось запустить восстановление прокси: {e}"))?;
        if let Err(error) = crate::store::atomic_write_json(&directory().join(FILE), &record) {
            // Межпроцессный мьютекс отпускаем ДО ожидания стража: при закрытии
            // stdin страж сам заходит в recover и ждёт этот же мьютекс.
            drop(_lock);
            drop(_ipc);
            guard.stdin.take();
            let _ = guard.wait();
            return Err(error);
        }
        let mut lease = Self { url, guard };
        // Do not overwrite settings changed by the user while the guard started.
        if !matches!(current(), Ok((flags, ref pac)) if flags == old_flags && pac == &record.old_url)
            || manual_proxy_or_pac().unwrap_or(true) {
            drop(_lock);
            // IpcLock тоже ДО drop(lease): иначе Lease::drop будет ждать страж,
            // а страж — этот мьютекс в recover (взаимная блокировка).
            drop(_ipc);
            return Ok(None);
        }
        let result = set(old_flags | PROXY_TYPE_AUTO_PROXY_URL, &lease.url);
        drop(_lock);
        if let Err(error) = result {
            drop(_ipc);
            return Err(error);
        }
        match lease.active() {
            Ok(true) => Ok(Some(lease)),
            Ok(false) => {
                drop(_ipc);
                Err("Windows не применила автонастройку HTTPS".into())
            }
            Err(error) => {
                drop(_ipc);
                Err(error)
            }
        }
    }

    pub(super) fn active(&mut self) -> Result<bool, String> {
        let (flags, url) = current()?;
        // Err чтения реестра не означает «PAC снят»: пусть вызывающий решит по повторам.
        // Наш собственный адрес аренды в AutoConfigURL ручным PAC не считается.
        let proxy_enabled = crate::sysproxy::read_system_proxy_result()?.0;
        let autoconfig = crate::sysproxy::read_autoconfig_result()?;
        if foreign_proxy_or_pac(proxy_enabled, &autoconfig, &self.url) {
            return Ok(false);
        }
        Ok(url == self.url && flags == (PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL)
            && matches!(self.guard.try_wait(), Ok(None)))
    }

}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Err(error) = recover(Some(&self.url)) { crate::logging::log_add("https", &error); }
        self.guard.stdin.take();
        // Страж после закрытия stdin сам снимает наш PAC; ждём его ограниченное
        // время, чтобы зависший страж не вешал выход Sentor и остановку захвата.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while self.guard.try_wait().ok().flatten().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        if self.guard.try_wait().ok().flatten().is_none() {
            let _ = self.guard.kill();
        }
        let _ = self.guard.wait();
    }
}

impl Record {
    fn restoration(&self, flags: u32, url: &str) -> Option<(u32, &str)> {
        // Preserve changes to unrelated flags, including a new manual proxy.
        (url == self.url && valid(url) && free(self.old_flags, &self.old_url))
            .then_some((flags & !PROXY_TYPE_AUTO_PROXY_URL, &self.old_url))
    }
}

pub(super) fn recover(expected: Option<&str>) -> Result<(), String> {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    recover_locked(expected)
}

// PAC-сервер живой? Тогда запись принадлежит работающему экземпляру
// (в т.ч. старой версии без pid) и стартовая уборка не должна её снимать.
fn pac_alive(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://127.0.0.1:") else { return false };
    let Some((port, _)) = rest.split_once('/') else { return false };
    let Ok(port) = port.parse::<u16>() else { return false };
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(300),
    )
    .is_ok()
}

pub(super) fn recover_locked(expected: Option<&str>) -> Result<(), String> {
    // Вызывается и из prepare_vpn_proxy, который держит LOCK: межпроцессная
    // блокировка берётся здесь, чтобы покрыть оба входа.
    let _ipc = IpcLock::acquire();
    let path = directory().join(FILE);
    let data = match std::fs::read(&path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    let lease: Record = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
    if expected.is_some_and(|url| url != lease.url) { return Ok(()); }
    // Стартовая уборка (expected = None) не трогает аренду другого живого
    // экземпляра: иначе второй Sentor выключил бы PAC первому.
    if expected.is_none() && lease.pid != std::process::id() && pac_alive(&lease.url) {
        return Ok(());
    }
    let (flags, url) = current()?;
    if let Some((restore_flags, restore_url)) = lease.restoration(flags, &url) {
        set(restore_flags, restore_url)?;
        if current()?.1 == lease.url { return Err("Windows сохранила адрес остановленного прокси HTTPS".into()); }
    }
    if std::fs::read(&path).ok().as_ref() == Some(&data) { let _ = std::fs::remove_file(path); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn release_preserves_a_new_proxy_or_a_replaced_pac() {
        let lease = Record { old_flags: PROXY_TYPE_DIRECT, old_url: String::new(), pid: 0,
            url: "http://127.0.0.1:52525/sentor-https-0123456789abcdef0123456789abcdef.pac".into() };
        let active = PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL;
        assert_eq!(lease.restoration(active, &lease.url), Some((PROXY_TYPE_DIRECT, "")));
        assert_eq!(lease.restoration(active | PROXY_TYPE_PROXY, &lease.url), Some((PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY, "")));
        assert_eq!(lease.restoration(active, "http://example.org/office.pac"), None);
        assert_eq!(lease.restoration(PROXY_TYPE_DIRECT, ""), None);
        let invalid = Record { old_url: "http://example.org/unrelated.pac".into(), ..lease };
        assert_eq!(invalid.restoration(active, &invalid.url), None);
    }
    #[test]
    fn active_accepts_only_own_pac_without_a_manual_proxy() {
        let own = "http://127.0.0.1:54545/sentor-https-0123456789abcdef0123456789abcdef.pac";
        assert!(!foreign_proxy_or_pac(false, "", own));
        assert!(!foreign_proxy_or_pac(false, own, own));
        assert!(!foreign_proxy_or_pac(false, &own.to_uppercase(), own));
        assert!(foreign_proxy_or_pac(true, "", own));
        assert!(foreign_proxy_or_pac(false, "http://example.org/office.pac", own));
    }
    #[test]
    fn pac_alive_accepts_only_loopback_http_urls() {
        assert!(!pac_alive(""));
        assert!(!pac_alive("http://example.org/proxy.pac"));
        assert!(!pac_alive("https://127.0.0.1:8080/proxy.pac"));
        assert!(!pac_alive("http://127.0.0.1:not-a-port/proxy.pac"));
        assert!(!pac_alive("http://127.0.0.1:8080"));
    }
    #[test]
    fn only_own_loopback_url_and_unconfigured_network_are_eligible() {
        let url = "http://127.0.0.1:54545/sentor-https-0123456789abcdef0123456789abcdef.pac";
        assert!(valid(url));
        for other in [url.replace("127.0.0.1", "192.168.0.1"), url.replace("54545", "0"), format!("{url}?extra")] {
            assert!(!valid(&other));
        }
        assert!(free(PROXY_TYPE_DIRECT, ""));
        assert!(!free(PROXY_TYPE_DIRECT, "http://example.org/office.pac"));
        for flag in [PROXY_TYPE_PROXY, PROXY_TYPE_AUTO_PROXY_URL, PROXY_TYPE_AUTO_DETECT] {
            assert!(!free(PROXY_TYPE_DIRECT | flag, ""));
        }
    }
}
