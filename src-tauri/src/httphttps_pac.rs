//! A per-user WinINET PAC lease. Never replace a user's configured proxy.
use super::{directory, Child, Command, CommandExt, Deserialize, Serialize, Stdio};
use std::sync::Mutex;
use windows_sys::Win32::Networking::WinInet::*;

pub(super) static LOCK: Mutex<()> = Mutex::new(());
const FILE: &str = "active-pac.json";

#[derive(Serialize, Deserialize)]
struct Record {
    url: String,
    old_flags: u32,
    old_url: String,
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

impl Lease {
    pub(super) fn acquire(url: String) -> Result<Option<Self>, String> {
        let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !valid(&url) { return Err("Некорректный адрес автонастройки HTTPS".into()); }
        let (old_flags, old_url) = current()?;
        if !free(old_flags, &old_url) || crate::sysproxy::read_system_proxy().0
            || !crate::sysproxy::read_autoconfig().is_empty() { return Ok(None); }
        let record = Record { url: url.clone(), old_flags, old_url };
        // Guard is outside the engine Job and restores only this unique URL.
        let mut guard = Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
            .args(["--https-pac-guard", &url])
            .creation_flags(0x08000000).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().map_err(|e| format!("Не удалось запустить восстановление прокси: {e}"))?;
        if let Err(error) = crate::store::atomic_write_json(&directory().join(FILE), &record) {
            guard.stdin.take();
            let _ = guard.wait();
            return Err(error);
        }
        let mut lease = Self { url, guard };
        // Do not overwrite settings changed by the user while the guard started.
        if !matches!(current(), Ok((flags, ref pac)) if flags == old_flags && pac == &record.old_url)
            || crate::sysproxy::read_system_proxy().0 || !crate::sysproxy::read_autoconfig().is_empty() {
            drop(_lock);
            return Ok(None);
        }
        let result = set(old_flags | PROXY_TYPE_AUTO_PROXY_URL, &lease.url);
        drop(_lock);
        result?;
        if !lease.active()? { return Err("Windows не применила автонастройку HTTPS".into()); }
        Ok(Some(lease))
    }

    pub(super) fn active(&mut self) -> Result<bool, String> {
        let (flags, url) = current()?;
        Ok(url == self.url && flags == (PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL)
            && !crate::sysproxy::read_system_proxy().0 && matches!(self.guard.try_wait(), Ok(None)))
    }

}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Err(error) = recover(Some(&self.url)) { crate::logging::log_add("https", &error); }
        self.guard.stdin.take();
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

pub(super) fn recover_locked(expected: Option<&str>) -> Result<(), String> {
    let path = directory().join(FILE);
    let data = match std::fs::read(&path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    let lease: Record = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
    if expected.is_some_and(|url| url != lease.url) { return Ok(()); }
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
        let lease = Record { old_flags: PROXY_TYPE_DIRECT, old_url: String::new(),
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
