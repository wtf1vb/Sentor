use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, WebviewUrl};

const LOGIN_WINDOW: &str = "pwdtt-vk-login";
const COOKIE_FILE: &str = "vk-account.dpapi";
const LOGIN_PROFILE_DIR: &str = "vk-login-profile";
const LOGIN_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const MAX_COOKIE_BYTES: usize = 16 * 1024;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountStatus {
    pub connected: bool,
    pub login_pending: bool,
    pub message: String,
}

struct LoginProgress {
    generation: u64,
    active: bool,
    message: &'static str,
}

static LOGIN_PROGRESS: Mutex<LoginProgress> = Mutex::new(LoginProgress {
    generation: 0,
    active: false,
    message: "",
});

fn cookie_path(tools: &Path) -> PathBuf {
    crate::paths::pwdtt_dir(tools).join(COOKIE_FILE)
}

fn login_profile_path(tools: &Path) -> PathBuf {
    crate::paths::pwdtt_dir(tools).join(LOGIN_PROFILE_DIR)
}

pub fn cleanup_stale_login_profile(tools: &Path) {
    cleanup_login_profile_after_window(tools.to_path_buf());
}

fn cleanup_login_profile_after_window(tools: PathBuf) {
    let path = login_profile_path(&tools);
    for _ in 0..15 {
        match std::fs::remove_dir_all(&path) {
            Ok(()) => return,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => thread::sleep(Duration::from_millis(250)),
        }
    }
}

pub fn load_session_cookie(tools: &Path) -> Result<Option<String>, String> {
    let path = cookie_path(tools);
    let encrypted = match std::fs::read(&path) {
        Ok(data) => data,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("не удалось прочитать сохранённую сессию VK: {err}")),
    };
    let plain = dpapi_unprotect(&encrypted)?;
    let value = String::from_utf8(plain)
        .map_err(|_| "сохранённая сессия VK повреждена — войдите снова".to_string())?;
    normalize_cookie_header(&value)
        .map(Some)
        .ok_or_else(|| "сохранённая сессия VK повреждена — войдите снова".to_string())
}

pub fn status(tools: &Path) -> AccountStatus {
    let (login_pending, progress_message) = {
        let progress = LOGIN_PROGRESS.lock().unwrap_or_else(|e| e.into_inner());
        (progress.active, progress.message)
    };
    let connected = load_session_cookie(tools).ok().flatten().is_some();
    let message = if login_pending {
        progress_message.to_string()
    } else if connected {
        "Личный аккаунт VK подключён и будет использоваться в WDTT".to_string()
    } else {
        "Личный аккаунт VK не подключён".to_string()
    };
    AccountStatus {
        connected,
        login_pending,
        message,
    }
}

pub fn start_login(app: AppHandle, tools: PathBuf) -> Result<String, String> {
    if let Some(window) = app.get_webview_window(LOGIN_WINDOW) {
        let _ = window.show();
        let _ = window.set_focus();
        return Ok("Окно VK уже открыто — заверши вход в аккаунт".to_string());
    }

    cleanup_stale_login_profile(&tools);
    let profile = login_profile_path(&tools);
    std::fs::create_dir_all(&profile)
        .map_err(|e| format!("не удалось подготовить окно входа VK: {e}"))?;

    let login_url = url::Url::parse("https://vk.ru/").expect("valid VK URL");
    let window =
        tauri::WebviewWindowBuilder::new(&app, LOGIN_WINDOW, WebviewUrl::External(login_url))
            .title("Вход в аккаунт VK")
            .inner_size(540.0, 760.0)
            .min_inner_size(420.0, 560.0)
            .center()
            .data_directory(profile)
            .on_navigation(|url| {
                url.scheme() == "https" && is_vk_login_host(url.host_str().unwrap_or(""))
            })
            .build()
            .map_err(|e| format!("не удалось открыть окно входа VK: {e}"))?;

    let generation = {
        let mut progress = LOGIN_PROGRESS.lock().unwrap_or_else(|e| e.into_inner());
        progress.generation = progress.generation.wrapping_add(1);
        progress.active = true;
        progress.message = "Войди в VK в открывшемся окне; приложение не получает пароль";
        progress.generation
    };
    emit_status(&app, &tools);
    thread::spawn(move || poll_login(app, tools, window, generation));
    Ok("Открылось отдельное окно VK — войди в аккаунт".to_string())
}

pub fn logout(app: &AppHandle, tools: &Path) -> Result<String, String> {
    {
        let mut progress = LOGIN_PROGRESS.lock().unwrap_or_else(|e| e.into_inner());
        progress.generation = progress.generation.wrapping_add(1);
        progress.active = false;
        progress.message = "";
    }
    if let Some(window) = app.get_webview_window(LOGIN_WINDOW) {
        let _ = window.clear_all_browsing_data();
        let _ = window.close();
    }
    let path = cookie_path(tools);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("не удалось удалить сессию VK: {err}")),
    }
    let profile_tools = tools.to_path_buf();
    thread::spawn(move || cleanup_login_profile_after_window(profile_tools));
    emit_status(app, tools);
    Ok("Личный аккаунт VK отключён".to_string())
}

fn poll_login(app: AppHandle, tools: PathBuf, window: tauri::WebviewWindow, generation: u64) {
    let deadline = Instant::now() + LOGIN_TIMEOUT;
    let mut checked_header = String::new();
    let mut last_validation_at = Instant::now();

    loop {
        if !is_current_login(generation) {
            return;
        }
        if Instant::now() >= deadline {
            finish_login(
                &app,
                &tools,
                generation,
                "Время входа истекло — нажми «Войти через VK» ещё раз",
            );
            let _ = window.close();
            cleanup_login_profile_after_window(tools.clone());
            return;
        }

        match cookie_header_from_window(&window) {
            Ok(Some(header))
                if header != checked_header
                    || last_validation_at.elapsed() >= Duration::from_secs(5) =>
            {
                checked_header = header.clone();
                last_validation_at = Instant::now();
                set_login_message(&app, &tools, generation, "Проверяю сессию VK…");
                if validate_session(&header) {
                    match save_session_cookie(&tools, &header) {
                        Ok(()) => {
                            let _ = window.clear_all_browsing_data();
                            finish_login(
                                &app,
                                &tools,
                                generation,
                                "Вход в VK выполнен — WDTT будет использовать личный аккаунт",
                            );
                            let _ = window.close();
                            cleanup_login_profile_after_window(tools.clone());
                            return;
                        }
                        Err(err) => {
                            finish_login(
                                &app,
                                &tools,
                                generation,
                                "Не удалось безопасно сохранить сессию VK",
                            );
                            let _ = window.close();
                            cleanup_login_profile_after_window(tools.clone());
                            crate::logging::log_add(
                                "pwdtt",
                                &format!("VK account session save failed: {err}"),
                            );
                            return;
                        }
                    }
                }
                set_login_message(
                    &app,
                    &tools,
                    generation,
                    "Вход ещё не завершён — подтверди его в окне VK",
                );
            }
            Err(_) => {}
            _ => {}
        }

        thread::sleep(Duration::from_millis(900));
        if app.get_webview_window(LOGIN_WINDOW).is_none() {
            finish_login(
                &app,
                &tools,
                generation,
                "Окно VK закрыто до завершения входа",
            );
            cleanup_login_profile_after_window(tools.clone());
            return;
        }
    }
}

fn cookie_header_from_window(window: &tauri::WebviewWindow) -> Result<Option<String>, String> {
    let urls = ["https://vk.ru/", "https://vk.com/", "https://login.vk.ru/"];
    let mut remixsid = None;
    let mut p_cookie = None;
    for raw_url in urls {
        let url = url::Url::parse(raw_url).expect("valid VK URL");
        let host = url.host_str().unwrap_or_default().to_owned();
        let cookies = window.cookies_for_url(url).map_err(|e| e.to_string())?;
        for cookie in cookies {
            let domain = cookie
                .domain()
                .unwrap_or(host.as_str())
                .trim_start_matches('.')
                .to_ascii_lowercase();
            if !is_vk_login_host(&domain) {
                continue;
            }
            let value = cookie.value();
            if value.is_empty()
                || value.len() > MAX_COOKIE_BYTES
                || value.chars().any(|c| c.is_control() || c == ';')
            {
                continue;
            }
            match cookie.name() {
                "remixsid" => remixsid = Some(value.to_string()),
                "p" => p_cookie = Some(value.to_string()),
                _ => {}
            }
        }
    }
    let Some(remixsid) = remixsid else {
        return Ok(None);
    };
    let mut header = format!("remixsid={remixsid}");
    if let Some(value) = p_cookie {
        header.push_str("; p=");
        header.push_str(&value);
    }
    Ok(Some(header))
}

fn is_vk_login_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    [
        "vk.ru",
        "vk.com",
        "vkuser.net",
        "userapi.com",
        "vkontakte.com",
    ]
    .iter()
    .any(|root| host == *root || host.ends_with(&format!(".{root}")))
}

fn normalize_cookie_header(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > MAX_COOKIE_BYTES || value.chars().any(char::is_control) {
        return None;
    }
    let has_remixsid = value.split(';').any(|part| {
        part.trim()
            .split_once('=')
            .is_some_and(|(name, val)| name.trim() == "remixsid" && !val.trim().is_empty())
    });
    has_remixsid.then(|| value.to_string())
}

fn validate_session(cookie_header: &str) -> bool {
    let client = match reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(client) => client,
        Err(_) => return false,
    };
    let response = client
        .post("https://login.vk.ru/?act=web_token")
        .header(reqwest::header::COOKIE, cookie_header)
        .header(reqwest::header::ORIGIN, "https://vk.ru")
        .header(reqwest::header::REFERER, "https://vk.ru/")
        .form(&[("version", "1"), ("app_id", "6287487")])
        .send();
    let Ok(response) = response else { return false };
    let Ok(value) = response.error_for_status() else {
        return false;
    };
    let Ok(body) = value.json::<serde_json::Value>() else {
        return false;
    };
    body.get("data")
        .and_then(|data| data.get("access_token"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|token| !token.is_empty())
}

fn save_session_cookie(tools: &Path, header: &str) -> Result<(), String> {
    let normalized = normalize_cookie_header(header)
        .ok_or_else(|| "VK не вернул действующую сессию".to_string())?;
    let encrypted = dpapi_protect(normalized.as_bytes())?;
    let path = cookie_path(tools);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("не удалось создать каталог сессии VK: {e}"))?;
    }
    std::fs::write(path, encrypted).map_err(|e| format!("не удалось сохранить сессию VK: {e}"))
}

fn is_current_login(generation: u64) -> bool {
    let progress = LOGIN_PROGRESS.lock().unwrap_or_else(|e| e.into_inner());
    progress.active && progress.generation == generation
}

fn set_login_message(app: &AppHandle, tools: &Path, generation: u64, message: &'static str) {
    {
        let mut progress = LOGIN_PROGRESS.lock().unwrap_or_else(|e| e.into_inner());
        if progress.generation != generation || !progress.active {
            return;
        }
        progress.message = message;
    }
    emit_status(app, tools);
}

fn finish_login(app: &AppHandle, tools: &Path, generation: u64, message: &'static str) {
    {
        let mut progress = LOGIN_PROGRESS.lock().unwrap_or_else(|e| e.into_inner());
        if progress.generation != generation {
            return;
        }
        progress.active = false;
        progress.message = message;
    }
    emit_status(app, tools);
}

fn emit_status(app: &AppHandle, tools: &Path) {
    let _ = app.emit("pwdttVkAccount", status(tools));
}

#[cfg(windows)]
fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    if plain.len() > MAX_COOKIE_BYTES {
        return Err("сессия VK слишком большая".to_string());
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_ptr() as *mut u8,
    };
    let description: Vec<u16> = "Sentor VK account session\0".encode_utf16().collect();
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptProtectData(
            &input,
            description.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(format!(
            "Windows не смог защитить сессию VK (код {})",
            unsafe { windows_sys::Win32::Foundation::GetLastError() }
        ));
    }
    if output.pbData.is_null() || output.cbData == 0 {
        return Err("Windows вернул пустую защищённую сессию VK".to_string());
    }
    let encrypted =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe { windows_sys::Win32::Foundation::LocalFree(output.pbData as _) };
    Ok(encrypted)
}

#[cfg(not(windows))]
fn dpapi_protect(_plain: &[u8]) -> Result<Vec<u8>, String> {
    Err("защищённое хранение аккаунта VK доступно только в Windows-сборке".to_string())
}

#[cfg(windows)]
fn dpapi_unprotect(encrypted: &[u8]) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if encrypted.is_empty() || encrypted.len() > MAX_COOKIE_BYTES * 4 {
        return Err("сохранённая сессия VK повреждена".to_string());
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: encrypted.len() as u32,
        pbData: encrypted.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err("не удалось расшифровать сессию VK — войдите снова".to_string());
    }
    if output.pbData.is_null() || output.cbData == 0 || output.cbData as usize > MAX_COOKIE_BYTES {
        if !output.pbData.is_null() {
            unsafe { windows_sys::Win32::Foundation::LocalFree(output.pbData as _) };
        }
        return Err("сохранённая сессия VK повреждена".to_string());
    }
    let plain =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe { windows_sys::Win32::Foundation::LocalFree(output.pbData as _) };
    Ok(plain)
}

#[cfg(not(windows))]
fn dpapi_unprotect(_encrypted: &[u8]) -> Result<Vec<u8>, String> {
    Err("защищённое хранение аккаунта VK доступно только в Windows-сборке".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_vk_domains_and_rejects_lookalikes() {
        assert!(is_vk_login_host("id.vk.ru"));
        assert!(is_vk_login_host("oauth.vk.com"));
        assert!(!is_vk_login_host("vk.ru.attacker.example"));
        assert!(!is_vk_login_host("attacker-vk.com"));
    }

    #[test]
    fn session_cookie_requires_remixsid_and_rejects_control_chars() {
        assert!(normalize_cookie_header("remixsid=secret; p=flow").is_some());
        assert!(normalize_cookie_header("p=flow").is_none());
        assert!(normalize_cookie_header("remixsid=x\r\nInjected: yes").is_none());
    }

    #[test]
    fn account_cookie_files_are_scoped_to_the_wdtt_store() {
        let tools = Path::new("C:/NetTools");
        assert_eq!(
            cookie_path(tools),
            PathBuf::from("C:/NetTools/wdtt/vk-account.dpapi")
        );
        assert_eq!(
            login_profile_path(tools),
            PathBuf::from("C:/NetTools/wdtt/vk-login-profile")
        );
    }
}
