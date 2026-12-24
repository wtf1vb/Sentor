// Loopback HTTPS proxy with a reversible, HTTPS-only Windows PAC.
// A private CA is generated on this machine. No flows or bodies are written to disk.
#[path = "httphttps_windows.rs"]
mod windows;
#[path = "httphttps_pac.rs"]
mod pac;

use crate::httpdebug::passive;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const VERSION: &str = "12.3.1";
const DOWNLOAD: &str = "https://downloads.mitmproxy.org/12.3.1/mitmproxy-12.3.1-windows-x86_64.zip";
// Pinned digest of the official ZIP, verified before extraction or execution.
const ARCHIVE_SHA256: &str = "336c03e7215876af329f57c44b1b738cfb22cd29dc7cd4c0714f15c7648af829";
const ENGINE_SHA256: &str = "e2f05da6385d8c76c2f5b7b23b5d0f7e2c23483b5ece99fe1f4e3b0c04c5f8b5";
const ADDON: &str = include_str!("https_addon.py");
const LICENSE: &str = include_str!("../assets/https/LICENSE-mitmproxy.txt");
const MAX_EVENT: usize = 196608;
const MAX_FLOWS: usize = 2048;
static CONTROL: Mutex<()> = Mutex::new(());
// Сериализует длинное включение (скачивание движка, диалог сертификата).
// CONTROL остаётся только для коротких переходов состояния.
static ENABLING: Mutex<()> = Mutex::new(());
// Растёт при disable/remove: начатое включение увидит это и не запустит воркер.
static SETUP_EPOCH: AtomicUsize = AtomicUsize::new(0);
static EXITING: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
struct Config {
    enabled: bool,
    autostart: bool,
    thumbprint: String,
    owns_certificate: bool,
}

#[derive(Clone, Serialize)]
pub struct CaptureInfo {
    enabled: bool,
    autostart: bool,
    installed: bool,
    certificate_installed: bool,
    phase: String,
    engine_version: &'static str,
    pid: Option<u32>,
    proxy_port: Option<u16>,
    automatic: bool,
    tls_failures: u64,
    last_tls_error: Option<String>,
    error: Option<String>,
}

struct Worker {
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

struct Runtime {
    config: Config,
    info: CaptureInfo,
    worker: Option<Worker>,
}

// pub(crate): перехват Happ (happcapture.rs) поднимает тот же движок и CA,
// что и HTTPS-захват, чтобы не дублировать версию движка и пути.
pub(crate) fn directory() -> PathBuf {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir).join("Sentor").join("https-capture")
}

pub(crate) fn engine_path(root: &Path) -> PathBuf { root.join(format!("engine-{VERSION}")).join("mitmdump.exe") }
pub(crate) fn certificate_path(root: &Path) -> PathBuf { root.join("ca").join("mitmproxy-ca-cert.cer") }

// Job Object с KILL_ON_JOB_CLOSE для движка Happ-перехвата: привязка с
// проверкой ошибки (тихий сбой оставил бы mitmdump сиротой после краха Sentor).
pub(crate) struct CaptureJob(#[allow(dead_code)] windows::Job);

impl CaptureJob {
    pub(crate) fn attach(child: &Child) -> Result<Self, String> {
        windows::Job::attach(child)
            .map(Self)
            .map_err(|e| format!("Не удалось защитить процесс перехвата: {e}"))
    }
}

fn runtime() -> &'static Mutex<Runtime> {
    static RUNTIME: OnceLock<Mutex<Runtime>> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        let path = directory().join("config.json");
        let (config, error) = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<Config>(&bytes) {
                Ok(config) => (config, None),
                Err(_) => (Config::default(), Some("Настройка HTTPS повреждена. Включи HTTPS заново; сохранённый сертификат не удалён.".into())),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (Config::default(), None),
            Err(error) => (Config::default(), Some(format!("Не удалось прочитать настройку HTTPS: {error}"))),
        };
        Mutex::new(Runtime {
            info: CaptureInfo {
                enabled: config.enabled, autostart: config.autostart,
                installed: engine_path(&directory()).is_file(), certificate_installed: false,
                phase: "off".into(), engine_version: VERSION, pid: None, proxy_port: None, automatic: false,
                tls_failures: 0, last_tls_error: None, error,
            },
            config, worker: None,
        })
    })
}

pub fn state_info() -> CaptureInfo {
    runtime().lock().unwrap_or_else(|e| e.into_inner()).info.clone()
}

pub fn restore_pac() {
    if let Err(error) = pac::recover(None) { crate::logging::log_add("https", &error); }
}

pub fn prepare_vpn_proxy() -> Option<std::sync::MutexGuard<'static, ()>> {
    let guard = pac::LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(error) = pac::recover_locked(None) {
        crate::logging::log_add("https", &error);
        // Не прочитали AutoConfigURL — не знаем, активен ли наш PAC, и менять
        // настройки вслепую нельзя.
        match crate::sysproxy::read_autoconfig_result() {
            Ok(url) if !pac::valid(&url) => {}
            _ => return None,
        }
    }
    Some(guard)
}

pub fn run_pac_guard(url: &str) {
    if !pac::valid(url) { return; }
    let _ = std::io::stdin().read(&mut [0]);
    let _ = pac::recover(Some(url));
}

fn phase(value: &str) {
    let mut runtime = runtime().lock().unwrap_or_else(|e| e.into_inner());
    runtime.info.phase = value.into();
    runtime.info.error = None;
}

fn failure(error: String) {
    crate::logging::log_add("https", &error);
    let mut runtime = runtime().lock().unwrap_or_else(|e| e.into_inner());
    runtime.info.phase = "error".into();
    runtime.info.error = Some(error);
    runtime.info.pid = None;
}

fn save(config: Config) -> Result<(), String> {
    std::fs::create_dir_all(directory()).map_err(|e| e.to_string())?;
    crate::store::atomic_write_json(&directory().join("config.json"), &config)?;
    let mut runtime = runtime().lock().unwrap_or_else(|e| e.into_inner());
    runtime.info.enabled = config.enabled;
    runtime.info.autostart = config.autostart;
    runtime.config = config;
    Ok(())
}

fn file_hash(path: &Path) -> Result<String, String> {
    let mut input = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut digest = Sha256::new();
    let mut bytes = [0u8; 65536];
    loop {
        let count = input.read(&mut bytes).map_err(|e| e.to_string())?;
        if count == 0 { break; }
        digest.update(&bytes[..count]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

// Временные файлы загрузки/распаковки: при ошибке (хеш, место, отмена)
// не оставляем .part, engine.new и архив на диске.
struct TempFiles(Vec<PathBuf>);

impl TempFiles {
    fn disarm(&mut self) { self.0.clear(); }
}

impl Drop for TempFiles {
    fn drop(&mut self) {
        for path in &self.0 { let _ = std::fs::remove_file(path); }
    }
}

fn ensure_engine(root: &Path) -> Result<PathBuf, String> {
    let engine = engine_path(root);
    if engine.is_file() {
        if ENGINE_SHA256 == file_hash(&engine)? { return Ok(engine); }
        // Preserve the unexpected file and fetch the pinned engine again.
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis();
        std::fs::rename(&engine, engine.with_extension(format!("invalid-{stamp}"))).map_err(|e| e.to_string())?;
    }
    phase("downloading");
    let archive = root.join(format!("mitmproxy-{VERSION}.zip.part"));
    let temp = engine.with_extension("new");
    let mut cleanup = TempFiles(vec![archive.clone(), temp.clone()]);
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(20)).timeout(Duration::from_secs(15 * 60))
        .build().map_err(|e| e.to_string())?;
    let mut response = client.get(DOWNLOAD).header("User-Agent", "Sentor-HTTPS/1.1")
        .send().and_then(reqwest::blocking::Response::error_for_status).map_err(|e| format!("Не удалось скачать движок HTTPS: {e}"))?;
    let mut output = std::fs::File::create(&archive).map_err(|e| e.to_string())?;
    let mut copied = 0u64;
    let mut chunk = [0u8; 65536];
    loop {
        if EXITING.load(Ordering::Acquire) { return Err("Загрузка HTTPS отменена при выходе из Sentor".into()); }
        let count = response.read(&mut chunk).map_err(|e| e.to_string())?;
        if count == 0 { break; }
        copied += count as u64;
        if copied > 160 * 1024 * 1024 { break; }
        output.write_all(&chunk[..count]).map_err(|e| e.to_string())?;
    }
    output.sync_all().map_err(|e| e.to_string())?;
    drop(output);
    if copied > 160 * 1024 * 1024 || file_hash(&archive)? != ARCHIVE_SHA256 {
        let _ = std::fs::remove_file(&archive);
        return Err("Контрольная сумма загрузки HTTPS не совпала; файл не запускался".into());
    }
    std::fs::create_dir_all(engine.parent().unwrap()).map_err(|e| e.to_string())?;
    let mut zip = zip::ZipArchive::new(std::fs::File::open(&archive).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let mut entry = zip.by_name("mitmdump.exe").map_err(|e| e.to_string())?;
    if entry.size() > 128 * 1024 * 1024 { return Err("Некорректный размер движка HTTPS".into()); }
    let mut target = std::fs::File::create(&temp).map_err(|e| e.to_string())?;
    std::io::copy(&mut entry, &mut target).map_err(|e| e.to_string())?;
    target.sync_all().map_err(|e| e.to_string())?;
    drop(target);
    if file_hash(&temp)? != ENGINE_SHA256 { return Err("Контрольная сумма движка HTTPS не совпала после распаковки".into()); }
    std::fs::rename(&temp, &engine).map_err(|e| e.to_string())?;
    // temp переименован, архив больше не нужен
    let _ = std::fs::remove_file(&archive);
    cleanup.disarm();
    std::fs::write(engine.parent().unwrap().join("LICENSE-mitmproxy.txt"), LICENSE).map_err(|e| e.to_string())?;
    runtime().lock().unwrap_or_else(|e| e.into_inner()).info.installed = true;
    Ok(engine)
}

fn command(engine: &Path, root: &Path) -> Command {
    let mut command = Command::new(engine);
    command.args(["-q", "--set", &format!("confdir={}", root.join("ca").display()), "-s"])
        .arg(root.join("sentor_addon.py"))
        .creation_flags(0x08000000).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    command
}

fn initialize_ca(engine: &Path, root: &Path) -> Result<(), String> {
    if certificate_path(root).is_file() && root.join("ca").join("mitmproxy-ca.pem").is_file() { return Ok(()); }
    phase("certificate");
    let mut child = command(engine, root).arg("-n").env("SENTOR_HTTPS_INIT_ONLY", "1")
        .spawn().map_err(|e| e.to_string())?;
    let job = match windows::Job::attach(&child) {
        Ok(job) => job,
        Err(error) => { let _ = child.kill(); let _ = child.wait(); return Err(error); }
    };
    let (events, errors) = readers(&mut child);
    let deadline = Instant::now() + Duration::from_secs(75);
    loop {
        // события осушаем, чтобы пайп не заполнился; решение принимаем по файлу
        let _ = events.try_iter().count();
        if EXITING.load(Ordering::Acquire) {
            drop(job);
            let _ = child.kill();
            let _ = child.wait();
            return Err("Создание сертификата HTTPS отменено при выходе из Sentor".into());
        }
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            // Событие `initialized` может не успеть дойти до переполненного/
            // закрытого канала: настоящий признак успеха — файл сертификата.
            // Даём до секунды на его появление после завершения процесса.
            let file_deadline = Instant::now() + Duration::from_secs(1);
            while !certificate_path(root).is_file() && Instant::now() < file_deadline {
                let _ = events.try_iter().count();
                std::thread::sleep(Duration::from_millis(50));
            }
            drop(job);
            let _ = child.wait();
            return if status.success() && certificate_path(root).is_file() { Ok(()) }
                else { Err(format!("Движок HTTPS не создал локальный сертификат. {}", errors.lock().unwrap_or_else(|e| e.into_inner()).trim())) };
        }
        if Instant::now() > deadline {
            drop(job);
            let _ = child.kill();
            let _ = child.wait();
            return Err("Истекло время создания сертификата HTTPS".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

// Строка длиннее лимита: ровно MAX_EVENT+1 байт с завершающим '\n' — это ещё
// корректная строка из MAX_EVENT байт; выбрасывать надо только обрезанную.
fn line_too_long(line: &[u8]) -> bool {
    line.len() > MAX_EVENT && line.last() != Some(&b'\n')
}

fn readers(child: &mut Child) -> (std::sync::mpsc::Receiver<String>, Arc<Mutex<String>>) {
    let (tx, rx) = std::sync::mpsc::sync_channel(256);
    let stdout = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = Vec::new();
            let count = reader.by_ref().take((MAX_EVENT + 1) as u64).read_until(b'\n', &mut line);
            match count {
                Ok(0) | Err(_) => break,
                Ok(_) if line_too_long(&line) => {
                    let mut discard = Vec::new();
                    loop {
                        discard.clear();
                        if reader.by_ref().take(4096).read_until(b'\n', &mut discard).unwrap_or(0) == 0 || discard.last() == Some(&b'\n') { break; }
                    }
                }
                Ok(_) => {
                    if let Ok(line) = String::from_utf8(line) {
                        if line.starts_with("SENTOR_HTTPS ") && tx.send(line).is_err() { break; }
                    }
                }
            }
        }
    });
    let errors = Arc::new(Mutex::new(String::new()));
    let error_output = errors.clone();
    let mut stderr = child.stderr.take().unwrap();
    std::thread::spawn(move || {
        let mut bytes = [0; 2048];
        while let Ok(count) = stderr.read(&mut bytes) {
            if count == 0 { break; }
            let mut errors = error_output.lock().unwrap_or_else(|e| e.into_inner());
            // Keep only a short tail; ordinary flow output is suppressed with -q.
            errors.push_str(&String::from_utf8_lossy(&bytes[..count]));
            if errors.len() > 4096 {
                *errors = errors.chars().rev().take(2048).collect::<String>().chars().rev().collect();
            }
        }
    });
    (rx, errors)
}

pub fn configure(action: &str, parent: usize) -> Result<(), String> {
    if EXITING.load(Ordering::Acquire) { return Err("Sentor завершает работу".into()); }
    let outcome = configure_inner(action, parent);
    if let Err(error) = &outcome {
        if action == "enable" && state_info().phase != "running" {
            failure(error.clone());
        } else {
            crate::logging::log_add("https", error);
            runtime().lock().unwrap_or_else(|e| e.into_inner()).info.error = Some(error.clone());
        }
    }
    outcome
}

fn configure_inner(action: &str, parent: usize) -> Result<(), String> {
    let root = directory();
    let mut config = runtime().lock().unwrap_or_else(|e| e.into_inner()).config.clone();
    match action {
        "enable" => {
            // Скачивание движка (до 15 минут) и модальный мастер Windows идут
            // без CONTROL: иначе параллельное включение и ensure_on_startup
            // ждали бы их всё время. Один enable за раз держит ENABLING.
            let _enabling = ENABLING.lock().unwrap_or_else(|e| e.into_inner());
            let epoch = {
                let _control = CONTROL.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(state_info().phase.as_str(), "running" | "starting" | "checking" | "restarting") { return Ok(()); }
                stop_worker();
                phase("directory");
                SETUP_EPOCH.load(Ordering::SeqCst)
            };
            std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
            windows::protect_directory(&root).map_err(|e| format!("Не удалось настроить каталог HTTPS: {e}"))?;
            std::fs::create_dir_all(root.join("ca")).map_err(|e| e.to_string())?;
            std::fs::write(root.join("sentor_addon.py"), ADDON).map_err(|e| e.to_string())?;
            let engine = ensure_engine(&root)?;
            if EXITING.load(Ordering::Acquire) { return Err("Настройка HTTPS отменена при выходе из Sentor".into()); }
            initialize_ca(&engine, &root)?;
            if EXITING.load(Ordering::Acquire) { return Err("Настройка HTTPS отменена при выходе из Sentor".into()); }
            {
                let _control = CONTROL.lock().unwrap_or_else(|e| e.into_inner());
                if SETUP_EPOCH.load(Ordering::SeqCst) != epoch {
                    return Err("Включение HTTPS отменено другим действием".into());
                }
                phase("certificate_prompt");
            }
            let cert = windows::certificate_with_parent(&certificate_path(&root), "install", &config.thumbprint, parent)?;
            if !cert.installed { return Err("Windows не установила доверенный сертификат HTTPS".into()); }
            let _control = CONTROL.lock().unwrap_or_else(|e| e.into_inner());
            if EXITING.load(Ordering::Acquire) { return Err("Настройка HTTPS отменена при выходе из Sentor".into()); }
            if SETUP_EPOCH.load(Ordering::SeqCst) != epoch {
                return Err("Включение HTTPS отменено другим действием".into());
            }
            // Конфиг перечитываем: за время диалога autostart мог измениться
            let mut fresh = runtime().lock().unwrap_or_else(|e| e.into_inner()).config.clone();
            fresh.owns_certificate |= !cert.already_installed;
            fresh.thumbprint = cert.thumbprint;
            fresh.enabled = true;
            save(fresh)?;
            runtime().lock().unwrap_or_else(|e| e.into_inner()).info.certificate_installed = true;
            start_worker(engine, root);
        }
        "disable" => {
            let _control = CONTROL.lock().unwrap_or_else(|e| e.into_inner());
            SETUP_EPOCH.fetch_add(1, Ordering::SeqCst);
            config.enabled = false;
            stop_worker();
            phase("off");
            save(config)?;
        }
        "remove_certificate" => {
            SETUP_EPOCH.fetch_add(1, Ordering::SeqCst);
            {
                let _control = CONTROL.lock().unwrap_or_else(|e| e.into_inner());
                config.enabled = false;
                stop_worker();
                phase("off");
                save(config.clone())?;
            }
            // Диалог удаления не держит CONTROL: остальные действия не ждут пользователя.
            if !config.thumbprint.is_empty() && certificate_path(&root).is_file() {
                let cert = windows::certificate_with_parent(&certificate_path(&root), "remove", &config.thumbprint, parent)?;
                if cert.installed { return Err("Windows сохранила сертификат HTTPS в доверенном хранилище".into()); }
            }
            let _control = CONTROL.lock().unwrap_or_else(|e| e.into_inner());
            let mut fresh = runtime().lock().unwrap_or_else(|e| e.into_inner()).config.clone();
            fresh.enabled = false;
            fresh.owns_certificate = false;
            save(fresh)?;
            runtime().lock().unwrap_or_else(|e| e.into_inner()).info.certificate_installed = false;
            phase("off");
        }
        "autostart_on" | "autostart_off" => {
            let _control = CONTROL.lock().unwrap_or_else(|e| e.into_inner());
            let enable = action == "autostart_on";
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            windows::autostart(enable, &exe, false)?;
            config.autostart = enable;
            save(config)?;
        }
        _ => return Err("Неизвестное действие HTTPS".into()),
    }
    Ok(())
}

pub fn ensure_on_startup() {
    std::thread::spawn(move || {
        let _control = CONTROL.lock().unwrap_or_else(|e| e.into_inner());
        if EXITING.load(Ordering::Acquire) { return; }
        // Read after taking CONTROL so a concurrent Disable cannot be undone.
        let config = runtime().lock().unwrap_or_else(|e| e.into_inner()).config.clone();
        let result = (|| {
            let root = directory();
            if !config.enabled && !certificate_path(&root).is_file() { return Ok(()); }
            let cert = windows::certificate(&certificate_path(&root), "check", &config.thumbprint)?;
            runtime().lock().unwrap_or_else(|e| e.into_inner()).info.certificate_installed = cert.installed;
            if !config.enabled { return Ok(()); }
            if !cert.installed { return Err("Сертификат HTTPS удалён из доверенных. Нажми «Включить HTTPS», чтобы установить его заново.".into()); }
            std::fs::write(root.join("sentor_addon.py"), ADDON).map_err(|e| e.to_string())?;
            let engine = ensure_engine(&root)?;
            if EXITING.load(Ordering::Acquire) { return Err("Запуск HTTPS отменён при выходе из Sentor".into()); }
            start_worker(engine, root);
            Ok::<(), String>(())
        })();
        if let Err(error) = result { failure(error); }
    });
}

fn stop_worker() {
    let worker = runtime().lock().unwrap_or_else(|e| e.into_inner()).worker.take();
    if let Some(worker) = worker {
        worker.stop.store(true, Ordering::Release);
        let _ = worker.thread.join();
    }
    let mut runtime = runtime().lock().unwrap_or_else(|e| e.into_inner());
    runtime.info.pid = None;
}

pub fn shutdown() {
    EXITING.store(true, Ordering::Release);
    // Do not wait for a download or a Windows certificate dialog during exit.
    // Workers check EXITING before starting, and their Job closes on process exit.
    stop_worker();
}

fn start_worker(engine: PathBuf, root: PathBuf) {
    stop_worker();
    let stop = Arc::new(AtomicBool::new(false));
    let cancel = stop.clone();
    phase("starting");
    let thread = std::thread::spawn(move || {
        let mut attempts = 0;
        loop {
            if cancel.load(Ordering::Acquire) || EXITING.load(Ordering::Acquire) { break; }
            let result = run_engine(&engine, &root, &cancel, true);
            passive::decrypted_interrupted("HTTPS-захват остановлен; создай новое соединение после его запуска");
            if cancel.load(Ordering::Acquire) || EXITING.load(Ordering::Acquire) { break; }
            attempts += 1;
            if let Err(error) = result { failure(error); }
            if attempts >= 3 { break; }
            phase("restarting");
            for _ in 0..20 {
                if cancel.load(Ordering::Acquire) { break; }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    });
    runtime().lock().unwrap_or_else(|e| e.into_inner()).worker = Some(Worker { stop, thread });
}

fn check_proxy(event: &Event, ca: Option<&Path>) -> Result<(), String> {
    if event.proxy_port == 0 || !pac::valid(&event.pac_url) || event.probe_path.len() != 33
        || !event.probe_path.starts_with('/') || !event.probe_path[1..].bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Движок не сообщил корректный адрес проверки HTTPS".into());
    }
    let mut curl = Command::new(PathBuf::from(std::env::var_os("SystemRoot").ok_or("Не найден каталог Windows")?).join("System32/curl.exe"));
    curl.creation_flags(0x08000000).args(["-q", "--noproxy", "", "--proxy", &format!("http://127.0.0.1:{}", event.proxy_port),
        "--max-time", "6", "-sS", "-o", "NUL", "-w", "%{http_code} %{ssl_verify_result}"]);
    if let Some(path) = ca { curl.arg("--cacert").arg(path); }
    let result = curl.arg(format!("https://sentor-check.invalid{}", event.probe_path)).output()
        .map_err(|e| format!("Не удалось запустить проверку HTTPS в Windows: {e}"))?;
    if !result.status.success() || result.stdout != b"204 0" {
        return Err(format!("Windows не подтвердила локальный HTTPS. Настройки сети сохранены. {}",
            String::from_utf8_lossy(&result.stderr).chars().take(320).collect::<String>()));
    }
    Ok(())
}

fn run_engine(engine: &Path, root: &Path, stop: &AtomicBool, automatic: bool) -> Result<(), String> {
    let mut child = command(engine, root).args(["--mode", "regular@127.0.0.1:0", "--set", "ssl_insecure=false",
        "--set", "connection_strategy=lazy", "--set", "upstream_cert=false"])
        .spawn().map_err(|e| format!("Не удалось запустить HTTPS-захват: {e}"))?;
    let job = match windows::Job::attach(&child) {
        Ok(job) => job,
        Err(error) => { let _ = child.kill(); let _ = child.wait(); return Err(format!("Не удалось защитить процесс HTTPS-захвата: {error}")); }
    };
    runtime().lock().unwrap_or_else(|e| e.into_inner()).info.pid = Some(child.id());
    let (events, errors) = readers(&mut child);
    let mut bridge = Bridge::default();
    let begin = Instant::now();
    let mut ready = false;
    let mut lease = None;
    let mut lease_errors = 0u32;
    let mut drop_lease = false;
    let mut checked = Instant::now();
    let mut heartbeat = Instant::now();
    let mut cleanup = Instant::now();
    // Ответы на DNS-вопросы аддона считаются в отдельных потоках: резолвер с
    // таймаутами 2+4 с и flushdns не должны останавливать цикл захвата.
    let (dns_tx, dns_rx) = std::sync::mpsc::channel::<String>();
    let dns_active = Arc::new(AtomicUsize::new(0));
    let outcome = loop {
        if stop.load(Ordering::Acquire) || EXITING.load(Ordering::Acquire) { break Ok(()); }
        match events.recv_timeout(Duration::from_millis(100)) {
            Ok(line) => {
                if let Ok(event) = serde_json::from_str::<Event>(line.trim().trim_start_matches("SENTOR_HTTPS ")) {
                    if event.kind == "ready" && !ready {
                        phase("checking");
                        let ca = certificate_path(root);
                        if let Err(error) = check_proxy(&event, (!automatic).then_some(ca.as_path())) { break Err(error); }
                        if stop.load(Ordering::Acquire) || EXITING.load(Ordering::Acquire) { break Ok(()); }
                        if automatic {
                            match pac::Lease::acquire(event.pac_url) {
                                Ok(value) => lease = value,
                                Err(error) => break Err(error),
                            }
                        }
                        ready = true;
                        heartbeat = Instant::now();
                        let mut state = runtime().lock().unwrap_or_else(|e| e.into_inner());
                        state.info.proxy_port = Some(event.proxy_port);
                        state.info.automatic = lease.is_some();
                        state.info.phase = "running".into();
                    }
                    else if event.kind == "heartbeat" { heartbeat = Instant::now(); }
                    else if event.kind == "startup_error" { break Err(event.message); }
                    // вопрос аддона о блокировке: ответ — одна строка JSON в его stdin.
                    // dns_pass («Разрешить один раз») обрабатывается тем же мостом:
                    // без него аддон ждал ответа 10 с и сообщал «нет ответа от Sentor»
                    else if matches!(event.kind.as_str(), "dns_check" | "dns_allow" | "dns_pass") {
                        // Ответ содержит reply-id, поэтому порядок ответов не важен.
                        // Ограничиваем параллелизм: каждый вопрос ходит в резолвер.
                        const DNS_PARALLEL: usize = 8;
                        if dns_active.fetch_add(1, Ordering::SeqCst) >= DNS_PARALLEL {
                            dns_active.fetch_sub(1, Ordering::SeqCst);
                            // слишком много вопросов разом: не блокируем захват,
                            // отвечаем «не перехватывать» (fail-open)
                            if let Some(input) = child.stdin.as_mut() {
                                let _ = writeln!(input, "{{\"reply\":{}}}", event.id);
                                let _ = input.flush();
                            }
                        } else {
                            let sender = dns_tx.clone();
                            let active = dns_active.clone();
                            let kind = event.kind.clone();
                            let host = event.host.clone();
                            let path = event.path.clone();
                            let token = event.token.clone();
                            let (navigate, id) = (event.navigate, event.id);
                            std::thread::spawn(move || {
                                let ask = crate::dnsblock::Ask { id, host: &host, path: &path, navigate, token: &token };
                                let answer = crate::dnsblock::answer(&kind, &ask);
                                active.fetch_sub(1, Ordering::SeqCst);
                                let _ = sender.send(answer);
                            });
                        }
                    }
                    else { bridge.receive(event); }
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                break Err(format!("Движок HTTPS завершил работу. {}", errors.lock().unwrap_or_else(|e| e.into_inner()).trim()));
            }
            Err(_) => {}
        }
        // готовые ответы DNS-потоков отправляем движку
        while let Ok(answer) = dns_rx.try_recv() {
            if let Some(input) = child.stdin.as_mut() {
                let _ = writeln!(input, "{}", answer);
                let _ = input.flush();
            }
        }
        if !ready && begin.elapsed() > Duration::from_secs(75) { break Err("HTTPS-захват не запустился за 75 секунд".into()); }
        if ready && heartbeat.elapsed() > Duration::from_secs(12) {
            break Err("Движок HTTPS перестал отвечать. Автонастройка снимается.".into());
        }
        if checked.elapsed() >= Duration::from_secs(1) {
            checked = Instant::now();
            if let Some(value) = lease.as_mut() {
                // Временный сбой чтения реестра не означает «PAC снят»:
                // разовый Err раньше выключал автонастройку до перезапуска.
                match value.active() {
                    Ok(true) => lease_errors = 0,
                    Ok(false) => drop_lease = true,
                    Err(_) => {
                        lease_errors += 1;
                        if lease_errors >= 10 { drop_lease = true; }
                    }
                }
            }
            if drop_lease {
                lease = None;
                drop_lease = false;
                runtime().lock().unwrap_or_else(|e| e.into_inner()).info.automatic = false;
            }
        }
        if cleanup.elapsed() >= Duration::from_secs(5) { bridge.cleanup(); cleanup = Instant::now(); }
        match child.try_wait() {
            Ok(Some(status)) => break Err(format!("Движок HTTPS завершился ({status}). {}", errors.lock().unwrap_or_else(|e| e.into_inner()).trim())),
            Err(error) => break Err(error.to_string()),
            Ok(None) => {}
        }
    };
    drop(lease);
    if let Some(mut input) = child.stdin.take() { let _ = input.write_all(b"shutdown\n"); let _ = input.flush(); }
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().ok().flatten().is_none() && Instant::now() < deadline {
        // Drain event output so normal shutdown cannot block on a full pipe.
        while events.try_recv().is_ok() {}
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(job);
    let _ = child.wait();
    let mut state = runtime().lock().unwrap_or_else(|e| e.into_inner());
    state.info.pid = None;
    state.info.automatic = false;
    state.info.proxy_port = None;
    outcome
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Event {
    kind: String,
    // вопрос аддона о блокировке (dns_check/dns_allow)
    id: u64,
    path: String,
    navigate: bool,
    token: String,
    proxy_port: u16,
    pac_url: String,
    probe_path: String,
    upstream: Option<(String, u16)>,
    engine_pid: u32,
    flow: String,
    connection: String,
    peer: Option<(String, u16)>,
    destination: Option<(String, u16)>,
    method: String,
    url: String,
    url_truncated: bool,
    version: String,
    started_at: u64,
    headers: Vec<(String, String)>,
    headers_truncated: bool,
    status: u16,
    request_bytes: u64,
    response_bytes: u64,
    finished_at: u64,
    message: String,
    host: String,
}

struct Tracked {
    generation: u64,
    id: u64,
    request_done: bool,
    request_bytes: u64,
    response_bytes: u64,
    finished_at: Option<u64>,
    last: Instant,
}

#[derive(Default)]
struct Bridge {
    flows: HashMap<String, Tracked>,
    owners: HashMap<String, Option<(u32, String, String)>>,
    // порядок вставки owners: при переполнении вытесняем старейшее соединение,
    // а не очищаем атрибуцию всех живых разом
    owners_order: std::collections::VecDeque<String>,
}

impl Bridge {
    fn cleanup(&mut self) {
        // Lost terminal events must not exhaust the bounded flow map forever.
        self.flows.retain(|_, tracked| {
            if tracked.last.elapsed() < Duration::from_secs(300) { return true; }
            if passive::recording_generation() == Some(tracked.generation) {
                passive::decrypted_partial(tracked.id, "HTTPS-обмен не завершился за время наблюдения");
            }
            false
        });
    }
    fn owner(event: &Event) -> Option<(u32, String, String)> {
        let address = |endpoint: &Option<(String, u16)>| -> Option<SocketAddr> {
            let (ip, port) = endpoint.as_ref()?;
            Some(SocketAddr::new(ip.parse().ok()?, *port))
        };
        crate::trafsys::local_tcp_owner(address(&event.peer)?, address(&event.destination)?)
    }

    fn receive(&mut self, event: Event) {
        match event.kind.as_str() {
            "connection" => {
                if !self.owners.contains_key(&event.connection) {
                    while self.owners.len() >= MAX_FLOWS {
                        let Some(oldest) = self.owners_order.pop_front() else {
                            // порядок потерян (старые записи) — вытесняем произвольное
                            if let Some(key) = self.owners.keys().next().cloned() { self.owners.remove(&key); }
                            continue;
                        };
                        self.owners.remove(&oldest);
                    }
                    self.owners_order.push_back(event.connection.clone());
                }
                self.owners.insert(event.connection.clone(), Self::owner(&event));
            }
            "disconnected" => {
                self.owners.remove(&event.connection);
                self.owners_order.retain(|key| key != &event.connection);
            }
            "upstream" => {
                if let (Some(Some(owner)), Some(local), Some(remote), Some(peer)) = (
                    self.owners.get(&event.connection), event.upstream, event.destination, event.peer,
                ) {
                    if let Ok(ip) = remote.0.parse() {
                        crate::trafsys::proxy_owner(event.engine_pid, local.1, SocketAddr::new(ip, remote.1),
                            owner.clone(), peer.1, event.host);
                    }
                }
            }
            "request" => {
                // HTTP remains handled by the raw observer; exporting only HTTPS
                // prevents duplicate entries for a proxy's upstream HTTP connections.
                if !event.url.starts_with("https://") || event.method.len() > 32 || event.url.len() > 32768 { return; }
                let Some(generation) = passive::recording_generation() else { return; };
                if self.flows.contains_key(&event.flow) { return; }
                if self.flows.len() >= MAX_FLOWS { self.flows.retain(|_, value| value.generation == generation); }
                if self.flows.len() >= MAX_FLOWS {
                    if let Some(oldest) = self.flows.iter().min_by_key(|(_, value)| value.last).map(|(key, _)| key.clone()) {
                        if let Some(old) = self.flows.remove(&oldest) {
                            passive::decrypted_partial(old.id, "Достигнут лимит наблюдаемых HTTPS-запросов");
                        }
                    }
                }
                let owner = self.owners.get(&event.connection).cloned().flatten().or_else(|| Self::owner(&event));
                let note = event.url_truncated.then(|| "Показана часть слишком длинного URL".into());
                let connection = event.peer.as_ref().zip(event.destination.as_ref()).map(|(local, remote)| crate::httpdebug::ConnectionInfo {
                    id: format!("https-{}", event.connection), local_ip: local.0.clone(), local_port: local.1,
                    remote_ip: remote.0.clone(), remote_port: remote.1,
                });
                if let Some(id) = passive::decrypted_request(generation, event.method, event.url, event.version,
                    event.started_at, event.headers, event.headers_truncated, owner, note, connection) {
                    self.flows.insert(event.flow, Tracked { generation, id, request_done: false,
                        request_bytes: 0, response_bytes: 0, finished_at: None, last: Instant::now() });
                }
            }
            "tls_error" => {
                let mut runtime = runtime().lock().unwrap_or_else(|e| e.into_inner());
                runtime.info.tls_failures += 1;
                runtime.info.last_tls_error = Some(format!("{}: {}", event.host, event.message).chars().take(768).collect());
            }
            "request_done" | "response" | "response_done" | "error" => {
                let mut finished = event.kind == "error";
                let tracked = self.flows.get_mut(&event.flow);
                if let Some(tracked) = tracked {
                    tracked.last = Instant::now();
                    if passive::recording_generation() == Some(tracked.generation) {
                        match event.kind.as_str() {
                            "response" if (100..=599).contains(&event.status) => passive::decrypted_response(tracked.id, event.status, event.headers, event.headers_truncated),
                            "request_done" => { tracked.request_done = true; tracked.request_bytes = event.request_bytes; }
                            "response_done" => {
                                tracked.request_bytes = event.request_bytes;
                                tracked.response_bytes = event.response_bytes;
                                tracked.finished_at = Some(event.finished_at);
                            }
                            "error" => passive::decrypted_progress(tracked.id, event.request_bytes, event.response_bytes, None, Some(event.message.chars().take(512).collect())),
                            _ => {}
                        }
                        if event.kind != "error" && event.kind != "response" {
                            finished = tracked.request_done && tracked.finished_at.is_some();
                            passive::decrypted_progress(tracked.id, tracked.request_bytes, tracked.response_bytes,
                                if finished { tracked.finished_at } else { None }, None);
                        }
                    } else {
                        finished = true;
                    }
                }
                if finished { self.flows.remove(&event.flow); }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "httphttps_tests.rs"]
mod tests;
