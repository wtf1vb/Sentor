// incyimport.rs — альтернативный импорт подписок Incy из локальной SQLite-базы.
//
// Штатный перехват подписок работает через системный прокси, но Incy его
// игнорирует (TUN + собственное ядро). Поэтому читаем базу Incy напрямую:
//   • копируем incy.db (+ -wal) во временный каталог, чтобы не мешать Incy;
//   • читаем через системную winsqlite3.dll (без новых зависимостей);
//   • подписки тянем по URL (штатным subfetch) или, если сеть недоступна,
//     собираем серверы из таблицы servers (VLESS / Hysteria2 / Trojan / SS).
// Секреты (URL подписки, uuid/пароли, публичные ключи) не пишем в лог и не
// возвращаем во фронтенд: UI видит только имя, число серверов и протоколы.
use std::collections::BTreeMap;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::json;
use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, HMODULE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

const ORPHAN_ID: &str = "__orphans__";

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_NULL: c_int = 5;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;

// ================= SQLite через системную winsqlite3.dll =================

type Sqlite3 = c_void;
type Sqlite3Stmt = c_void;

struct SqliteApi {
    module: HMODULE,
    open_v2: unsafe extern "system" fn(*const c_char, *mut *mut Sqlite3, c_int, *const c_char) -> c_int,
    close_v2: unsafe extern "system" fn(*mut Sqlite3) -> c_int,
    errmsg: unsafe extern "system" fn(*mut Sqlite3) -> *const c_char,
    prepare_v2: unsafe extern "system" fn(
        *mut Sqlite3,
        *const c_char,
        c_int,
        *mut *mut Sqlite3Stmt,
        *mut *const c_char,
    ) -> c_int,
    step: unsafe extern "system" fn(*mut Sqlite3Stmt) -> c_int,
    finalize: unsafe extern "system" fn(*mut Sqlite3Stmt) -> c_int,
    column_type: unsafe extern "system" fn(*mut Sqlite3Stmt, c_int) -> c_int,
    column_int64: unsafe extern "system" fn(*mut Sqlite3Stmt, c_int) -> i64,
    column_text: unsafe extern "system" fn(*mut Sqlite3Stmt, c_int) -> *const u8,
    column_bytes: unsafe extern "system" fn(*mut Sqlite3Stmt, c_int) -> c_int,
    busy_timeout: unsafe extern "system" fn(*mut Sqlite3, c_int) -> c_int,
}

impl Drop for SqliteApi {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe { FreeLibrary(self.module) };
        }
    }
}

impl SqliteApi {
    fn load() -> Result<Self, String> {
        let lib: Vec<u16> = "winsqlite3.dll\0".encode_utf16().collect();
        // Только системный каталог: иначе DLL можно подменить рядом с exe.
        let module = unsafe {
            LoadLibraryExW(lib.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
        };
        if module.is_null() {
            return Err("не удалось загрузить системную winsqlite3.dll".to_string());
        }
        unsafe {
            macro_rules! sym {
                ($name:literal, $ty:ty) => {{
                    match GetProcAddress(module, concat!($name, "\0").as_ptr()) {
                        Some(proc) => std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(proc),
                        None => {
                            FreeLibrary(module);
                            return Err(format!("в winsqlite3.dll нет функции {}", $name));
                        }
                    }
                }};
            }
            Ok(SqliteApi {
                module,
                open_v2: sym!("sqlite3_open_v2", unsafe extern "system" fn(*const c_char, *mut *mut Sqlite3, c_int, *const c_char) -> c_int),
                close_v2: sym!("sqlite3_close_v2", unsafe extern "system" fn(*mut Sqlite3) -> c_int),
                errmsg: sym!("sqlite3_errmsg", unsafe extern "system" fn(*mut Sqlite3) -> *const c_char),
                prepare_v2: sym!("sqlite3_prepare_v2", unsafe extern "system" fn(*mut Sqlite3, *const c_char, c_int, *mut *mut Sqlite3Stmt, *mut *const c_char) -> c_int),
                step: sym!("sqlite3_step", unsafe extern "system" fn(*mut Sqlite3Stmt) -> c_int),
                finalize: sym!("sqlite3_finalize", unsafe extern "system" fn(*mut Sqlite3Stmt) -> c_int),
                column_type: sym!("sqlite3_column_type", unsafe extern "system" fn(*mut Sqlite3Stmt, c_int) -> c_int),
                column_int64: sym!("sqlite3_column_int64", unsafe extern "system" fn(*mut Sqlite3Stmt, c_int) -> i64),
                column_text: sym!("sqlite3_column_text", unsafe extern "system" fn(*mut Sqlite3Stmt, c_int) -> *const u8),
                column_bytes: sym!("sqlite3_column_bytes", unsafe extern "system" fn(*mut Sqlite3Stmt, c_int) -> c_int),
                busy_timeout: sym!("sqlite3_busy_timeout", unsafe extern "system" fn(*mut Sqlite3, c_int) -> c_int),
            })
        }
    }
}

struct Db {
    conn: *mut Sqlite3,
    api: SqliteApi,
}

impl Db {
    fn open(path: &Path) -> Result<Self, String> {
        let api = SqliteApi::load()?;
        // Путь к временной копии в UTF-8; для не-UTF-8 путей используем lossy.
        let path_str = path.to_string_lossy();
        let c_path = CString::new(path_str.as_bytes()).map_err(|_| "в пути к базе есть NUL".to_string())?;
        let mut conn: *mut Sqlite3 = std::ptr::null_mut();
        let rc = unsafe { (api.open_v2)(c_path.as_ptr(), &mut conn, SQLITE_OPEN_READWRITE, std::ptr::null()) };
        if rc != SQLITE_OK || conn.is_null() {
            let msg = if conn.is_null() {
                format!("код {}", rc)
            } else {
                let p = unsafe { (api.errmsg)(conn) };
                if p.is_null() {
                    format!("код {}", rc)
                } else {
                    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
                }
            };
            if !conn.is_null() {
                unsafe { (api.close_v2)(conn) };
            }
            return Err(format!("не удалось открыть копию базы Incy: {}", msg));
        }
        unsafe { (api.busy_timeout)(conn, 3000) };
        Ok(Db { conn, api })
    }

    fn errmsg(&self) -> String {
        unsafe {
            let p = (self.api.errmsg)(self.conn);
            if p.is_null() {
                "неизвестная ошибка SQLite".to_string()
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        }
    }

    fn prepare(&self, sql: &str) -> Result<Stmt<'_>, String> {
        let c = CString::new(sql).map_err(|_| "SQL содержит NUL".to_string())?;
        let mut raw: *mut Sqlite3Stmt = std::ptr::null_mut();
        let rc = unsafe { (self.api.prepare_v2)(self.conn, c.as_ptr(), -1, &mut raw, std::ptr::null_mut()) };
        if rc != SQLITE_OK || raw.is_null() {
            return Err(format!("SQLite prepare: {}", self.errmsg()));
        }
        Ok(Stmt { db: self, raw })
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        if !self.conn.is_null() {
            unsafe { (self.api.close_v2)(self.conn) };
        }
    }
}

struct Stmt<'a> {
    db: &'a Db,
    raw: *mut Sqlite3Stmt,
}

impl Drop for Stmt<'_> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { (self.db.api.finalize)(self.raw) };
        }
    }
}

impl Stmt<'_> {
    fn step(&self) -> c_int {
        unsafe { (self.db.api.step)(self.raw) }
    }

    fn text(&self, col: c_int) -> String {
        unsafe {
            if (self.db.api.column_type)(self.raw, col) == SQLITE_NULL {
                return String::new();
            }
            let p = (self.db.api.column_text)(self.raw, col);
            if p.is_null() {
                return String::new();
            }
            let n = (self.db.api.column_bytes)(self.raw, col);
            if n <= 0 {
                return String::new();
            }
            String::from_utf8_lossy(std::slice::from_raw_parts(p, n as usize)).into_owned()
        }
    }

    fn int64(&self, col: c_int) -> i64 {
        unsafe {
            if (self.db.api.column_type)(self.raw, col) == SQLITE_NULL {
                0
            } else {
                (self.db.api.column_int64)(self.raw, col)
            }
        }
    }
}

fn table_columns(db: &Db, table: &str) -> Result<Vec<String>, String> {
    let stmt = db.prepare(&format!("PRAGMA table_info(\"{}\")", table))?;
    let mut cols = Vec::new();
    loop {
        match stmt.step() {
            SQLITE_ROW => cols.push(stmt.text(1).to_lowercase()),
            SQLITE_DONE => break,
            _ => return Err(format!("SQLite: {}", db.errmsg())),
        }
    }
    Ok(cols)
}

fn text_expr(cols: &[String], name: &str) -> String {
    if cols.iter().any(|c| c == &name.to_lowercase()) {
        format!("COALESCE(\"{}\", '')", name)
    } else {
        "''".to_string()
    }
}

fn num_expr(cols: &[String], name: &str) -> String {
    if cols.iter().any(|c| c == &name.to_lowercase()) {
        format!("COALESCE(\"{}\", 0)", name)
    } else {
        "0".to_string()
    }
}

// ================= временная копия базы =================

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn copy_db_to_temp(src: &Path) -> Result<(TempDir, PathBuf), String> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("sentor-incy-{}-{}-{}", std::process::id(), stamp, seq));
    std::fs::create_dir_all(&dir).map_err(|e| format!("не удалось создать временный каталог: {}", e))?;
    let tmp = TempDir { path: dir };
    let dst = tmp.path.join("incy.db");
    std::fs::copy(src, &dst).map_err(|e| format!("не удалось скопировать incy.db: {}", e))?;
    // WAL — это тоже часть актуальных данных Incy. -shm не копируем: SQLite
    // перестроит индекс WAL на копии сам.
    let wal_src = PathBuf::from(format!("{}-wal", src.display()));
    if wal_src.is_file() {
        let wal_dst = PathBuf::from(format!("{}-wal", dst.display()));
        if let Err(e) = std::fs::copy(&wal_src, &wal_dst) {
            // без WAL копия может быть старой, но не повреждаем исходник — просто пробуем
            crate::logging::log_add("incy", &format!("не удалось скопировать incy.db-wal: {}", e));
        }
    }
    Ok((tmp, dst))
}

// ================= поиск incy.db =================

fn process_image_path(pid: u32) -> Option<PathBuf> {
    if pid == 0 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
    }
}

fn running_process_paths(exe_name: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let name = String::from_utf16_lossy(&entry.szExeFile);
                let name = name.trim_end_matches('\0');
                if name.eq_ignore_ascii_case(exe_name) {
                    if let Some(p) = process_image_path(entry.th32ProcessID) {
                        out.push(p);
                    }
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

fn incy_db_candidates() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    // 1) запущенный Incy: <папка incy>\config\data\incy.db
    for exe in running_process_paths("incy.exe") {
        if let Some(dir) = exe.parent() {
            add(dir.join("config").join("data").join("incy.db"));
            add(dir.join("data").join("incy.db"));
            if let Some(parent) = dir.parent() {
                add(parent.join("config").join("data").join("incy.db"));
            }
        }
    }
    // 2) типовые пути установки
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local);
        add(base.join("Programs").join("Incy").join("config").join("data").join("incy.db"));
        add(base.join("Incy").join("config").join("data").join("incy.db"));
    }
    if let Ok(roaming) = std::env::var("APPDATA") {
        add(PathBuf::from(roaming).join("Incy").join("config").join("data").join("incy.db"));
    }
    // 3) портативная папка Incy на рабочем столе (в т.ч. Desktop\*\incy)
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let profile = PathBuf::from(profile);
        let desktop = profile.join("Desktop");
        if let Ok(entries) = std::fs::read_dir(&desktop) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                if p.file_name().map(|n| n.to_string_lossy().eq_ignore_ascii_case("incy")).unwrap_or(false) {
                    add(p.join("config").join("data").join("incy.db"));
                }
                add(p.join("incy").join("config").join("data").join("incy.db"));
            }
        }
        add(profile.join("Desktop").join("ves proekt").join("incy").join("config").join("data").join("incy.db"));
        add(profile.join("incy").join("config").join("data").join("incy.db"));
    }
    // 4) рядом с Sentor
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            add(dir.join("incy").join("config").join("data").join("incy.db"));
        }
    }
    out
}

// ================= чтение таблиц =================

#[derive(Clone)]
struct IncySub {
    id: String,
    name: String,
    url: String,
    servers_count: i64,
    is_enabled: bool,
    announce: String,
    web_page_url: String,
    support_url: String,
    upload: i64,
    download: i64,
    total: i64,
    expire: i64,
    order_index: i64,
    created_at: i64,
}

#[derive(Clone, Default)]
struct IncyServer {
    sub_id: String,
    name: String,
    address: String,
    port: i32,
    protocol: String,
    uuid: String,
    password: String,
    method: String,
    flow: String,
    encryption: String,
    network: String,
    security: String,
    sni: String,
    fingerprint: String,
    public_key: String,
    short_id: String,
    spider_x: String,
    path: String,
    host: String,
    service_name: String,
    authority: String,
    alpn: String,
    header_type: String,
    xhttp_mode: String,
    hy2_obfs: String,
    hy2_obfs_password: String,
    full_config: String,
    description: String,
    order_index: i64,
    created_at: i64,
    seq: usize,
}

struct Snapshot {
    subscriptions: Vec<IncySub>,
    servers: Vec<IncyServer>,
}

fn read_subscriptions(db: &Db) -> Result<Vec<IncySub>, String> {
    let cols = table_columns(db, "subscriptions")?;
    if !cols.iter().any(|c| c == "id") || !cols.iter().any(|c| c == "url") {
        return Err("в базе Incy нет ожидаемой таблицы subscriptions".to_string());
    }
    let sql = format!(
        "SELECT {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} FROM \"subscriptions\"",
        text_expr(&cols, "id"),
        text_expr(&cols, "name"),
        text_expr(&cols, "customName"),
        text_expr(&cols, "profileName"),
        text_expr(&cols, "url"),
        num_expr(&cols, "serversCount"),
        num_expr(&cols, "isEnabled"),
        text_expr(&cols, "announce"),
        text_expr(&cols, "webPageURL"),
        text_expr(&cols, "supportURL"),
        num_expr(&cols, "userInfoUpload"),
        num_expr(&cols, "userInfoDownload"),
        num_expr(&cols, "userInfoTotal"),
        num_expr(&cols, "userInfoExpire"),
        num_expr(&cols, "orderIndex"),
        num_expr(&cols, "createdAt"),
    );
    let stmt = db.prepare(&sql)?;
    let mut out = Vec::new();
    loop {
        match stmt.step() {
            SQLITE_ROW => {
                let raw_name = stmt.text(1);
                let custom = stmt.text(2);
                let profile = stmt.text(3);
                let name = [custom.trim(), profile.trim(), raw_name.trim()]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or("Incy")
                    .to_string();
                out.push(IncySub {
                    id: stmt.text(0),
                    name,
                    url: stmt.text(4).trim().to_string(),
                    servers_count: stmt.int64(5),
                    is_enabled: stmt.int64(6) != 0,
                    announce: stmt.text(7),
                    web_page_url: stmt.text(8),
                    support_url: stmt.text(9),
                    upload: stmt.int64(10),
                    download: stmt.int64(11),
                    total: stmt.int64(12),
                    expire: stmt.int64(13),
                    order_index: stmt.int64(14),
                    created_at: stmt.int64(15),
                });
            }
            SQLITE_DONE => break,
            _ => return Err(format!("SQLite чтение subscriptions: {}", db.errmsg())),
        }
    }
    out.sort_by_key(|s| (s.order_index, s.created_at));
    Ok(out)
}

fn read_servers(db: &Db) -> Result<Vec<IncyServer>, String> {
    let cols = table_columns(db, "servers")?;
    if !cols.iter().any(|c| c == "address") || !cols.iter().any(|c| c == "proxyprotocol") {
        return Err("в базе Incy нет ожидаемой таблицы servers".to_string());
    }
    let sql = format!(
        "SELECT {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} FROM \"servers\"",
        text_expr(&cols, "subscriptionId"),
        text_expr(&cols, "name"),
        text_expr(&cols, "address"),
        num_expr(&cols, "port"),
        text_expr(&cols, "proxyProtocol"),
        text_expr(&cols, "uuid"),
        text_expr(&cols, "password"),
        text_expr(&cols, "method"),
        text_expr(&cols, "flow"),
        text_expr(&cols, "encryption"),
        text_expr(&cols, "network"),
        text_expr(&cols, "security"),
        text_expr(&cols, "sni"),
        text_expr(&cols, "fingerprint"),
        text_expr(&cols, "publicKey"),
        text_expr(&cols, "shortId"),
        text_expr(&cols, "spiderX"),
        text_expr(&cols, "path"),
        text_expr(&cols, "host"),
        text_expr(&cols, "serviceName"),
        text_expr(&cols, "authority"),
        text_expr(&cols, "alpn"),
        text_expr(&cols, "headerType"),
        text_expr(&cols, "xhttpMode"),
        text_expr(&cols, "hy2Obfs"),
        text_expr(&cols, "hy2ObfsPassword"),
        text_expr(&cols, "fullConfigJson"),
        text_expr(&cols, "customDescription"),
        num_expr(&cols, "orderIndex"),
        num_expr(&cols, "createdAt"),
    );
    let stmt = db.prepare(&sql)?;
    let mut out = Vec::new();
    let mut seq = 0usize;
    loop {
        match stmt.step() {
            SQLITE_ROW => {
                out.push(IncyServer {
                    sub_id: stmt.text(0),
                    name: stmt.text(1),
                    address: stmt.text(2).trim().to_string(),
                    port: stmt.int64(3) as i32,
                    protocol: stmt.text(4),
                    uuid: stmt.text(5),
                    password: stmt.text(6),
                    method: stmt.text(7),
                    flow: stmt.text(8),
                    encryption: stmt.text(9),
                    network: stmt.text(10),
                    security: stmt.text(11),
                    sni: stmt.text(12),
                    fingerprint: stmt.text(13),
                    public_key: stmt.text(14),
                    short_id: stmt.text(15),
                    spider_x: stmt.text(16),
                    path: stmt.text(17),
                    host: stmt.text(18),
                    service_name: stmt.text(19),
                    authority: stmt.text(20),
                    alpn: stmt.text(21),
                    header_type: stmt.text(22),
                    xhttp_mode: stmt.text(23),
                    hy2_obfs: stmt.text(24),
                    hy2_obfs_password: stmt.text(25),
                    full_config: stmt.text(26),
                    description: stmt.text(27),
                    order_index: stmt.int64(28),
                    created_at: stmt.int64(29),
                    seq,
                });
                seq += 1;
            }
            SQLITE_DONE => break,
            _ => return Err(format!("SQLite чтение servers: {}", db.errmsg())),
        }
    }
    out.sort_by_key(|s| (s.order_index, s.created_at, s.seq));
    Ok(out)
}

fn load_snapshot_from(path: &Path) -> Result<Snapshot, String> {
    let (_tmp, copy) = copy_db_to_temp(path)?;
    let db = Db::open(&copy)?;
    let subscriptions = read_subscriptions(&db)?;
    let servers = read_servers(&db)?;
    Ok(Snapshot { subscriptions, servers })
}

fn open_snapshot() -> Result<(Snapshot, PathBuf), String> {
    let candidates = incy_db_candidates();
    let mut last_err: Option<String> = None;
    for p in candidates {
        if !p.is_file() {
            continue;
        }
        // Incy может писать в базу в момент копирования: пара повторных
        // попыток снимает редкую гонку «битая копия WAL».
        for attempt in 0..3 {
            match load_snapshot_from(&p) {
                Ok(snap) => return Ok((snap, p)),
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 2 {
                        std::thread::sleep(Duration::from_millis(80));
                    }
                }
            }
        }
    }
    match last_err {
        Some(e) => Err(format!("не удалось прочитать базу Incy: {}", e)),
        None => Err(
            "база Incy (incy.db) не найдена. Запусти Incy или запусти Sentor с портативной папкой Incy рядом"
                .to_string(),
        ),
    }
}

fn is_orphan(snap: &Snapshot, server: &IncyServer) -> bool {
    server.sub_id.trim().is_empty()
        || !snap.subscriptions.iter().any(|s| s.id == server.sub_id)
}

fn servers_of<'a>(snap: &'a Snapshot, sub_id: &str) -> Vec<&'a IncyServer> {
    if sub_id == ORPHAN_ID {
        snap.servers.iter().filter(|s| is_orphan(snap, s)).collect()
    } else {
        snap.servers.iter().filter(|s| s.sub_id == sub_id).collect()
    }
}

// ================= сканирование для UI =================

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanSub {
    id: String,
    name: String,
    servers: usize,
    db_rows: usize,
    expected_servers: usize,
    has_url: bool,
    enabled: bool,
    existing: bool,
    protocols: BTreeMap<String, usize>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanResult {
    db_path: String,
    subscriptions: Vec<ScanSub>,
    orphan_servers: usize,
}

fn build_scan(snap: &Snapshot, db_path: &Path, existing_names: &[String]) -> ScanResult {
    let mut subs: Vec<ScanSub> = Vec::new();
    for sub in &snap.subscriptions {
        let rows = servers_of(snap, &sub.id);
        let mut protocols = BTreeMap::new();
        for row in &rows {
            let proto = row.protocol.trim().to_lowercase();
            let proto = if proto.is_empty() { "?".to_string() } else { proto };
            *protocols.entry(proto).or_insert(0usize) += 1;
        }
        let existing = existing_names.iter().any(|n| n.eq_ignore_ascii_case(&sub.name));
        let expected = sub.servers_count.max(0) as usize;
        subs.push(ScanSub {
            id: sub.id.clone(),
            name: sub.name.clone(),
            servers: if rows.is_empty() { expected } else { rows.len() },
            db_rows: rows.len(),
            expected_servers: expected,
            has_url: !sub.url.trim().is_empty(),
            enabled: sub.is_enabled,
            existing,
            protocols,
        });
    }
    let orphans = snap.servers.iter().filter(|s| is_orphan(snap, s)).collect::<Vec<_>>();
    if !orphans.is_empty() {
        let mut protocols = BTreeMap::new();
        for row in &orphans {
            let proto = row.protocol.trim().to_lowercase();
            let proto = if proto.is_empty() { "?".to_string() } else { proto };
            *protocols.entry(proto).or_insert(0usize) += 1;
        }
        let existing = existing_names.iter().any(|n| n.eq_ignore_ascii_case("Incy"));
        subs.push(ScanSub {
            id: ORPHAN_ID.to_string(),
            name: "Incy".to_string(),
            servers: orphans.len(),
            db_rows: orphans.len(),
            expected_servers: orphans.len(),
            has_url: false,
            enabled: true,
            existing,
            protocols,
        });
    }
    ScanResult {
        db_path: db_path.to_string_lossy().into_owned(),
        subscriptions: subs,
        orphan_servers: orphans.len(),
    }
}

#[tauri::command(async)]
pub fn incy_import_scan(
    state: tauri::State<'_, std::sync::Arc<crate::state::AppState>>,
) -> Result<serde_json::Value, String> {
    let (snap, path) = open_snapshot()?;
    let tools = state.tools();
    let existing: Vec<String> = crate::store::load_vpn_subs(&tools)
        .into_iter()
        .map(|s| s.name.to_lowercase())
        .collect();
    let scan = build_scan(&snap, &path, &existing);
    serde_json::to_value(scan).map_err(|e| format!("не удалось собрать список подписок Incy: {}", e))
}

// ================= сборка серверов из базы (фолбэк) =================

fn host_for_url(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]", host)
    } else {
        host.to_string()
    }
}

fn build_uri(
    scheme: &str,
    cred: &str,
    host: &str,
    port: i32,
    name: &str,
    pairs: &[(&str, &str)],
) -> Option<String> {
    if cred.is_empty() || host.trim().is_empty() || !(1..65536).contains(&port) {
        return None;
    }
    let mut u = url::Url::parse(&format!("{}://x@{}:{}", scheme, host_for_url(host.trim()), port)).ok()?;
    u.set_username(cred).ok()?;
    {
        let mut qp = u.query_pairs_mut();
        for (k, v) in pairs {
            let v = v.trim();
            if !v.is_empty() {
                qp.append_pair(k, v);
            }
        }
    }
    let clean_name: String = name.chars().map(|c| if c == '\n' || c == '\r' { ' ' } else { c }).collect();
    u.set_fragment(Some(clean_name.trim()));
    Some(u.to_string())
}

fn non_empty<'a>(primary: &'a str, fallback: &'a str) -> &'a str {
    let p = primary.trim();
    if p.is_empty() {
        fallback.trim()
    } else {
        p
    }
}

// server_link — собирает стандартную ссылку из полей таблицы servers Incy:
// тот же формат, что отдаёт панель подписки (vless://…, hysteria2://… и т.п.).
fn server_link(s: &IncyServer) -> Option<String> {
    let proto = s.protocol.trim().to_ascii_lowercase();
    let host = s.address.trim();
    let port = s.port;
    let name = non_empty(non_empty(&s.name, &s.description), host);
    let network = non_empty(&s.network, "tcp");
    match proto.as_str() {
        "vless" => {
            let encryption = non_empty(&s.encryption, "none");
            let mut pairs: Vec<(&str, &str)> = vec![
                ("encryption", encryption),
                ("type", network),
                ("security", s.security.as_str()),
                ("sni", s.sni.as_str()),
                ("fp", s.fingerprint.as_str()),
                ("pbk", s.public_key.as_str()),
                ("sid", s.short_id.as_str()),
                ("spx", s.spider_x.as_str()),
                ("flow", s.flow.as_str()),
                ("path", s.path.as_str()),
                ("host", s.host.as_str()),
                ("mode", s.xhttp_mode.as_str()),
                ("serviceName", s.service_name.as_str()),
                ("authority", s.authority.as_str()),
                ("alpn", s.alpn.as_str()),
                ("headerType", s.header_type.as_str()),
            ];
            // пустые значения build_uri пропустит сам; чистим только для единообразия
            pairs.retain(|(_, v)| !v.trim().is_empty());
            build_uri("vless", &s.uuid, host, port, name, &pairs)
        }
        "trojan" => {
            let cred = non_empty(&s.password, &s.uuid);
            let security = non_empty(&s.security, "tls");
            let pairs: Vec<(&str, &str)> = vec![
                ("security", security),
                ("sni", s.sni.as_str()),
                ("fp", s.fingerprint.as_str()),
                ("pbk", s.public_key.as_str()),
                ("sid", s.short_id.as_str()),
                ("spx", s.spider_x.as_str()),
                ("flow", s.flow.as_str()),
                ("type", network),
                ("path", s.path.as_str()),
                ("host", s.host.as_str()),
                ("mode", s.xhttp_mode.as_str()),
                ("serviceName", s.service_name.as_str()),
                ("alpn", s.alpn.as_str()),
            ];
            build_uri("trojan", cred, host, port, name, &pairs)
        }
        "hysteria2" | "hy2" => {
            let cred = non_empty(&s.password, &s.uuid);
            let pairs: Vec<(&str, &str)> = vec![
                ("sni", s.sni.as_str()),
                ("fp", s.fingerprint.as_str()),
                ("alpn", s.alpn.as_str()),
                ("obfs", s.hy2_obfs.as_str()),
                ("obfs-password", s.hy2_obfs_password.as_str()),
            ];
            build_uri("hysteria2", cred, host, port, name, &pairs)
        }
        "ss" | "shadowsocks" => {
            use base64::Engine;
            let method = s.method.trim();
            let pass = non_empty(&s.password, &s.uuid);
            if method.is_empty() || pass.is_empty() || host.is_empty() || !(1..65536).contains(&port) {
                return None;
            }
            // SIP002: base64(method:pass) в userinfo. Url::set_username закодировал
            // бы «=» в %3D, а parse_ss декодирует base64 без percent-decode, поэтому
            // собираем строку сразу с URL-safe base64 без паддинга.
            let cred = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(format!("{}:{}", method, pass).as_bytes());
            let clean_name: String = name
                .chars()
                .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
                .collect();
            let mut u = url::Url::parse(&format!(
                "ss://{}@{}:{}",
                cred,
                host_for_url(host),
                port
            ))
            .ok()?;
            u.set_fragment(Some(clean_name.trim()));
            Some(u.to_string())
        }
        _ => None,
    }
}

fn server_to_proxies(tools: &Path, s: &IncyServer) -> Vec<crate::models::VpnProxy> {
    let full = s.full_config.trim();
    if !full.is_empty() {
        let out = crate::subparse::parse_subscription_body(tools, full);
        if !out.is_empty() {
            return out;
        }
        if let Ok(p) = crate::vpnlinks::parse_link(full) {
            return vec![p];
        }
    }
    match server_link(s) {
        Some(link) => match crate::vpnlinks::parse_link(&link) {
            Ok(p) => vec![p],
            Err(e) => {
                // без самой ссылки/секретов: только протокол и причина
                crate::logging::log_add(
                    "incy",
                    &format!("сервер {} не разобран из базы Incy: {}", s.protocol.trim(), e),
                );
                Vec::new()
            }
        },
        None => Vec::new(),
    }
}

// ================= импорт =================

fn url_host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "?".to_string())
}

fn merge_fetched_info(
    info: &mut serde_json::Map<String, serde_json::Value>,
    fetched: &crate::subfetch::SubFetchInfo,
) {
    let text_empty = |map: &serde_json::Map<String, serde_json::Value>, key: &str| {
        map.get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
    };
    if text_empty(info, "title") {
        let t = crate::subparse::sub_maybe_b64(&fetched.profile_title);
        if !t.is_empty() {
            info.insert("title".into(), json!(t));
        }
    }
    if text_empty(info, "announce") {
        let a = crate::subparse::sub_maybe_b64(&fetched.announce);
        if !a.is_empty() {
            info.insert("announce".into(), json!(a));
        } else if !fetched.announce_url.trim().is_empty() {
            info.insert("announce".into(), json!(fetched.announce_url.trim()));
        }
    }
    if text_empty(info, "web_page_url") && !fetched.web_page_url.trim().is_empty() {
        info.insert("web_page_url".into(), json!(fetched.web_page_url.trim()));
    }
    if text_empty(info, "support_url") && !fetched.support_url.trim().is_empty() {
        info.insert("support_url".into(), json!(fetched.support_url.trim()));
    }
    let has_numbers = ["upload", "download", "total", "expire"]
        .iter()
        .any(|k| info.get(*k).and_then(|v| v.as_i64()).unwrap_or(0) > 0);
    if !has_numbers {
        let (up, down, total, expire) = crate::subparse::parse_sub_userinfo(&fetched.userinfo);
        if up > 0 || down > 0 || total > 0 || expire > 0 {
            info.insert("upload".into(), json!(up));
            info.insert("download".into(), json!(down));
            info.insert("total".into(), json!(total));
            info.insert("expire".into(), json!(expire));
        }
    }
}

fn incy_import_impl(
    state: &crate::state::AppState,
    sub_id: &str,
    name_override: Option<&str>,
    mode: Option<&str>,
) -> Result<String, String> {
    let (snap, _path) = open_snapshot()?;
    let sub = if sub_id == ORPHAN_ID {
        None
    } else {
        Some(
            snap.subscriptions
                .iter()
                .find(|s| s.id == sub_id)
                .ok_or_else(|| format!("подписка Incy не найдена в базе (id {})", sub_id))?,
        )
    };
    let rows = servers_of(&snap, sub_id);
    if sub.is_none() && rows.is_empty() {
        return Err("в базе Incy нет серверов без подписки".to_string());
    }
    let default_name = sub.map(|s| s.name.trim()).filter(|s| !s.is_empty()).unwrap_or("Incy");
    let name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_name)
        .trim()
        .to_string();
    let url = sub.map(|s| s.url.trim().to_string()).unwrap_or_default();
    let tools = state.tools();

    let mut info = serde_json::Map::new();
    if let Some(s) = sub {
        if !s.name.trim().is_empty() {
            info.insert("title".into(), json!(s.name.trim()));
        }
        if !s.announce.trim().is_empty() {
            info.insert("announce".into(), json!(s.announce.trim()));
        }
        if !s.web_page_url.trim().is_empty() {
            info.insert("web_page_url".into(), json!(s.web_page_url.trim()));
        }
        if !s.support_url.trim().is_empty() {
            info.insert("support_url".into(), json!(s.support_url.trim()));
        }
        if s.upload > 0 || s.download > 0 || s.total > 0 || s.expire > 0 {
            info.insert("upload".into(), json!(s.upload));
            info.insert("download".into(), json!(s.download));
            info.insert("total".into(), json!(s.total));
            info.insert("expire".into(), json!(s.expire));
        }
    }
    if !url.is_empty() {
        // сохранённый URL даёт рабочее «обновить» даже при импорте из базы
        info.insert("url".into(), json!(url));
    }

    // по умолчанию — только серверы из базы Incy (без сети)
    let mode = mode.unwrap_or("db").trim().to_ascii_lowercase();
    let prefer_db = mode == "db";
    let url_only = mode == "url";
    if url_only && url.is_empty() {
        return Err(format!(
            "{}: у этой подписки нет ссылки — выбери импорт из базы Incy",
            name
        ));
    }
    let host = url_host(&url);
    let mut parsed: Vec<crate::models::VpnProxy> = Vec::new();
    let mut source = "";

    if !prefer_db && !url.is_empty() {
        let st = crate::store::load_vpn_settings(&tools);
        let spoof = crate::subfetch::Spoof::from_settings(&st);
        let fetched = std::cell::RefCell::new(crate::subfetch::SubFetchInfo::default());
        let budget = Some(std::time::Instant::now() + Duration::from_secs(25));
        match crate::subfetch::sub_fetch_content_info(&url, &spoof, 0, Some(&fetched), budget) {
            Ok(body) if !body.trim().is_empty() => {
                parsed = crate::subparse::parse_subscription_body(&tools, &body);
                if !parsed.is_empty() {
                    source = "url";
                    merge_fetched_info(&mut info, &fetched.into_inner());
                } else if url_only {
                    return Err(format!("{}: ссылка Incy вернула нераспознанный ответ", name));
                }
            }
            Ok(_) => {
                if url_only {
                    return Err(format!("{}: ссылка Incy вернула пустой ответ", name));
                }
            }
            Err(e) => {
                if url_only {
                    return Err(format!(
                        "{}: не удалось скачать подписку с хоста {}: {}",
                        name, host, e
                    ));
                }
                crate::logging::log_add(
                    "incy",
                    &format!(
                        "подписка «{}»: не скачалась с хоста {} ({}), беру серверы из базы",
                        name, host, e
                    ),
                );
            }
        }
    }

    if parsed.is_empty() && !url_only {
        let mut from_db = Vec::new();
        for row in &rows {
            from_db.extend(server_to_proxies(&tools, row));
        }
        if from_db.len() < rows.len() {
            crate::logging::log_add(
                "incy",
                &format!(
                    "из базы Incy собрано {} из {} серверов подписки «{}»",
                    from_db.len(),
                    rows.len(),
                    name
                ),
            );
        }
        parsed = from_db;
        source = "db";
    }

    if parsed.is_empty() {
        if rows.is_empty() && url.is_empty() {
            return Err(format!("{}: в базе Incy нет серверов этой подписки", name));
        }
        return Err(format!(
            "{}: не удалось получить серверы ни по ссылке, ни из базы Incy",
            name
        ));
    }

    let result = crate::commands::vpn_import_parsed_impl(
        state,
        parsed,
        &name,
        Some(serde_json::Value::Object(info)),
    );
    match &result {
        Ok(msg) => crate::logging::log_add(
            "incy",
            &format!(
                "импорт «{}» ({}): {}",
                name,
                if source == "url" { "по ссылке" } else { "из базы" },
                msg
            ),
        ),
        Err(e) => crate::logging::log_add("incy", &format!("импорт «{}» не удался: {}", name, e)),
    }
    result
}

#[tauri::command(async)]
pub fn incy_import(
    state: tauri::State<'_, std::sync::Arc<crate::state::AppState>>,
    sub_id: String,
    name: Option<String>,
    mode: Option<String>,
) -> Result<String, String> {
    incy_import_impl(&state, &sub_id, name.as_deref(), mode.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn parse_server(s: &IncyServer) -> crate::models::VpnProxy {
        let link = server_link(s).expect("link");
        crate::vpnlinks::parse_link(&link).expect("parse link")
    }

    #[test]
    fn vless_link_keeps_reality_and_xhttp() {
        let s = IncyServer {
            name: "NL #1".into(),
            address: "example.com".into(),
            port: 443,
            protocol: "VLESS".into(),
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            encryption: "none".into(),
            network: "xhttp".into(),
            security: "reality".into(),
            sni: "www.example.com".into(),
            fingerprint: "firefox".into(),
            public_key: "PUBKEY".into(),
            short_id: "abcd".into(),
            path: "/x".into(),
            host: "cdn.example.com".into(),
            xhttp_mode: "auto".into(),
            ..Default::default()
        };
        let p = parse_server(&s);
        assert_eq!(p.proto, "vless");
        assert_eq!(p.host, "example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.name, "NL #1");
        let e: &HashMap<String, String> = p.extra.as_ref().unwrap();
        assert_eq!(e.get("cred").map(String::as_str), Some("11111111-2222-3333-4444-555555555555"));
        assert_eq!(e.get("security").map(String::as_str), Some("reality"));
        assert_eq!(e.get("pbk").map(String::as_str), Some("PUBKEY"));
        assert_eq!(e.get("sid").map(String::as_str), Some("abcd"));
        assert_eq!(e.get("type").map(String::as_str), Some("xhttp"));
        assert_eq!(e.get("path").map(String::as_str), Some("/x"));
        assert_eq!(e.get("mode").map(String::as_str), Some("auto"));
    }

    #[test]
    fn hysteria2_link_keeps_obfs_and_alpn() {
        let s = IncyServer {
            name: "HY2".into(),
            address: "hy.example.com".into(),
            port: 8443,
            protocol: "HYSTERIA2".into(),
            password: "secret-pass".into(),
            network: "tcp".into(),
            security: "tls".into(),
            sni: "hy.example.com".into(),
            alpn: "h3".into(),
            hy2_obfs: "salamander".into(),
            hy2_obfs_password: "obfs-pass".into(),
            ..Default::default()
        };
        let p = parse_server(&s);
        assert_eq!(p.proto, "hysteria2");
        assert_eq!(p.host, "hy.example.com");
        assert_eq!(p.port, 8443);
        let e: &HashMap<String, String> = p.extra.as_ref().unwrap();
        assert_eq!(e.get("cred").map(String::as_str), Some("secret-pass"));
        assert_eq!(e.get("obfs").map(String::as_str), Some("salamander"));
        assert_eq!(e.get("obfs-password").map(String::as_str), Some("obfs-pass"));
        assert_eq!(e.get("alpn").map(String::as_str), Some("h3"));
        assert_eq!(e.get("sni").map(String::as_str), Some("hy.example.com"));
    }

    #[test]
    fn shadowsocks_link_roundtrip() {
        let s = IncyServer {
            name: "SS".into(),
            address: "ss.example.com".into(),
            port: 8388,
            protocol: "SHADOWSOCKS".into(),
            method: "aes-256-gcm".into(),
            password: "p+w/d=".into(),
            ..Default::default()
        };
        let p = parse_server(&s);
        assert_eq!(p.proto, "ss");
        assert_eq!(p.host, "ss.example.com");
        assert_eq!(p.port, 8388);
        assert_eq!(p.name, "SS");
        let e: &HashMap<String, String> = p.extra.as_ref().unwrap();
        assert_eq!(e.get("method").map(String::as_str), Some("aes-256-gcm"));
        assert_eq!(e.get("cred").map(String::as_str), Some("p+w/d="));
    }

    #[test]
    fn unsupported_protocol_is_skipped() {
        let s = IncyServer {
            address: "a.example.com".into(),
            port: 443,
            protocol: "WIREGUARD".into(),
            ..Default::default()
        };
        assert!(server_link(&s).is_none());
    }

    #[test]
    fn scan_json_has_no_secrets() {
        let snap = Snapshot {
            subscriptions: vec![IncySub {
                id: "sub-1".into(),
                name: "Test".into(),
                url: "https://secret.example/sub?token=TOPSECRET".into(),
                servers_count: 1,
                is_enabled: true,
                announce: String::new(),
                web_page_url: String::new(),
                support_url: String::new(),
                upload: 0,
                download: 0,
                total: 0,
                expire: 0,
                order_index: 0,
                created_at: 1,
            }],
            servers: vec![IncyServer {
                sub_id: "sub-1".into(),
                name: "Node".into(),
                address: "node.example.com".into(),
                port: 443,
                protocol: "VLESS".into(),
                uuid: "SECRET-UUID".into(),
                password: "SECRET-PW".into(),
                public_key: "SECRET-PBK".into(),
                ..Default::default()
            }],
        };
        let scan = build_scan(&snap, Path::new("C:\\incy.db"), &["test".to_string()]);
        let v = serde_json::to_value(&scan).unwrap();
        let text = v.to_string();
        for secret in [
            "TOPSECRET",
            "secret.example",
            "SECRET-UUID",
            "SECRET-PW",
            "SECRET-PBK",
        ] {
            assert!(!text.contains(secret), "секрет попал в результат скана: {}", secret);
        }
        assert_eq!(v["dbPath"], "C:\\incy.db");
        assert_eq!(v["orphanServers"], 0);
        assert_eq!(v["subscriptions"][0]["id"], "sub-1");
        assert_eq!(v["subscriptions"][0]["servers"], 1);
        assert_eq!(v["subscriptions"][0]["dbRows"], 1);
        assert_eq!(v["subscriptions"][0]["hasUrl"], true);
        assert_eq!(v["subscriptions"][0]["existing"], true);
        assert_eq!(v["subscriptions"][0]["protocols"]["vless"], 1);
    }

    // Читает реальную базу Incy, если она есть на машине (в CI тест пропускается):
    // проверяет копирование WAL, winsqlite3 FFI и сборку ссылок для всех строк.
    #[test]
    fn real_incy_db_servers_link_roundtrip_if_present() {
        if !incy_db_candidates().iter().any(|p| p.is_file()) {
            return;
        }
        let (snap, path) = open_snapshot().expect("база Incy должна читаться");
        assert!(path.is_file());
        for s in &snap.servers {
            let proto = s.protocol.trim().to_ascii_lowercase();
            if !matches!(
                proto.as_str(),
                "vless" | "trojan" | "hysteria2" | "hy2" | "ss" | "shadowsocks"
            ) {
                continue;
            }
            let link = server_link(s)
                .unwrap_or_else(|| panic!("не собрана ссылка для протокола {}", proto));
            let p = crate::vpnlinks::parse_link(&link)
                .unwrap_or_else(|e| panic!("не разобрана ссылка протокола {}: {}", proto, e));
            assert_eq!(p.host, s.address);
            assert_eq!(p.port, s.port);
        }
    }
}
