// JSON store helpers - port of Go atomicWriteJSON/renameBad and the
// load/save functions for proxies, settings, subs, traffic, pwdtt servers.
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{de::DeserializeOwned, Serialize};

use crate::logging::log_add;
use crate::models::{CqsttServer, PwdttServer, TrafficFileState, VpnProxy, VpnSettings, VpnSubscription};

// atomicWriteJSON — запись через tmp + rename: читатель никогда не видит
// полузаписанный файл. Уникальный суффикс tmp защищает от двух параллельных
// писателей одного файла (общий ".tmp" давал rename-ошибку и потерю апдейта),
// sync_all перед rename — данные реально на диске при обрыве питания.
pub fn atomic_write_json<T: Serialize>(path: &Path, v: &T) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let data = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = format!("{}.{}.{}.tmp", path_buf_display(path), std::process::id(), seq);
    let tmp = Path::new(&tmp);
    let write_res = (|| -> Result<(), String> {
        let mut f = std::fs::File::create(tmp)
            .map_err(|e| format!("create {}: {}", tmp.display(), e))?;
        use std::io::Write;
        f.write_all(data.as_bytes()).map_err(|e| format!("write {}: {}", tmp.display(), e))?;
        f.sync_all().map_err(|e| format!("sync {}: {}", tmp.display(), e))
    })();
    if let Err(e) = write_res {
        log_add("vpn", &format!("не удалось записать {}: {}", tmp.display(), e));
        let _ = std::fs::remove_file(tmp);
        return Err(e);
    }
    std::fs::rename(tmp, path).map_err(|e| {
        log_add("vpn", &format!("не удалось заменить {}: {}", path.display(), e));
        let _ = std::fs::remove_file(tmp);
        e.to_string()
    })
}

fn path_buf_display(p: &Path) -> String {
    p.display().to_string()
}

// renameBad — убрать повреждённый json с дороги (.bad-копия).
// Существующую .bad НЕ удаляем: повторное повреждение не должно уничтожать
// последнюю резервную копию — новая копия уходит в .bad.1, .bad.2, ...
pub fn rename_bad(path: &Path) {
    let base = path_buf_display(path) + ".bad";
    let mut target = PathBuf::from(&base);
    let mut n = 0;
    while target.exists() && n < 100 {
        n += 1;
        target = PathBuf::from(format!("{}.{}", base, n));
    }
    if let Err(e) = std::fs::rename(path, &target) {
        log_add("vpn", &format!("не удалось сохранить копию {}: {}", path.display(), e));
    }
}

// Пути, последнее чтение которых упало ВРЕМЕННОЙ ошибкой (файл занят
// антивирусом/другим процессом). Пока флаг стоит, save_* отказывается
// перезаписывать файл: иначе сохранение дефолтов уничтожило бы настройки.
static UNREADABLE: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);

fn with_unreadable<R>(f: impl FnOnce(&mut HashSet<PathBuf>) -> R) -> R {
    let mut g = UNREADABLE.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(HashSet::new))
}

fn mark_unreadable(path: &Path) {
    with_unreadable(|s| {
        s.insert(path.to_path_buf());
    });
}

fn clear_unreadable(path: &Path) {
    with_unreadable(|s| {
        s.remove(path);
    });
}

fn is_unreadable(path: &Path) -> bool {
    with_unreadable(|s| s.contains(path))
}

enum LoadErr {
    Missing,
    Corrupt(String),
    Transient(String),
}

// Кратковременная блокировка файла (антивирус, другой процесс) не должна
// выглядеть как «повреждён»: несколько попыток с паузой и только потом
// временная ошибка. InvalidData (битое содержимое) отличается от прочих I/O.
fn load_json<T: DeserializeOwned>(path: &Path) -> Result<T, LoadErr> {
    let mut last = String::new();
    for attempt in 0..4 {
        match std::fs::read(path) {
            Ok(data) => {
                return serde_json::from_slice(&data).map_err(|e| LoadErr::Corrupt(e.to_string()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(LoadErr::Missing),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                return Err(LoadErr::Corrupt(e.to_string()));
            }
            Err(e) => {
                last = e.to_string();
                if attempt < 3 {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    }
    Err(LoadErr::Transient(last))
}

fn file_label(path: &Path) -> String {
    path.file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string())
}

// Политика загрузки: отсутствует → Default молча; битый JSON → копия .bad и
// Default; временная ошибка чтения → файл НЕ трогаем, помечаем нечитаемым
// (save откажет) и возвращаем Default.
fn load_with_recovery<T: DeserializeOwned + Default>(path: &Path, comp: &str) -> T {
    match load_json::<T>(path) {
        Ok(v) => {
            clear_unreadable(path);
            v
        }
        Err(LoadErr::Missing) => {
            clear_unreadable(path);
            T::default()
        }
        Err(LoadErr::Corrupt(e)) => {
            log_add(comp, &format!("{} повреждён ({}) — сохраняю копию .bad", file_label(path), e));
            rename_bad(path);
            clear_unreadable(path);
            T::default()
        }
        Err(LoadErr::Transient(e)) => {
            log_add(
                comp,
                &format!(
                    "{}: временная ошибка чтения ({}) — файл оставлен как есть, сохранение отключено до успешного чтения",
                    file_label(path),
                    e
                ),
            );
            mark_unreadable(path);
            T::default()
        }
    }
}

fn save_guard(path: &Path) -> Result<(), String> {
    if is_unreadable(path) {
        return Err(format!(
            "{} не читается (занят другим процессом) — сохранение отменено, чтобы не потерять настройки",
            file_label(path)
        ));
    }
    Ok(())
}

// ---------- vpn ----------

pub fn load_vpn_proxies(tools: &Path) -> Vec<VpnProxy> {
    load_with_recovery(&crate::paths::vpn_proxies_path(tools), "vpn")
}

pub fn save_vpn_proxies(tools: &Path, list: &[VpnProxy]) -> Result<(), String> {
    let _ = std::fs::create_dir_all(crate::paths::vpn_dir(tools));
    let path = crate::paths::vpn_proxies_path(tools);
    save_guard(&path)?;
    let r = atomic_write_json(&path, &list.to_vec());
    if r.is_ok() {
        clear_unreadable(&path);
    }
    r
}

pub fn load_vpn_settings(tools: &Path) -> VpnSettings {
    load_with_recovery::<VpnSettings>(&crate::paths::vpn_settings_path(tools), "vpn").normalize()
}

pub fn save_vpn_settings(tools: &Path, s: &VpnSettings) -> Result<(), String> {
    let _ = std::fs::create_dir_all(crate::paths::vpn_dir(tools));
    let path = crate::paths::vpn_settings_path(tools);
    save_guard(&path)?;
    let r = atomic_write_json(&path, s);
    if r.is_ok() {
        clear_unreadable(&path);
    }
    r
}

pub fn load_vpn_subs(tools: &Path) -> Vec<VpnSubscription> {
    load_with_recovery(&crate::paths::vpn_subs_path(tools), "vpn")
}

pub fn save_vpn_subs(tools: &Path, list: &[VpnSubscription]) -> Result<(), String> {
    let _ = std::fs::create_dir_all(crate::paths::vpn_dir(tools));
    let path = crate::paths::vpn_subs_path(tools);
    save_guard(&path)?;
    let r = atomic_write_json(&path, &list.to_vec());
    if r.is_ok() {
        clear_unreadable(&path);
    }
    r
}

// ---------- traffic ----------

// loadTrafficTotals: новый формат TrafficFileState, старый — map[string]uint64.
// Возвращает (totals, relay_pid, relay_prev); relay_pid = -1 для старого формата.
pub fn load_traffic_totals(tools: &Path) -> (HashMap<String, u64>, i32, u64) {
    let mut totals: HashMap<String, u64> = HashMap::new();
    totals.insert("telegram".into(), 0);
    let path = crate::paths::traffic_file(tools);
    let Ok(data) = std::fs::read(&path) else {
        return (totals, 0, 0);
    };
    match serde_json::from_slice::<TrafficFileState>(&data) {
        Ok(st) => {
            let mut relay_pid = st.relay_pid.unwrap_or(0);
            let relay_prev = st.relay_bytes.unwrap_or(0);
            totals.insert("telegram".into(), st.telegram);
            // Файл старого формата: relayPid/relayBytes ещё не сохранялись.
            if st.telegram > 0 && (st.version.unwrap_or(0) == 0 || st.relay_pid.unwrap_or(0) == 0) {
                relay_pid = -1;
            }
            (totals, relay_pid, relay_prev)
        }
        Err(_) => {
            // Совсем старый формат — просто map[string]uint64.
            if let Ok(old) = serde_json::from_slice::<HashMap<String, u64>>(&data) {
                let telegram = old.get("telegram").copied().unwrap_or(0);
                totals.extend(old);
                let mut relay_pid = 0;
                if telegram > 0 {
                    relay_pid = -1;
                }
                return (totals, relay_pid, 0);
            }
            (totals, 0, 0)
        }
    }
}

pub fn save_traffic_totals(tools: &Path, telegram: u64, relay_pid: i32, relay_prev: u64) {
    let st = TrafficFileState {
        telegram,
        relay_pid: if relay_pid == 0 { None } else { Some(relay_pid) },
        relay_bytes: if relay_prev == 0 { None } else { Some(relay_prev) },
        version: Some(1),
    };
    // Ошибку не глотаем совсем: при переполнении диска/блокировке файла
    // счётчик молча переставал сохраняться — в лог это не попадало никогда
    if let Err(e) = atomic_write_json(&crate::paths::traffic_file(tools), &st) {
        log_add("traffic", &format!("traffic.json не сохранился: {}", e));
    }
}

// ---------- pwdtt ----------

pub fn load_pwdtt_servers(tools: &Path) -> Vec<PwdttServer> {
    load_with_recovery(&crate::paths::pwdtt_servers_path(tools), "pwdtt")
}

pub fn save_pwdtt_servers(tools: &Path, list: &[PwdttServer]) -> Result<(), String> {
    let _ = std::fs::create_dir_all(crate::paths::pwdtt_dir(tools));
    let path = crate::paths::pwdtt_servers_path(tools);
    save_guard(&path)?;
    let r = atomic_write_json(&path, &list.to_vec());
    if r.is_ok() {
        clear_unreadable(&path);
    }
    r
}

// ---------- cqstt ----------

pub fn load_cqstt_servers(tools: &Path) -> Vec<CqsttServer> {
    load_with_recovery(&crate::paths::cqstt_servers_path(tools), "cqstt")
}

pub fn save_cqstt_servers(tools: &Path, list: &[CqsttServer]) -> Result<(), String> {
    let _ = std::fs::create_dir_all(crate::paths::cqstt_dir(tools));
    let path = crate::paths::cqstt_servers_path(tools);
    save_guard(&path)?;
    let r = atomic_write_json(&path, &list.to_vec());
    if r.is_ok() {
        clear_unreadable(&path);
    }
    r
}

#[cfg(test)]
mod wdtt_auth_tests {
    use super::*;

    // Новая настройка необязательна: старый settings.json без поля читается
    // по умолчанию теперь VK Teams; «Ссылки VK» выбираются явно
    #[test]
    fn vpn_settings_wdtt_auth_mode() {
        let old: VpnSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(old.wdtt_auth_mode, None);
        assert!(old.wdtt_teams(), "без настройки — VK Teams");

        let teams: VpnSettings = serde_json::from_str(r#"{"wdttAuthMode":"teams"}"#).unwrap();
        assert!(teams.wdtt_teams());
        let json = serde_json::to_string(&teams).unwrap();
        assert!(json.contains("\"wdttAuthMode\":\"teams\""));

        // значение по умолчанию (ссылки) не считается teams
        let links: VpnSettings = serde_json::from_str(r#"{"wdttAuthMode":"links"}"#).unwrap();
        assert!(!links.wdtt_teams());
    }
}

#[cfg(test)]
mod spoof_tests {
    use super::*;

    // Новые поля отпечатка необязательны: старый settings.json без них
    // читается с пустыми строками («авто»), а сериализуются они в camelCase.
    #[test]
    fn vpn_settings_spoof_fields() {
        let old: VpnSettings = serde_json::from_str("{}").unwrap();
        assert!(old.spoof_os_version.is_empty());
        assert!(old.spoof_model.is_empty());
        assert!(old.spoof_locale.is_empty());
        assert!(old.spoof_language.is_empty());

        let s: VpnSettings = serde_json::from_str(
            r#"{"spoofOsVersion":"10_10.0.19045","spoofModel":"PC_x86_64","spoofLocale":"RU","spoofLanguage":"ru-RU,en,*"}"#,
        )
        .unwrap();
        assert_eq!(s.spoof_os_version, "10_10.0.19045");
        assert_eq!(s.spoof_model, "PC_x86_64");
        assert_eq!(s.spoof_locale, "RU");
        assert_eq!(s.spoof_language, "ru-RU,en,*");

        let json = serde_json::to_string(&s).unwrap();
        assert!(json.contains("\"spoofOsVersion\":\"10_10.0.19045\""));
        assert!(json.contains("\"spoofModel\":\"PC_x86_64\""));
        assert!(json.contains("\"spoofLocale\":\"RU\""));
        assert!(json.contains("\"spoofLanguage\":\"ru-RU,en,*\""));
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn test_dir(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "sentor_store_{}_{}_{}",
            tag,
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    // Отсутствующий файл — это дефолт, а не «повреждение»: .bad не создаётся.
    #[test]
    fn missing_file_is_default_without_bad_copy() {
        let dir = test_dir("missing");
        let p = crate::paths::vpn_proxies_path(&dir);
        assert!(load_vpn_proxies(&dir).is_empty());
        assert!(!PathBuf::from(format!("{}.bad", p.display())).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Повторное повреждение НЕ должно уничтожать существующую .bad-копию.
    #[test]
    fn corrupt_json_keeps_previous_bad_backup() {
        let dir = test_dir("corrupt");
        let p = crate::paths::vpn_proxies_path(&dir);
        std::fs::create_dir_all(crate::paths::vpn_dir(&dir)).unwrap();
        std::fs::write(&p, b"{not json").unwrap();
        assert!(load_vpn_proxies(&dir).is_empty());
        let bad = PathBuf::from(format!("{}.bad", p.display()));
        assert!(bad.exists(), "первая копия .bad должна появиться");
        let first = std::fs::read(&bad).unwrap();

        std::fs::write(&p, b"{still not json").unwrap();
        assert!(load_vpn_proxies(&dir).is_empty());
        assert_eq!(std::fs::read(&bad).unwrap(), first, "существующий .bad не перезаписывается");
        assert!(
            PathBuf::from(format!("{}.bad.1", p.display())).exists(),
            "вторая копия уходит в .bad.1"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Временная ошибка чтения (не InvalidData): файл не переименовывается,
    // а сохранение поверх него запрещено, чтобы не потерять настройки.
    #[test]
    fn transient_read_error_keeps_file_and_blocks_save() {
        let dir = test_dir("transient");
        let p = crate::paths::vpn_settings_path(&dir);
        std::fs::create_dir_all(crate::paths::vpn_dir(&dir)).unwrap();
        // Каталог вместо файла: чтение падает I/O-ошибкой (не InvalidData)
        std::fs::create_dir_all(&p).unwrap();

        let s = load_vpn_settings(&dir);
        assert_eq!(s.core, "sing-box");
        assert!(p.exists(), "нечитаемый путь не должен быть переименован");
        assert!(!PathBuf::from(format!("{}.bad", p.display())).exists());

        assert!(
            save_vpn_settings(&dir, &s).is_err(),
            "сохранение поверх нечитаемого файла должно быть отклонено"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_roundtrip() {
        let dir = test_dir("roundtrip");
        let s = VpnSettings {
            core: "xray".into(),
            system_proxy: true,
            ..Default::default()
        };
        save_vpn_settings(&dir, &s).unwrap();
        let back = load_vpn_settings(&dir);
        assert_eq!(back.core, "xray");
        assert!(back.system_proxy);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod diag_tests {
    use super::*;

    // READ-ONLY: парсим реальные файлы пользователя, ничего не пишем.
    // Игнорируется по умолчанию: тест привязан к личному D:\NetTools этой
    // машины и падает на любой другой. Запуск вручную: cargo test -- --ignored
    #[test]
    #[ignore]
    fn real_files_parse() {
        let tools = std::path::Path::new("D:\\NetTools");
        let subs = load_vpn_subs(tools);
        println!("subs parsed: {}", subs.len());
        for s in &subs {
            println!("  - {} / {} / count={}", s.id, s.name, s.count);
        }
        let px = load_vpn_proxies(tools);
        println!("proxies parsed: {}", px.len());
        let st = load_vpn_settings(tools);
        println!("core: {}", st.core);
        assert!(subs.len() >= 5, "subs = {}", subs.len());
    }
}
