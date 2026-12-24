// Strategy checker - port of Go app.go checker section (CheckerStart/Stop/
// State/Select, applyStrategy, runStrategyTests, probeHost, bestStrategy).
// Пробы: YouTube (HTTP-задержка) + Discord API/Gateway в трёх режимах
// HTTP/1.1, строго TLS 1.2, строго TLS 1.3 (TSPU режут их по-разному).
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};


use crate::logging::log_add;
use crate::models::{CheckResult, CheckerState};
use crate::paths;
use crate::sysinfo;

struct CheckerInner {
    running: bool,
    done: bool,
    auto: bool,
    restore: bool,
    prev: String,
    stop: Option<Arc<AtomicBool>>,
    logs: Vec<String>,
    results: Vec<CheckResult>,
    total: usize,
    progress: usize,
    redo: Vec<String>,
    loaded: bool,
    restored: bool,
}

static CHECKER: Mutex<CheckerInner> = Mutex::new(CheckerInner {
    running: false,
    done: false,
    auto: false,
    restore: false,
    prev: String::new(),
    stop: None,
    logs: Vec::new(),
    results: Vec::new(),
    total: 0,
    progress: 0,
    redo: Vec::new(),
    loaded: false,
    restored: false,
});

fn clog(s: &str) {
    let mut c = CHECKER.lock().unwrap_or_else(|e| e.into_inner());
    c.logs.push(s.to_string());
}

// результат уникален по имени: при перепроверке неудачных заменяем, а не дублируем
fn append_result(tools: &Path, r: CheckResult) {
    {
        let mut c = CHECKER.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = c.results.iter_mut().find(|x| x.name == r.name) {
            *slot = r;
        } else {
            c.results.push(r);
        }
        c.progress += 1;
    }
    save_last(tools);
}

// ---- память о последней проверке: <vpn>/checker-last.json ----
fn last_check_path(tools: &Path) -> std::path::PathBuf {
    paths::vpn_dir(tools).join("checker-last.json")
}

fn save_last(tools: &Path) {
    let snap = {
        let c = CHECKER.lock().unwrap_or_else(|e| e.into_inner());
        serde_json::json!({
            "total": c.total,
            "progress": c.progress,
            "logs": c.logs.clone(),
            "results": c.results.clone(),
        })
    };
    // атомарно (tmp + rename): обрыв/крах посреди записи раньше оставлял битый
    // JSON, и maybe_load_last молча терял всю историю проверки
    let _ = crate::store::atomic_write_json(&last_check_path(tools), &snap);
}

// ленивая загрузка при первом открытии окна: past-run результаты показываются
// сразу, шапка помечает их как «результат прошлой проверки»
fn maybe_load_last(tools: &Path, c: &mut CheckerInner) {
    if c.loaded {
        return;
    }
    c.loaded = true;
    let txt = match std::fs::read_to_string(last_check_path(tools)) {
        Ok(t) => t,
        Err(_) => return,
    };
    let v: serde_json::Value = match serde_json::from_str(&txt) {
        Ok(v) => v,
        Err(_) => return,
    };
    let results: Vec<CheckResult> = v.get("results")
        .and_then(|x| serde_json::from_value(x.clone()).ok())
        .unwrap_or_default();
    if results.is_empty() {
        return;
    }
    c.results = results;
    c.logs = v.get("logs").and_then(|x| serde_json::from_value(x.clone()).ok()).unwrap_or_default();
    c.total = v.get("total").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
    c.progress = v.get("progress").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
    c.done = true;
    c.restored = true;
}

fn is_stopped(flag: &Arc<AtomicBool>) -> bool {
    flag.load(Ordering::Relaxed)
}

// sleepOrStop: true = остановлены во время сна
fn sleep_or_stop(d: Duration, flag: &Arc<AtomicBool>) -> bool {
    let end = Instant::now() + d;
    while Instant::now() < end {
        if is_stopped(flag) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    is_stopped(flag)
}

// CheckerStart запускает проверку всех стратегий.
pub fn checker_start(tools: &Path, auto_select: bool, only_failed: bool) -> String {
    let was_running = sysinfo::winws_any_running();
    let prev = paths::selected_strategy(tools);
    let flag = {
        let mut c = CHECKER.lock().unwrap_or_else(|e| e.into_inner());
        if c.running {
            return "already".to_string();
        }
        // «Перепроверить неудачные»: логи чистим, рабочие результаты остаются —
        // итог и прогресс считаются по всей выборке
        let redo = if only_failed && !c.results.is_empty() {
            c.results.iter().filter(|r| !r.ok).map(|r| r.name.clone()).collect()
        } else {
            Vec::new()
        };
        c.running = true;
        c.done = false;
        c.auto = auto_select;
        c.restore = was_running;
        c.prev = prev;
        c.redo = redo;
        c.total = 0;
        c.progress = 0;
        c.loaded = true;
        c.restored = false;
        let flag = Arc::new(AtomicBool::new(false));
        c.stop = Some(flag.clone());
        c.logs = Vec::new();
        if c.redo.is_empty() {
            c.results = Vec::new();
        }
        flag
    };
    let tools_owned = tools.to_path_buf();
    // Builder::spawn вместо thread::spawn: при исчерпании потоков spawn паникует,
    // а c.running остался бы true навсегда («проверка уже идёт» до перезапуска)
    if std::thread::Builder::new()
        .name("strategy-checker".into())
        .spawn(move || run_strategy_tests(&tools_owned, flag))
        .is_err()
    {
        let mut c = CHECKER.lock().unwrap_or_else(|e| e.into_inner());
        c.running = false;
        c.stop = None;
        return "❌ Не удалось запустить поток проверки".to_string();
    }
    "ok".to_string()
}

// CheckerStop прерывает проверку.
pub fn checker_stop() -> String {
    let mut c = CHECKER.lock().unwrap_or_else(|e| e.into_inner());
    let running = c.running;
    if let Some(f) = c.stop.take() {
        f.store(true, Ordering::Relaxed);
    }
    drop(c);
    if !running {
        return "Проверка и так не идёт".to_string();
    }
    "⏹ Останавливаю…".to_string()
}

// stopCheckerForClose — синхронная уборка при закрытии окна проверки.
pub fn stop_checker_for_close(tools: &Path) {
    let (running, prev) = {
        let mut c = CHECKER.lock().unwrap_or_else(|e| e.into_inner());
        let (running, prev) = (c.running, c.prev.clone());
        c.auto = false;
        if let Some(f) = c.stop.take() {
            f.store(true, Ordering::Relaxed);
        }
        (running, prev)
    };
    if !running {
        return;
    }
    crate::tools::kill_winws();
    let deadline = Instant::now() + Duration::from_secs(10);
    let still_running = loop {
        let still = CHECKER.lock().unwrap_or_else(|e| e.into_inner()).running;
        if !still || Instant::now() > deadline {
            break still;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    if still_running {
        // Поток проверки ещё жив (например, висит в пробе). Сами профиль НЕ
        // восстанавливаем: проснувшийся поток в своих stop-ветках вызовет
        // kill_winws, и поднятый нами профиль был бы убит. Флаг restore
        // оставляем потоку — его finish_stopped восстановит профиль.
        clog("ℹ️ Проверка ещё завершается — профиль восстановит её поток");
        return;
    }
    // Поток завершился. Если он уже восстановил профиль (restore забран в
    // restore_previous) или применил авто-выбор — повторно не запускаем.
    let restore = {
        let mut c = CHECKER.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut c.restore)
    };
    if !restore {
        return;
    }
    crate::tools::kill_winws();
    if prev.is_empty() {
        clog("ℹ️ Прежний профиль не выбран — winws оставлен остановленным");
        return;
    }
    let (dir, ok) = paths::zapret_dir(tools);
    if ok {
        clog(&apply_strategy(tools, &dir, &prev));
    } else {
        clog("⚠️ Zapret не найден — прежний профиль не восстановлен");
    }
}

pub fn checker_state(tools: &Path) -> CheckerState {
    let (running, done, logs, results, total, progress, restored) = {
        let mut c = CHECKER.lock().unwrap_or_else(|e| e.into_inner());
        maybe_load_last(tools, &mut c);
        (c.running, c.done, c.logs.clone(), c.results.clone(), c.total, c.progress, c.restored)
    };
    CheckerState {
        running,
        done,
        logs,
        results,
        total,
        progress,
        restored,
        // чтение файла — ВНЕ мьютекса: диск под CHECKER блокировал бы все
        // операции чекера (и наоборот) на каждый опрос UI
        selected: paths::selected_strategy(tools),
    }
}

// applyStrategy перезапускает winws с выбранным профилем и запоминает выбор.
pub fn apply_strategy(tools: &Path, dir: &Path, name: &str) -> String {
    // имя может прийти с фронтенда (checker_select) — без валидации
    // `cmd /c` запускал произвольный .bat на диске
    if !paths::valid_strategy_name(dir, name) {
        return "❌ Недопустимое имя стратегии".to_string();
    }
    let bat = dir.join(name);
    if !bat.exists() {
        return "❌ Стратегия не найдена".to_string();
    }
    crate::tools::kill_winws();
    std::thread::sleep(Duration::from_millis(500));
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new("cmd");
    cmd.args(["/c", &bat.display().to_string()])
        .current_dir(dir)
        .env("NO_UPDATE_CHECK", "1")
        .creation_flags(0x08000000)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    log_add("zapret", &format!("применён профиль: {}", name));
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return format!("❌ Ошибка запуска: {}", e),
    };
    if let Some(mut out) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = out.read_to_string(&mut s);
            for line in s.lines() {
                if !line.trim().is_empty() {
                    log_add("zapret", line.trim_end_matches('\r'));
                }
            }
        });
    }
    if let Some(mut err) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = err.read_to_string(&mut s);
            for line in s.lines() {
                if !line.trim().is_empty() {
                    log_add("zapret", line.trim_end_matches('\r'));
                }
            }
        });
    }
    std::thread::spawn(move || {
        let mut c = child;
        let _ = c.wait();
    });
    // Не рапортуем об успехе, пока winws реально не появился.
    for _ in 0..16 {
        std::thread::sleep(Duration::from_millis(500));
        if sysinfo::winws_any_running() {
            crate::tools::save_selected_strategy_pub(tools, name);
            return format!("✅ Профиль выбран и запущен: {}", name);
        }
    }
    crate::tools::kill_winws();
    "⚠️ Профиль выбран, но winws не запустился за 8 секунд — смотри панель «Логи»".to_string()
}

// CheckerSelect применяет выбранный профиль.
pub fn checker_select(tools: &Path, name: &str) -> String {
    let running = CHECKER.lock().unwrap_or_else(|e| e.into_inner()).running;
    if running {
        return "❌ Дождись окончания проверки".to_string();
    }
    let (dir, ok) = paths::zapret_dir(tools);
    if !ok {
        return "❌ Zapret не установлен".to_string();
    }
    apply_strategy(tools, &dir, name)
}

fn http_latency(url: &str, timeout: Duration) -> Result<i64, String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .build()
        .map_err(|e| e.to_string())?;
    let t0 = Instant::now();
    let resp = client.get(url).send().map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let mut sink = Vec::new();
    let _ = resp.take(4096).read_to_end(&mut sink);
    // Заглушка/captive portal/страница ошибки (4xx/5xx) — не успешная проба
    // YouTube: раньше любой ответ считался рабочим.
    if status >= 400 {
        return Err(format!("HTTP {}", status));
    }
    Ok(t0.elapsed().as_millis() as i64)
}

// rustls-клиент, зажатый одной версией TLS (для строгих проб T12/T13).
fn pinned_tls_client(version: &'static rustls::SupportedProtocolVersion, timeout: Duration, dns: Option<(&str, std::net::IpAddr)>) -> Option<reqwest::blocking::Client> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // провайдер выбираем ЯВНО: в сборке могут оказаться и ring (от reqwest),
    // и aws-lc-rs — без выбора builder паникует прямо в потоке пробы, поток
    // молча умирает, и стратегия помечается мёртвой
    let Ok(cfg) = rustls::ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
        .with_protocol_versions(&[version])
    else {
        // без паники: неподдерживаемая версия/отказ провайдера = проба просто
        // не запускается (флаги останутся false), а не убивает поток
        return None;
    };
    let config = cfg.with_root_certificates(roots).with_no_client_auth();
    let mut b = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .use_preconfigured_tls(config);
    if let Some((h, ip)) = dns {
        b = b.resolve(h, std::net::SocketAddr::new(ip, 443));
    }
    b.build().ok()
}

fn http1_client(timeout: Duration, dns: Option<(&str, std::net::IpAddr)>) -> Option<reqwest::blocking::Client> {
    let mut b = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .http1_only();
    if let Some((h, ip)) = dns {
        b = b.resolve(h, std::net::SocketAddr::new(ip, 443));
    }
    b.build().ok()
}

#[derive(Clone, Copy)]
struct HostProbe {
    http1: bool,
    tls12: bool,
    tls13: bool,
    ms: i64,
}
// ms=-1 в дефолте (не 0!): паника пробы подставляла default с ms=0, и стратегия
// с «0 мс» гарантированно выигрывала автоселект в best_strategy.
impl Default for HostProbe {
    fn default() -> Self {
        HostProbe { http1: false, tls12: false, tls13: false, ms: -1 }
    }
}

// probe_err_summary — короткая причина для лога проверки: до ?/# и не длиннее
// 160 СИМВОЛОВ (раньше резали по байтам и паниковали на кириллице/эмодзи).
fn probe_err_summary(last_err: &str) -> String {
    let cut = last_err.find(['?', '#']).unwrap_or(last_err.len());
    last_err[..cut].chars().take(160).collect()
}

// probeHost проверяет хост в трёх режимах — HTTP/1.1, строго TLS 1.2, строго
// TLS 1.3. Возвращает флаги успехов и минимальную задержку среди успешных.
fn probe_host(url: &str, timeout: Duration) -> HostProbe {
    let mut out = HostProbe::default();
    // DNS: у ряда провайдеров системный резолвер для Discord отравлен —
    // probe падает ещё до TLS, хотя winws честно режет DPI (браузер спасает
    // свой встроенный DoH). Резолвим через DoH по IP и подключаемся к адресу.
    let host = crate::geo::url_host(url);
    let dns = host.as_deref().and_then(|h| crate::geo::doh_resolve(h, Duration::from_secs(3)))
        .and_then(|ip| host.as_deref().map(|h| (h, ip)));
    let mut last_err = String::new();
    let mut test = |client: Option<reqwest::blocking::Client>| -> Option<i64> {
        let client = client?;
        let t0 = Instant::now();
        let resp = match client.get(url).send() {
            Ok(r) => r,
            Err(e) => {
                last_err = e.to_string();
                return None;
            }
        };
        let mut sink = Vec::new();
        let _ = resp.take(4096).read_to_end(&mut sink);
        Some(t0.elapsed().as_millis() as i64)
    };
    if let Some(d) = test(http1_client(timeout, dns)) {
        out.http1 = true;
        out.ms = d;
    }
    if let Some(d) = test(pinned_tls_client(&rustls::version::TLS12, timeout, dns)) {
        out.tls12 = true;
        if out.ms < 0 || d < out.ms {
            out.ms = d;
        }
    }
    if let Some(d) = test(pinned_tls_client(&rustls::version::TLS13, timeout, dns)) {
        out.tls13 = true;
        if out.ms < 0 || d < out.ms {
            out.ms = d;
        }
    }
    if !(out.http1 || out.tls12 || out.tls13) && !last_err.is_empty() {
        // Режем по РУНАМ: срез по байтовому индексу паниковал на кириллице/эмодзи
        // в тексте ошибки и убивал поток пробы.
        let s = probe_err_summary(&last_err);
        clog(&format!("   🧪 {}: все пробы упали — {}", url, s));
    }
    out
}

// tlsMark — компактная строка итогов трёх режимов: HTTP✓ T12✓ T13✗
fn tls_mark(http1: bool, t12: bool, t13: bool) -> String {
    let m = |b: bool| if b { "✓" } else { "✗" };
    format!("HTTP{} T12{} T13{}", m(http1), m(t12), m(t13))
}

// restorePrevious возвращает профиль, выбранный до проверки.
// Флаг restore ЗАБИРАЕТСЯ: повторный вызов (например, из Finish::drop после
// паники потока) не должен перезапускать профиль дважды.
fn restore_previous(tools: &Path) {
    let (restore, prev) = {
        let mut c = CHECKER.lock().unwrap_or_else(|e| e.into_inner());
        (std::mem::take(&mut c.restore), c.prev.clone())
    };
    if !restore {
        return;
    }
    if !prev.is_empty() {
        let (d, ok) = paths::zapret_dir(tools);
        if ok {
            clog(&format!("↩ Возвращаю прежний профиль: {}", prev));
            clog(&apply_strategy(tools, &d, &prev));
            return;
        }
    }
    clog("ℹ️ Прежний профиль не выбран — winws оставлен остановленным");
}

fn finish_stopped(tools: &Path) {
    clog("⏹ Проверка остановлена");
    restore_previous(tools);
}

// bestStrategy — лучшая стратегия по ВСЕМ качествам.
// Приоритет №1: работает ВСЁ — YouTube + Discord API + Gateway; счёт = сумма
// пингов (YT + API + GW) + 500 мс штрафа за каждую закрытую TLS-пробу.
// Если ни у одного профиля не работает всё — фолбэк на прежнюю логику
// (самый быстрый рабочий по сумме тех же слагаемых).
fn best_strategy() -> (String, i64) {
    let c = CHECKER.lock().unwrap_or_else(|e| e.into_inner());
    let api_ok = |r: &CheckResult| r.api_http || r.api_tls12 || r.api_tls13;
    let gw_ok = |r: &CheckResult| r.gateway_http || r.gateway_tls12 || r.gateway_tls13;
    let score = |r: &CheckResult| -> i64 {
        let probes = [r.api_http, r.api_tls12, r.api_tls13, r.gateway_http, r.gateway_tls12, r.gateway_tls13]
            .iter()
            .filter(|b| **b)
            .count();
        let mut s: i64 = 0;
        if r.youtube_ms >= 0 {
            s += r.youtube_ms;
        }
        if api_ok(r) && r.api_ms >= 0 {
            s += r.api_ms;
        }
        if gw_ok(r) && r.gateway_ms >= 0 {
            s += r.gateway_ms;
        }
        s + (6 - probes) as i64 * 500
    };
    let mut best = String::new();
    let mut best_score: i64 = 0;
    // 1) кандидаты «всё рабочее»
    for r in &c.results {
        if !r.ok || r.latency_ms < 0 || !api_ok(r) || !gw_ok(r) || r.youtube_ms < 0 {
            continue;
        }
        let sc = score(r);
        if best.is_empty() || sc < best_score {
            best = r.name.clone();
            best_score = sc;
        }
    }
    if !best.is_empty() {
        return (best, best_score);
    }
    // 2) фолбэк: просто рабочий (например, YouTube у всех зарезан, а Discord жив)
    for r in &c.results {
        if !r.ok || r.latency_ms < 0 {
            continue;
        }
        let sc = score(r);
        if best.is_empty() || sc < best_score {
            best = r.name.clone();
            best_score = sc;
        }
    }
    (best, best_score)
}

#[derive(Default)]
struct ProbeRes {
    yt_ms: i64,
    yt_err: String,
    api: HostProbe,
    gw: HostProbe,
}

// runStrategyTests — проверка всех стратегий по очереди.
fn run_strategy_tests(tools: &Path, flag: Arc<AtomicBool>) {
    // Go: defer { running=false, done=true } — Drop-гард на все выходы;
    // заодно сохраняет итоги последней проверки на диск (в т.ч. после «Стоп»).
    // restore_on_drop: после того как winws погашен, паника потока (или spawn)
    // не должна оставить пользователя без профиля. restore_previous
    // идемпотентен (забирает флаг), поэтому в обычном завершении это no-op.
    struct Finish {
        tools: std::path::PathBuf,
        restore_on_drop: bool,
    }
    impl Drop for Finish {
        fn drop(&mut self) {
            if self.restore_on_drop {
                // catch_unwind: паника внутри Drop при уже идущем unwind
                // привела бы к abort всего процесса
                let tools = self.tools.clone();
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    restore_previous(&tools)
                }));
            }
            {
                let mut c = CHECKER.lock().unwrap_or_else(|e| e.into_inner());
                c.running = false;
                c.done = true;
            }
            save_last(&self.tools);
        }
    }
    let mut finish = Finish {
        tools: tools.to_path_buf(),
        restore_on_drop: false,
    };

    let (dir, ok) = paths::zapret_dir(tools);
    if !ok {
        clog("❌ Zapret не установлен");
        return;
    }
    let mut strats = paths::list_strategies(&dir);
    if strats.is_empty() {
        clog(&format!("❌ Стратегии (.bat) не найдены в {}", dir.display()));
        return;
    }
    // перепроверка: гоняем только неудачные, рабочие остаются из прошлого раза
    let redo_run = {
        let mut c = CHECKER.lock().unwrap_or_else(|e| e.into_inner());
        let redo = std::mem::take(&mut c.redo);
        let had = !redo.is_empty();
        if had {
            strats.retain(|s| redo.contains(s));
        }
        c.total = strats.len();
        c.progress = 0;
        had
    };
    clog("🛑 Останавливаю winws перед проверкой…");
    crate::tools::kill_winws();
    // winws погашен: с этого момента паника потока не должна оставить без профиля
    finish.restore_on_drop = true;
    if sleep_or_stop(Duration::from_millis(600), &flag) {
        finish_stopped(tools);
        return;
    }
    if redo_run {
        clog(&format!("🔁 Перепроверяю {} неудачных (YouTube + Discord)…", strats.len()));
    } else {
        clog(&format!("🔎 Проверяю {} стратегий (YouTube + Discord)…", strats.len()));
    }
    for s in &strats {
        if is_stopped(&flag) {
            finish_stopped(tools);
            return;
        }
        clog(&format!("▶ {}", s));
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("cmd");
        // Flowseal 2.0.0+ при каждом запуске стратегии сам лезет в GitHub за
        // версией и при выходе новой ОТКРЫВАЕТ БРАУЗЕР (utils/check_updates.enabled
        // лежит в архиве) — при проверке всех стратегий было бы по вкладке на
        // каждую. NO_UPDATE_CHECK — штатный выключатель service.bat.
        cmd.args(["/c", dir.join(s).display().to_string().as_str()])
            .current_dir(&dir)
            .env("NO_UPDATE_CHECK", "1")
            .creation_flags(0x08000000);
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                clog(&format!("   ❌ не удалось запустить: {}", e));
                append_result(tools, CheckResult {
                    name: s.clone(),
                    youtube_ms: -1,
                    ..Default::default()
                });
                continue;
            }
        };
        let child = Arc::new(Mutex::new(child));
        {
            let c2 = child.clone();
            std::thread::spawn(move || {
                // Репер НЕ держит мьютекс на время wait(): cmd.exe жив, пока
                // жив winws, поэтому блокирующий wait() под локом вешал бы
                // все пути остановки (kill() не мог бы взять child.lock()).
                // Периодический try_wait с освобождением лока: захват всегда
                // занимает микросекунды.
                loop {
                    let exited = match c2.lock() {
                        Ok(mut c) => matches!(c.try_wait(), Ok(Some(_)) | Err(_)),
                        Err(_) => break, // лок отравлен — репер больше не нужен
                    };
                    if exited {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
            });
        }
        if sleep_or_stop(Duration::from_secs(3), &flag) {
            if let Ok(mut c) = child.lock() {
                let _ = c.kill();
            }
            crate::tools::kill_winws();
            finish_stopped(tools);
            return;
        }
        if !sysinfo::winws_any_running() {
            clog("   🔴 winws не поднялся");
            append_result(tools, CheckResult {
                name: s.clone(),
                youtube_ms: -1,
                ..Default::default()
            });
            if let Ok(mut c) = child.lock() {
                let _ = c.kill();
            }
            if sleep_or_stop(Duration::from_millis(500), &flag) {
                finish_stopped(tools);
                return;
            }
            continue;
        }
        // пробы параллельно: YouTube + discord.com/api/v9/gateway + gateway.discord.gg
        let (tx, rx) = std::sync::mpsc::channel::<ProbeRes>();
        std::thread::spawn(move || {
            let mut pr = ProbeRes::default();
            let t1 = std::thread::spawn(|| http_latency("https://www.youtube.com/generate_204", Duration::from_secs(7)));
            let t2 = std::thread::spawn(|| probe_host("https://discord.com/api/v9/gateway", Duration::from_secs(7)));
            let t3 = std::thread::spawn(|| probe_host("https://gateway.discord.gg", Duration::from_secs(7)));
            match t1.join() {
                Ok(Ok(ms)) => pr.yt_ms = ms,
                Ok(Err(e)) => pr.yt_err = e,
                Err(_) => pr.yt_err = "probe panic".into(),
            }
            pr.api = t2.join().unwrap_or_default();
            pr.gw = t3.join().unwrap_or_default();
            let _ = tx.send(pr);
        });
        let pr = loop {
            if is_stopped(&flag) {
                if let Ok(mut c) = child.lock() {
                    let _ = c.kill();
                }
                crate::tools::kill_winws();
                finish_stopped(tools);
                return;
            }
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(pr) => break pr,
                // Disconnected = поток пробы умер: без этой ветки цикл ждал бы
                // вечно до ручной остановки
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    let mut dead = ProbeRes::default();
                    dead.yt_err = "probe thread died".into();
                    break dead;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            }
        };
        let mut res = CheckResult {
            name: s.clone(),
            ..Default::default()
        };
        res.api_http = pr.api.http1;
        res.api_tls12 = pr.api.tls12;
        res.api_tls13 = pr.api.tls13;
        res.api_ms = pr.api.ms;
        res.gateway_http = pr.gw.http1;
        res.gateway_tls12 = pr.gw.tls12;
        res.gateway_tls13 = pr.gw.tls13;
        res.gateway_ms = pr.gw.ms;
        res.youtube_ms = if pr.yt_err.is_empty() { pr.yt_ms } else { -1 };
        let api_ok = pr.api.http1 || pr.api.tls12 || pr.api.tls13;
        let gw_ok = pr.gw.http1 || pr.gw.tls12 || pr.gw.tls13;
        res.discord_ok = api_ok && gw_ok;
        let mut dc_lat: i64 = -1;
        if pr.api.ms >= 0 {
            dc_lat = pr.api.ms;
        }
        if pr.gw.ms >= 0 && (dc_lat < 0 || pr.gw.ms < dc_lat) {
            dc_lat = pr.gw.ms;
        }
        let api_str = if api_ok {
            format!("[{}] {} ms", tls_mark(pr.api.http1, pr.api.tls12, pr.api.tls13), pr.api.ms)
        } else {
            "✗".to_string()
        };
        let gw_str = if gw_ok {
            format!("[{}] {} ms", tls_mark(pr.gw.http1, pr.gw.tls12, pr.gw.tls13), pr.gw.ms)
        } else {
            "✗".to_string()
        };
        if pr.yt_err.is_empty() {
            res.ok = true;
            res.latency_ms = pr.yt_ms;
            if dc_lat >= 0 && dc_lat < res.latency_ms {
                res.latency_ms = dc_lat;
            }
            clog(&format!(
                "   🟢 работает — YouTube {} ms · API {} · Gateway {}",
                pr.yt_ms, api_str, gw_str
            ));
        } else if api_ok || gw_ok {
            res.ok = true;
            res.latency_ms = dc_lat;
            clog(&format!("   🟡 YouTube недоступен · API {} · Gateway {}", api_str, gw_str));
        } else {
            clog("   🔴 не работает (YouTube, Discord API и Gateway недоступны)");
        }
        append_result(tools, res);
        crate::tools::kill_winws();
        if let Ok(mut c) = child.lock() {
            let _ = c.kill();
        }
        if sleep_or_stop(Duration::from_millis(600), &flag) {
            finish_stopped(tools);
            return;
        }
    }
    clog("✅ Проверка завершена");
    // Stop мог прийти в самом конце: не применяем автопрофиль после «Остановить»
    if is_stopped(&flag) {
        finish_stopped(tools);
        return;
    }
    let auto = CHECKER.lock().unwrap_or_else(|e| e.into_inner()).auto;
    if auto {
        let (best, best_score) = best_strategy();
        if best.is_empty() {
            clog("⚠️ Рабочих стратегий нет — автоприменять нечего");
        } else {
            clog(&format!("🏆 Автовыбор лучшего профиля: {} — суммарный пинг YT+API+GW {} мс", best, best_score));
            let (d, ok) = paths::zapret_dir(tools);
            if ok {
                // автовыбор важнее прежнего профиля: гасим флаг, иначе
                // Finish::drop после паники вернул бы старый профиль поверх лучшего
                CHECKER.lock().unwrap_or_else(|e| e.into_inner()).restore = false;
                clog(&apply_strategy(tools, &d, &best));
                return;
            }
        }
    }
    restore_previous(tools);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_err_summary_non_ascii_does_not_panic() {
        // длинная не-ASCII строка: раньше &s[..160] паниковал на границе символа
        let long = "ошибка соединения 🚫 ".repeat(40);
        let s = probe_err_summary(&long);
        assert!(s.chars().count() <= 160);
        assert!(!s.is_empty());
    }

    #[test]
    fn probe_err_summary_cuts_query() {
        assert_eq!(probe_err_summary("https://x.y/?a=1"), "https://x.y/");
        assert_eq!(probe_err_summary("short"), "short");
    }
}

