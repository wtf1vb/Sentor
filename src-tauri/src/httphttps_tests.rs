use super::*;
use serde_json::{json, Value};

struct JournalCleanup;
impl Drop for JournalCleanup {
    fn drop(&mut self) { passive::stop(); passive::clear(); }
}

fn state() -> Value { serde_json::to_value(passive::state_info()).unwrap() }
fn event(bridge: &mut Bridge, value: Value) { bridge.receive(serde_json::from_value(value).unwrap()); }

#[test]
fn event_line_limit_accepts_exact_max_and_discards_only_truncated() {
    // ровно MAX_EVENT байт содержимого + '\n' — корректная строка
    let mut exact = vec![b'a'; MAX_EVENT];
    exact.push(b'\n');
    assert!(!line_too_long(&exact));
    assert!(!line_too_long(b"short\n"));
    // обрезанная по лимиту строка без '\n' выбрасывается
    assert!(line_too_long(&vec![b'a'; MAX_EVENT + 1]));
}

#[test]
fn owner_map_evicts_the_oldest_instead_of_everyone() {
    let mut bridge = Bridge::default();
    // без peer/destination определение владельца не ходит в систему
    for index in 0..(MAX_FLOWS + 2) {
        event(&mut bridge, json!({"kind":"connection","connection":format!("c-{index}")}));
    }
    assert!(bridge.owners.len() <= MAX_FLOWS);
    assert!(bridge.owners.contains_key(&format!("c-{}", MAX_FLOWS + 1)));
    assert!(!bridge.owners.contains_key("c-0"));
    event(&mut bridge, json!({"kind":"disconnected","connection":"c-1"}));
    assert!(!bridge.owners.contains_key("c-1"));
    assert!(!bridge.owners_order.iter().any(|key| key == "c-1"));
}

fn request(bridge: &mut Bridge, flow: &str) {
    event(bridge, json!({"kind":"request","flow":flow,"connection":"test-connection",
        "method":"POST","url":"https://example.com/api?full=query","version":"HTTP/2.0",
        "peer":["192.0.2.10",51000],"destination":["198.51.100.20",443],
        "started_at":1000,"headers":[["authorization","Bearer test-secret"],["cookie","test-cookie"],["x-test","value"]]}));
}

#[test]
fn decrypted_bridge_streams_headers_redacts_and_waits_for_both_directions() {
    let _lock = passive::TEST_JOURNAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _cleanup = JournalCleanup;
    passive::clear(); passive::start().unwrap();
    let mut bridge = Bridge::default();
    bridge.owners.insert("test-connection".into(), Some((123, "client.exe".into(), "C:/client.exe".into())));
    request(&mut bridge, "one");
    let entry = state()["requests"][0].clone();
    assert_eq!(entry["kind"], "https");
    assert_eq!(entry["pid"], 123);
    assert_eq!(entry["connection"]["id"], "https-test-connection");
    assert_eq!(entry["connection"]["local_ip"], "192.0.2.10");
    assert_eq!(entry["connection"]["local_port"], 51000);
    assert_eq!(entry["connection"]["remote_ip"], "198.51.100.20");
    assert_eq!(entry["connection"]["remote_port"], 443);
    let detail = serde_json::to_value(passive::detail(entry["id"].as_u64().unwrap()).unwrap()).unwrap();
    assert!(!detail.to_string().contains("test-secret"));
    assert!(!detail.to_string().contains("test-cookie"));
    assert_eq!(detail["request_headers"][0]["value"], "[скрыто]");
    event(&mut bridge, json!({"kind":"response","flow":"one","status":413,
        "headers":[["set-cookie","private-response"],["content-type","application/json"]]}));
    // A server may send its entire reply before the client has finished upload.
    event(&mut bridge, json!({"kind":"response_done","flow":"one","response_bytes":5,"request_bytes":3,"finished_at":1250}));
    assert_eq!(state()["requests"][0]["state"], "receiving");
    event(&mut bridge, json!({"kind":"request_done","flow":"one","request_bytes":42}));
    let entry = state()["requests"][0].clone();
    assert_eq!(entry["state"], "complete");
    assert_eq!(entry["status"], 413);
    assert_eq!(entry["request_bytes"], 42);
    assert_eq!(entry["response_bytes"], 5);
    assert_eq!(entry["duration_ms"], 250);
    assert!(bridge.flows.is_empty());
    let detail = serde_json::to_value(passive::detail(entry["id"].as_u64().unwrap()).unwrap()).unwrap();
    assert!(!detail.to_string().contains("private-response"));
    assert!(detail["response_headers"].as_array().unwrap().iter().any(|header| header["name"] == "set-cookie" && header["value"] == "[скрыто]"));
}

#[test]
fn decrypted_bridge_pause_clear_error_and_retention_share_http_lifecycle() {
    let _lock = passive::TEST_JOURNAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _cleanup = JournalCleanup;
    passive::clear(); passive::start().unwrap();
    let mut bridge = Bridge::default();
    request(&mut bridge, "paused");
    passive::stop();
    request(&mut bridge, "not-recorded");
    assert_eq!(state()["requests"].as_array().unwrap().len(), 1);
    passive::start().unwrap();
    event(&mut bridge, json!({"kind":"response_done","flow":"paused","finished_at":1500}));
    assert_eq!(state()["requests"][0]["state"], "partial");
    request(&mut bridge, "cleared");
    passive::clear();
    event(&mut bridge, json!({"kind":"error","flow":"cleared","message":"closed"}));
    assert!(state()["requests"].as_array().unwrap().is_empty());
    request(&mut bridge, "error");
    event(&mut bridge, json!({"kind":"error","flow":"error","message":"upstream TLS verification failed","request_bytes":4}));
    assert_eq!(state()["requests"][0]["state"], "error");
    assert_eq!(state()["requests"][0]["request_bytes"], 4);
    assert!(state()["requests"][0]["status"].is_null());
    for index in 0..505 {
        let key = format!("item-{index}");
        request(&mut bridge, &key);
        event(&mut bridge, json!({"kind":"error","flow":key,"message":"test"}));
    }
    assert_eq!(state()["requests"].as_array().unwrap().len(), 500);
    assert!(state()["evicted"].as_u64().unwrap() >= 6);
    assert!(bridge.flows.is_empty());
    request(&mut bridge, "stale");
    bridge.flows.get_mut("stale").unwrap().last = Instant::now() - Duration::from_secs(301);
    bridge.cleanup();
    assert!(bridge.flows.is_empty());
    assert_eq!(state()["requests"].as_array().unwrap().last().unwrap()["state"], "partial");
}

#[test]
#[ignore = "Requires administrator and live network; curl trusts a temporary CA file only"]
fn live_local_capture_trust_pause_restart_and_cleanup() {
    let _lock = passive::TEST_JOURNAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _journal_cleanup = JournalCleanup;
    let base = std::env::temp_dir().join("opencode");
    let root = base.join(format!("sentor-https-integration-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
    let report_path = base.join("sentor-https-integration-result.json");
    let engine = base.join("sentor-mitmproxy-12.3.1").join("mitmdump.exe");
    let mut report = json!({"success":false,"root":root,"engine":engine});
    let mut task_added = false;
    let mut firewall_added = false;
    let mut created = false;
    let mut running: Option<(Arc<AtomicBool>, std::thread::JoinHandle<Result<(), String>>)> = None;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert_eq!(file_hash(&engine).unwrap(), ENGINE_SHA256);
        std::fs::create_dir(&root).unwrap();
        created = true;
        windows::protect_directory(&root).unwrap();
        std::fs::create_dir(root.join("ca")).unwrap();
        std::fs::write(root.join("sentor_addon.py"), ADDON).unwrap();
        initialize_ca(&engine, &root).unwrap();
        let cert = windows::certificate(&certificate_path(&root), "check", "").unwrap();
        assert!(!cert.installed, "The integration test must use its own untrusted CA");
        report["certificate_trust"] = json!("curl --cacert only; Windows root store unchanged");
        report["certificate_thumbprint"] = json!(cert.thumbprint);
        let exe = std::env::current_exe().unwrap();
        windows::autostart(true, &exe, true).unwrap();
        task_added = true;
        windows::autostart(true, &exe, true).unwrap();
        report["autostart_created_twice"] = json!(true);
        passive::clear(); passive::start().unwrap();
        let start = || {
            phase("starting");
            let stop = Arc::new(AtomicBool::new(false));
            let cancel = stop.clone();
            let engine = engine.clone();
            let root = root.clone();
            let thread = std::thread::spawn(move || run_engine(&engine, &root, &cancel, false));
            (stop, thread)
        };
        let wait_ready = |running: &Option<(Arc<AtomicBool>, std::thread::JoinHandle<Result<(), String>>)>| {
            let deadline = Instant::now() + Duration::from_secs(75);
            while state_info().phase != "running" {
                assert!(!running.as_ref().unwrap().1.is_finished(), "Engine exited before readiness");
                assert!(Instant::now() < deadline, "Engine readiness timed out");
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        running = Some(start());
        wait_ready(&running);
        assert!(!state_info().automatic);
        assert!(state()["requests"].as_array().unwrap().is_empty(), "The local health check leaked into the journal");
        let send = |suffix: &str| {
            let url = format!("https://example.com/?sentor_https_integration={suffix}-{}", std::process::id());
            let proxy = format!("http://127.0.0.1:{}", state_info().proxy_port.unwrap());
            let child = Command::new("curl.exe").args(["-q", "-4", "--http1.1", "--noproxy", "", "--proxy", &proxy,
                "--connect-timeout", "10", "--max-time", "20", "-sS", "-o", "NUL", "-w", "%{http_code} %{size_download}", "--cacert"])
                .arg(certificate_path(&root)).arg(&url)
                .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
            let pid = child.id();
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success(), "curl TLS: {}", String::from_utf8_lossy(&output.stderr));
            assert!(String::from_utf8_lossy(&output.stdout).starts_with("200 "));
            (url, pid)
        };
        let (url, pid) = send("first");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let snapshot = state();
            if let Some(entry) = snapshot["requests"].as_array().unwrap().iter().find(|e| e["url"] == url && e["state"] == "complete") {
                assert_eq!(entry["status"], 200);
                assert!(entry["response_bytes"].as_u64().unwrap() > 0);
                assert_eq!(entry["pid"], pid);
                assert_eq!(entry["app"], "curl.exe");
                let port = entry["connection"]["local_port"].as_u64().unwrap() as u16;
                assert!(crate::trafsys::test_proxy_owner(pid, port, "example.com"), "ETW mapping lost original client");
                report["upstream_owner_matched"] = json!(true);
                report["request"] = entry.clone();
                report["detail"] = serde_json::to_value(passive::detail(entry["id"].as_u64().unwrap()).unwrap()).unwrap();
                break;
            }
            assert!(Instant::now() < deadline, "HTTPS request was not completed in the journal: {snapshot}");
            std::thread::sleep(Duration::from_millis(50));
        }
        passive::stop();
        let (paused_url, _) = send("paused");
        assert!(!state().to_string().contains(&paused_url));
        report["pause_preserves_connection"] = json!(true);
        let (cancel, thread) = running.take().unwrap();
        cancel.store(true, Ordering::Release);
        thread.join().unwrap().unwrap();
        report["engine_stopped"] = json!(true);
        passive::clear(); passive::start().unwrap();
        running = Some(start());
        wait_ready(&running);
        let (url, _) = send("restarted");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if state()["requests"].as_array().unwrap().iter().any(|entry| entry["url"] == url && entry["state"] == "complete") { break; }
            assert!(Instant::now() < deadline, "Restart did not resume capture");
            std::thread::sleep(Duration::from_millis(50));
        }
        report["engine_restart"] = json!(true);
        // Run only the raw observer, without changing the running app's ETW session.
        crate::httpdebug::firewall::configure(true).unwrap();
        firewall_added = true;
        crate::trafsys::start_test_http_capture();
        let deadline = Instant::now() + Duration::from_secs(10);
        while state()["capture_interfaces"].as_u64().unwrap_or(0) == 0 {
            assert!(Instant::now() < deadline, "Passive HTTP capture did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        let http_url = format!("http://example.com/?sentor_https_coexistence={}", std::process::id());
        let child = Command::new("curl.exe").args(["-q", "-4", "--http1.1", "--noproxy", "*", "--max-time", "20", "-sS", "-o", "NUL", &http_url])
            .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let pid = child.id();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "HTTP curl: {}", String::from_utf8_lossy(&output.stderr));
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let matching: Vec<_> = state()["requests"].as_array().unwrap().iter().filter(|entry| entry["url"] == http_url).cloned().collect();
            report["http_with_https"] = json!(matching);
            if matching.iter().any(|entry| entry["state"] == "complete") {
                assert_eq!(matching.len(), 1, "HTTP duplicated while HTTPS was on");
                assert_eq!(matching[0]["pid"], pid, "HTTP lost the application PID");
                assert_eq!(matching[0]["status"], 200);
                break;
            }
            assert!(Instant::now() < deadline, "HTTP journal failed while HTTPS was on: {}", report["http_with_https"]);
            std::thread::sleep(Duration::from_millis(50));
        }
    }));
    if let Some((cancel, thread)) = running {
        cancel.store(true, Ordering::Release);
        report["engine_cleanup"] = json!(thread.join().is_ok_and(|result| result.is_ok()));
    }
    if task_added {
        report["autostart_removed"] = json!(windows::autostart(false, &std::env::current_exe().unwrap(), true).is_ok());
    }
    crate::trafsys::stop_test_http_capture();
    if firewall_added {
        report["firewall_removed"] = json!(crate::httpdebug::firewall::configure(false).is_ok());
    }
    report["certificate_store_unchanged"] = json!(windows::certificate(&certificate_path(&root), "check", "").is_ok_and(|cert| !cert.installed));
    if created { report["temporary_ca_removed"] = json!(std::fs::remove_dir_all(&root).is_ok()); }
    report["success"] = json!(outcome.is_ok());
    if let Err(error) = outcome {
        report["error"] = json!(error.downcast_ref::<String>().cloned().or_else(|| error.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_else(|| "panic".into()));
    }
    std::fs::write(&report_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    println!("{}", report);
    assert_eq!(report["success"], true);
    assert_eq!(report["certificate_store_unchanged"], true);
    assert_eq!(report["autostart_removed"], true);
    assert_eq!(report["engine_cleanup"], true);
    assert_eq!(report["firewall_removed"], true);
    assert_eq!(report["temporary_ca_removed"], true);
}
