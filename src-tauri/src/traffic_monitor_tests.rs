use super::*;

fn monitor_for_test() -> Monitor {
    Monitor::new(std::env::temp_dir().join(format!("sentor-traffic-test-{}.json", uuid::Uuid::new_v4())))
}

fn delta(app: &str, host: &str, route: &str, down: u64, up: u64) -> Delta {
    Delta { app: app.into(), host: host.into(), route: route.into(), down, up, ..Delta::default() }
}

#[test]
fn records_directions_hosts_and_routes_without_tunnel_duplication() {
    let mut g = monitor_for_test(); let t = now();
    g.record(t, vec![delta("browser.exe", "one.test", "vpn", 1200, 80),
        delta("browser.exe", "two.test", "direct", 2400, 160),
        delta("sing-box.exe", "tunnel.test", "direct", 5000, 500)], 4000, 300, true, true);
    assert_eq!(g.buckets.len(), 2);
    assert_eq!(g.buckets.values().map(|b| b.down).sum::<u64>(), 3600);
    assert_eq!(g.buckets.values().map(|b| b.up).sum::<u64>(), 240);
    assert_eq!(g.samples[0].apps.len(), 2);
    assert!(g.disk.events.is_empty(), "initial snapshot establishes known applications");
}

#[test]
fn midnight_keeps_deltas_in_separate_local_days() {
    let mut g = monitor_for_test();
    let midnight = Local.with_ymd_and_hms(2026, 12, 13, 0, 0, 0).earliest().unwrap().timestamp() as u64;
    g.record(midnight - 1, vec![delta("a.exe", "x", "direct", 10, 2)], 0, 0, false, true);
    g.record(midnight, vec![delta("a.exe", "x", "direct", 20, 3)], 0, 0, false, true);
    let before = g.buckets.values().find(|b| b.date == "2026-12-12").unwrap();
    let after = g.buckets.values().find(|b| b.date == "2026-12-13").unwrap();
    assert_eq!((before.hour, before.down, before.up), (Some(23), 10, 2));
    assert_eq!((after.hour, after.down, after.up), (Some(0), 20, 3));
}

#[test]
fn speed_requires_continuous_duration_and_does_not_count_upload() {
    let mut g = monitor_for_test(); let t = now();
    g.disk.rules.retain(|r| r.kind == "speed");
    g.disk.rules[0].threshold = 1.0; g.disk.rules[0].duration = 3;
    let rows = || vec![delta("a.exe", "x", "vpn", 250_000, 0)];
    g.record(t, rows(), 0, 0, true, true);
    g.record(t + 1, rows(), 0, 0, true, true);
    assert!(g.disk.events.is_empty());
    g.record(t + 2, rows(), 0, 0, true, true);
    assert_eq!(g.disk.events.len(), 1);
    assert_eq!(g.disk.events[0].actual, 2.0);
    g.record(t + 3, vec![delta("a.exe", "x", "vpn", 0, 9_000_000)], 0, 0, true, true);
    assert!(!g.sustained.contains_key("speed"));
    g.record(t + 4, rows(), 0, 0, true, true);
    assert_eq!(g.disk.events[0].count, 1);
}

#[test]
fn quota_obeys_source_and_known_hour() {
    let mut g = monitor_for_test(); let t = now();
    g.record(t, vec![delta("a.exe", "x", "vpn", 800_000_000, 200_000_000),
        delta("a.exe", "y", "direct", 2_000_000_000, 0)], 0, 0, true, true);
    let mut rule = g.disk.rules.iter().find(|r| r.kind == "volume").unwrap().clone();
    rule.source = "vpn".into(); rule.window = "hour".into();
    assert_eq!(g.volume(&rule, t), 1.0);
    rule.source = "all".into(); assert_eq!(g.volume(&rule, t), 3.0);
    rule.app = "other.exe".into(); assert_eq!(g.volume(&rule, t), 0.0);
}

#[test]
fn pause_suppresses_new_events_and_new_apps_survive_serialization() {
    let mut g = monitor_for_test(); let t = now();
    g.record(t, vec![delta("known.exe", "x", "direct", 100, 0)], 0, 0, false, true);
    g.record(t + 1, vec![delta("new.exe", "x", "direct", 100, 0)], 0, 0, false, true);
    assert_eq!(g.disk.events.len(), 1);
    g.disk.events[0].read = true; g.disk.events[0].snoozed_until = Some((t + 3600) * 1000);
    g.disk.paused = true;
    g.record(t + 2, vec![delta("paused.exe", "x", "direct", 100, 0)], 0, 0, false, true);
    assert_eq!(g.disk.events.len(), 1);
    let disk: Disk = serde_json::from_slice(&serde_json::to_vec(&g.export()).unwrap()).unwrap();
    assert!(disk.known_apps.contains("new")); assert!(disk.paused);
    assert!(disk.events[0].read); assert!(disk.events[0].snoozed_until.is_some());
    assert_eq!(disk.buckets.iter().map(|b| b.down).sum::<u64>(), 300);
}

#[test]
fn unknown_route_does_not_trigger_route_rule() {
    let mut g = monitor_for_test(); let t = now();
    g.disk.rules.retain(|r| r.kind == "route"); g.disk.rules[0].enabled = true;
    g.record(t, vec![delta("a.exe", "x", "unknown", 100, 0)], 0, 0, true, true);
    assert!(g.disk.events.is_empty());
    g.record(t + 1, vec![delta("a.exe", "x", "direct", 100, 0)], 0, 0, false, true);
    assert!(g.disk.events.is_empty());
    g.record(t + 2, vec![delta("a.exe", "x", "direct", 100, 0)], 0, 0, true, true);
    assert_eq!(g.disk.events.len(), 1);
}

#[test]
fn rule_validation_rejects_invalid_threshold_and_route() {
    let mut rule = Disk::default().rules.remove(0);
    rule.threshold = f64::NAN; assert!(rule.validate().is_err());
    rule.threshold = 10.0; rule.kind = "route".into(); assert!(rule.validate().is_err());
    rule.source = "direct".into(); assert!(rule.validate().is_ok());
}

#[test]
fn repeated_rule_events_respect_snooze_and_cooldown() {
    let mut g = monitor_for_test(); let t = now();
    let rule = g.disk.rules[0].clone(); let row = delta("a.exe", "x", "vpn", 1, 0);
    g.emit(&rule, &row, t, 35.0, 30);
    g.disk.events[0].read = true; g.disk.events[0].snoozed_until = Some((t + 60) * 1000);
    g.emit(&rule, &row, t + 1, 36.0, 31);
    assert_eq!(g.disk.events[0].count, 1);
    g.emit(&rule, &row, t + 10, 40.0, 40);
    assert_eq!(g.disk.events[0].count, 2); assert!(g.disk.events[0].read);
    g.emit(&rule, &row, t + 61, 42.0, 91);
    assert_eq!(g.disk.events[0].count, 3); assert!(!g.disk.events[0].read);
    g.emit(&rule, &row, t + 61 + rule.cooldown + 1, 48.0, 30);
    assert_eq!(g.disk.events.len(), 2);
}

#[test]
fn route_rule_counts_each_connection_once_and_port_reuse_is_new() {
    let mut g = monitor_for_test(); let t = now();
    g.disk.rules.retain(|r| r.kind == "route"); g.disk.rules[0].enabled = true;
    let mut row = delta("a.exe", "x", "direct", 100, 0); row.connection = "first-flow".into();
    g.record(t, vec![row.clone()], 0, 0, true, true);
    g.record(t+10, vec![row.clone()], 0, 0, true, true);
    assert_eq!(g.disk.events[0].count, 1);
    row.connection = "reused-port-new-flow".into();
    g.record(t+11, vec![row], 0, 0, true, true);
    assert_eq!(g.disk.events[0].count, 2);
}

#[test]
fn atomic_file_replacement_restores_history_rules_and_event_state() {
    let mut g = monitor_for_test(); let t = now();
    g.record(t, vec![delta("browser.EXE", "one.test", "vpn", 1024, 512)], 0, 0, true, true);
    g.record(t+1, vec![delta("new.exe", "two.test", "direct", 2048, 256)], 0, 0, false, true);
    g.disk.events[0].read = true; g.disk.events[0].snoozed_until = Some((t+3600)*1000);
    write_snapshot(&g.file, &g.export()).unwrap();
    g.disk.paused = true; g.disk.rules[0].threshold = 123.0;
    write_snapshot(&g.file, &g.export()).unwrap();
    let restored = Monitor::new(g.file.clone());
    assert!(restored.disk.paused); assert_eq!(restored.disk.rules[0].threshold,123.0);
    assert!(restored.disk.events[0].read); assert!(restored.disk.events[0].snoozed_until.is_some());
    assert_eq!(restored.buckets.values().map(|b| b.down).sum::<u64>(),3072);
    assert_eq!(restored.buckets.values().map(|b| b.up).sum::<u64>(),768);
    assert!(restored.disk.known_apps.contains("browser"));
    std::fs::remove_file(g.file).unwrap();
}
