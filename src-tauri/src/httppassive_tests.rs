use super::*;


struct Cleanup;
impl Drop for Cleanup {
    fn drop(&mut self) {
        stop();
        clear();
    }
}

fn setup() -> (std::sync::MutexGuard<'static, ()>, Cleanup) {
    let lock = TEST_JOURNAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    stop();
    clear();
    start().unwrap();
    (lock, Cleanup)
}

fn packet(outgoing: bool, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 40];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&((40 + data.len()) as u16).to_be_bytes());
    bytes[9] = 6;
    let (source, destination, source_port, destination_port) = if outgoing {
        ([192, 0, 2, 1], [203, 0, 113, 44], 50000u16, 8080u16)
    } else {
        ([203, 0, 113, 44], [192, 0, 2, 1], 8080u16, 50000u16)
    };
    bytes[12..16].copy_from_slice(&source);
    bytes[16..20].copy_from_slice(&destination);
    bytes[20..22].copy_from_slice(&source_port.to_be_bytes());
    bytes[22..24].copy_from_slice(&destination_port.to_be_bytes());
    bytes[24..28].copy_from_slice(&seq.to_be_bytes());
    bytes[32] = 0x50;
    bytes[33] = flags;
    bytes.extend(data);
    bytes
}

fn observe(observer: &mut Observer, outgoing: bool, seq: u32, flags: u8, data: &[u8]) {
    observer.observe(
        &packet(outgoing, seq, flags, data),
        Ipv4Addr::new(192, 0, 2, 1),
    );
}

fn connect(observer: &mut Observer, client: u32, server: u32) {
    observe(observer, true, client.wrapping_sub(1), 2, b"");
    observe(observer, false, server.wrapping_sub(1), 0x12, b"");
}

#[test]
fn split_reordered_retransmitted_pipeline_and_chunked_bodies() {
    let (_lock, _cleanup) = setup();
    let mut observer = Observer::new();
    connect(&mut observer, 100, 1000);
    let body = b"GET /body-is-not-a-request HTTP/1.1\r\nHost: fake.invalid\r\n\r\n";
    let mut request = format!("POST /upload?full=query HTTP/1.1\r\nHost: api.example.com:8080\r\nAuthorization: Bearer dummy-secret\r\nCookie: session=private\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    request.extend(body);
    request.extend(b"GET /next HTTP/1.1\r\nHost: api.example.com:8080\r\n\r\n");
    // Метод и заголовки разбиты; середина приходит раньше начала и повторяется.
    observe(&mut observer, true, 102, 0x18, &request[2..80]);
    observe(&mut observer, true, 102, 0x18, &request[2..80]);
    observe(&mut observer, true, 100, 0x18, &request[..2]);
    observe(&mut observer, true, 170, 0x18, &request[70..]);
    observe(&mut observer, true, 100, 0x18, &request);
    let requests = state_info().requests;
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(
        requests[0].url,
        "http://api.example.com:8080/upload?full=query"
    );
    assert_eq!(requests[0].request_bytes, body.len() as u64);
    assert_eq!(requests[1].url, "http://api.example.com:8080/next");
    let response = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\nSet-Cookie: secret=value\r\n\r\n2;x=y\r\npo\r\n2\r\nng\r\n0\r\nX-Trailer: ignored\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    // Побайтовая подача проверяет границы chunk size, CRLF и trailers.
    for (index, byte) in response.iter().enumerate() {
        observe(
            &mut observer,
            false,
            1000 + index as u32,
            0x18,
            std::slice::from_ref(byte),
        );
    }
    observe(&mut observer, false, 1000, 0x18, response);
    let requests = state_info().requests;
    assert_eq!(requests.len(), 2);
    assert_eq!(
        (
            requests[0].status,
            requests[0].response_bytes,
            requests[0].state
        ),
        (Some(201), 4, "complete")
    );
    assert_eq!(
        (
            requests[1].status,
            requests[1].response_bytes,
            requests[1].state
        ),
        (Some(200), 5, "complete")
    );
    let detail = detail(requests[0].id).unwrap();
    let serialized = serde_json::to_string(&detail).unwrap();
    assert!(
        !serialized.contains("dummy-secret")
            && !serialized.contains("session=private")
            && !serialized.contains("secret=value")
    );
    assert!(detail
        .request_headers
        .iter()
        .any(|header| header.name == "authorization" && header.value == "[скрыто]"));
}

#[test]
fn chunked_upload_head_204_and_close_delimited_response() {
    let (_lock, _cleanup) = setup();
    let mut observer = Observer::new();
    connect(&mut observer, u32::MAX - 20, 1000);
    let request = b"POST /chunk HTTP/1.1\r\nHost: test.example\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n\r\nHEAD /meta HTTP/1.1\r\nHost: test.example\r\n\r\nGET /empty HTTP/1.1\r\nHost: test.example\r\n\r\nGET /close HTTP/1.0\r\n\r\n";
    for (index, byte) in request.iter().enumerate() {
        observe(
            &mut observer,
            true,
            (u32::MAX - 20).wrapping_add(index as u32),
            0x18,
            std::slice::from_ref(byte),
        );
    }
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nHTTP/1.1 204 No Content\r\n\r\nHTTP/1.0 200 OK\r\n\r\nGET /still-body HTTP/1.1\r\nHost: fake.invalid\r\n\r\n";
    observe(&mut observer, false, 1000, 0x18, response);
    let requests = state_info().requests;
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[0].request_bytes, 4);
    assert!(requests[..3]
        .iter()
        .all(|request| request.state == "complete"));
    assert_eq!(requests[1].response_bytes, 0);
    assert_eq!(requests[3].state, "receiving");
    assert_eq!(requests[3].url, "http://203.0.113.44:8080/close");
    assert!(!detail(requests[3].id)
        .unwrap()
        .request_headers
        .iter()
        .any(|header| header.name == "host"));
    observe(
        &mut observer,
        false,
        1000 + response.len() as u32,
        0x11,
        b"",
    );
    assert_eq!(state_info().requests[3].state, "complete");
}

#[test]
fn pause_clear_missing_packets_and_resume_do_not_fabricate_requests() {
    let (_lock, _cleanup) = setup();
    let mut observer = Observer::new();
    // Без SYN нельзя принимать похожий текст в середине тела за запрос.
    let request = b"GET / HTTP/1.1\r\nHost: test.example\r\n\r\n";
    observe(&mut observer, true, 100, 0x18, request);
    assert!(state_info().requests.is_empty());
    connect(&mut observer, 100, 1000);
    observe(&mut observer, true, 100, 0x18, request);
    let id = state_info().requests[0].id;
    stop();
    assert_eq!(detail(id).unwrap().request.state, "partial");
    observe(
        &mut observer,
        false,
        1000,
        0x18,
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(detail(id).unwrap().request.status, None);
    clear();
    start().unwrap();
    observe(
        &mut observer,
        true,
        100 + request.len() as u32,
        0x18,
        request,
    );
    assert!(state_info().requests.is_empty());
    connect(&mut observer, 200, 2000);
    observe(&mut observer, true, 200, 0x18, request);
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n";
    observe(&mut observer, false, 2000, 0x18, response);
    observe(
        &mut observer,
        false,
        2000 + response.len() as u32 + 5,
        0x18,
        b"tail",
    );
    let flow = observer.flows.values_mut().next().unwrap();
    flow.server.gap_since = Some(Instant::now() - GAP_TIMEOUT - Duration::from_secs(1));
    observer.cleanup();
    assert_eq!(state_info().requests[0].state, "partial");
    assert!(state_info().requests[0]
        .capture_note
        .as_deref()
        .unwrap()
        .contains("TCP"));
    clear();
    observe(
        &mut observer,
        false,
        2000 + response.len() as u32,
        0x18,
        b"12345",
    );
    assert!(state_info().requests.is_empty());
}

#[test]
fn encrypted_traffic_ambiguous_framing_and_header_limits() {
    let (_lock, _cleanup) = setup();
    let mut observer = Observer::new();
    connect(&mut observer, 100, 1000);
    observe(
        &mut observer,
        true,
        100,
        0x18,
        b"\x16\x03\x01\x00\x10encrypted-data",
    );
    assert!(state_info().requests.is_empty());
    connect(&mut observer, 200, 2000);
    observe(&mut observer, true, 200, 0x18, b"POST / HTTP/1.1\r\nHost: test.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n");
    assert!(state_info().requests.is_empty());
    connect(&mut observer, 300, 3000);
    let request = format!(
        "GET / HTTP/1.1\r\nHost: test.example\r\nX-Large: {}\r\n\r\n",
        "a".repeat(super::super::HEADER_BYTES_MAX + 1)
    );
    observe(&mut observer, true, 300, 0x18, request.as_bytes());
    let entry = detail(state_info().requests[0].id).unwrap();
    assert!(entry.request_headers_truncated);
    assert!(
        entry
            .request_headers
            .iter()
            .map(|header| header.name.len() + header.value.len())
            .sum::<usize>()
            <= super::super::HEADER_BYTES_MAX
    );
    // IPv4 fragment не допускается к TCP-разбору.
    let mut fragment = packet(true, 300, 0x18, request.as_bytes());
    fragment[6] = 0x20;
    assert!(super::packet(&fragment, Ipv4Addr::new(192, 0, 2, 1)).is_none());
}

#[test]
fn response_gap_before_fin_stays_partial_and_upgrade_stops_http_parsing() {
    let (_lock, _cleanup) = setup();
    let mut observer = Observer::new();
    connect(&mut observer, 100, 1000);
    observe(
        &mut observer,
        true,
        100,
        0x18,
        b"GET / HTTP/1.1\r\nHost: test.example\r\n\r\n",
    );
    let response = b"HTTP/1.0 200 OK\r\n\r\nfirst";
    observe(&mut observer, false, 1000, 0x18, response);
    observe(
        &mut observer,
        false,
        1000 + response.len() as u32 + 5,
        0x11,
        b"",
    );
    assert_eq!(state_info().requests[0].state, "partial");
    clear();
    connect(&mut observer, 200, 2000);
    let upgrade = b"GET /socket HTTP/1.1\r\nHost: test.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    observe(&mut observer, true, 200, 0x18, upgrade);
    observe(
        &mut observer,
        false,
        2000,
        0x18,
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    );
    observe(
        &mut observer,
        true,
        200 + upgrade.len() as u32,
        0x18,
        b"GET /fake HTTP/1.1\r\nHost: fake.invalid\r\n\r\n",
    );
    assert_eq!(state_info().requests.len(), 1);
    assert_eq!(state_info().requests[0].status, Some(101));
}

#[test]
fn early_response_waits_for_request_body_and_half_close_preserves_reply() {
    let (_lock, _cleanup) = setup();
    let mut observer = Observer::new();
    connect(&mut observer, 100, 1000);
    let head = b"POST /early HTTP/1.1\r\nHost: test.example\r\nContent-Length: 4\r\n\r\n";
    observe(&mut observer, true, 100, 0x18, head);
    observe(
        &mut observer,
        false,
        1000,
        0x18,
        b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n",
    );
    let entry = &state_info().requests[0];
    assert_eq!(entry.status, Some(413));
    assert_ne!(entry.state, "complete");
    observe(&mut observer, true, 100 + head.len() as u32, 0x18, b"data");
    let entry = &state_info().requests[0];
    assert_eq!((entry.state, entry.request_bytes), ("complete", 4));

    clear();
    connect(&mut observer, 200, 2000);
    observe(&mut observer, true, 200, 0x18, head);
    observe(
        &mut observer,
        false,
        2000,
        0x18,
        b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n",
    );
    observe(&mut observer, true, 200 + head.len() as u32, 0x11, b"");
    assert_eq!(state_info().requests[0].state, "partial");

    clear();
    connect(&mut observer, 300, 3000);
    let request = b"GET /half-close HTTP/1.1\r\nHost: test.example\r\n\r\n";
    observe(&mut observer, true, 300, 0x19, request);
    observe(
        &mut observer,
        false,
        3000,
        0x19,
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
    );
    let entry = &state_info().requests[0];
    assert_eq!((entry.state, entry.response_bytes), ("complete", 5));
}

#[test]
fn repeated_syn_does_not_duplicate_request_and_missing_syn_ack_is_partial() {
    let (_lock, _cleanup) = setup();
    let mut observer = Observer::new();
    connect(&mut observer, 100, 1000);
    let request = b"GET /retry HTTP/1.1\r\nHost: test.example\r\n\r\n";
    observe(&mut observer, true, 100, 0x18, request);
    observe(&mut observer, true, 99, 2, b"");
    observe(&mut observer, false, 999, 0x12, b"");
    observe(&mut observer, true, 100, 0x18, request);
    observe(
        &mut observer,
        false,
        1000,
        0x18,
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    );
    let requests = state_info().requests;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].state, "complete");

    clear();
    observe(&mut observer, true, 199, 2, b"");
    observe(&mut observer, true, 200, 0x18, request);
    // Без SYN/ACK похожий текст внутри ответа нельзя принять за его начало.
    observe(
        &mut observer,
        false,
        2000,
        0x18,
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    );
    let entry = &state_info().requests[0];
    assert_eq!(entry.state, "partial");
    assert_eq!(entry.status, None);
    assert!(entry
        .capture_note
        .as_deref()
        .unwrap()
        .contains("Начало ответа"));
}

#[test]
fn outgoing_acks_detect_missing_vpn_responses_and_preserve_slow_replies() {
    let (_lock, _cleanup) = setup();
    let mut observer = Observer::new();
    let local = Ipv4Addr::new(192, 0, 2, 1);
    let request = b"GET /direct HTTP/1.1\r\nHost: test.example\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let outgoing = |observer: &mut Observer, seq: u32, ack: u32, flags: u8, data: &[u8]| {
        let mut bytes = packet(true, seq, flags, data);
        bytes[28..32].copy_from_slice(&ack.to_be_bytes());
        observer.observe(&bytes, local);
    };

    // Реальный случай на CSQTT: SYN, ACK, GET, ACK ответа и FIN видны,
    // но ни SYN/ACK сервера, ни байты ответа raw-сокету не передаются.
    observe(&mut observer, true, 99, 2, b"");
    outgoing(&mut observer, 100, 1000, 0x10, b"");
    outgoing(&mut observer, 100, 1000, 0x18, request);
    outgoing(&mut observer, 100 + request.len() as u32, 1600, 0x11, b"");
    assert_eq!(state_info().requests[0].state, "sending");
    observer.flows.values_mut().next().unwrap().server_gap_since =
        Some(Instant::now() - GAP_TIMEOUT - Duration::from_secs(1));
    observer.cleanup();
    let entry = &state_info().requests[0];
    assert_eq!((entry.state, entry.status, entry.response_bytes), ("partial", None, 0));
    assert!(entry.capture_note.as_deref().unwrap().contains("Входящие TCP-пакеты"));

    // При известном SYN/ACK один только медленный ответ и half-close
    // не означают потери захвата: ACK не ушёл за наблюдённые байты.
    clear();
    connect(&mut observer, 200, 2000);
    outgoing(&mut observer, 200, 2000, 0x19, request);
    let flow = observer.flows.values_mut().next().unwrap();
    flow.last = Instant::now() - GAP_TIMEOUT - Duration::from_secs(1);
    assert!(flow.server_gap_since.is_none());
    observer.cleanup();
    assert_eq!(state_info().requests[0].state, "sending");
    observe(&mut observer, false, 2000, 0x18, response);
    assert_eq!(state_info().requests[0].state, "complete");

    // Ответ целиком потерян после наблюдавшегося рукопожатия.
    clear();
    connect(&mut observer, 300, 3000);
    outgoing(&mut observer, 300, 3000, 0x18, request);
    outgoing(&mut observer, 300 + request.len() as u32, 3300, 0x10, b"");
    observer.flows.values_mut().next().unwrap().server_gap_since =
        Some(Instant::now() - GAP_TIMEOUT - Duration::from_secs(1));
    observer.cleanup();
    assert_eq!(state_info().requests[0].state, "partial");

    // ACK может попасть в очередь раньше копии ответа. Позднее получение
    // всех байтов снимает подозрение, включая переход номера TCP через 0.
    clear();
    let server = u32::MAX - 10;
    connect(&mut observer, 400, server);
    outgoing(&mut observer, 400, server, 0x18, request);
    outgoing(&mut observer, 400 + request.len() as u32,
        server.wrapping_add(response.len() as u32), 0x10, b"");
    assert!(observer.flows.values().next().unwrap().server_gap_since.is_some());
    observe(&mut observer, false, server, 0x18, response);
    assert!(observer.flows.values().next().unwrap().server_gap_since.is_none());
    observer.cleanup();
    let entry = &state_info().requests[0];
    assert_eq!((entry.state, entry.status, entry.response_bytes), ("complete", Some(200), 5));
}

#[test]
fn journal_limit_clear_and_capture_status_follow_lifecycle() {
    let (_lock, _cleanup) = setup();
    let mut observer = Observer::new();
    connect(&mut observer, 100, 1000);
    let request = b"GET /bounded HTTP/1.1\r\nHost: test.example\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let mut client = 100;
    let mut server = 1000;
    for _ in 0..REQUEST_MAX + 3 {
        observe(&mut observer, true, client, 0x18, request);
        observe(&mut observer, false, server, 0x18, response);
        client += request.len() as u32;
        server += response.len() as u32;
    }
    let state = state_info();
    assert_eq!((state.requests.len(), state.evicted), (REQUEST_MAX, 3));
    assert!(state.requests.iter().all(|entry| entry.state == "complete"));
    let old_id = state.requests.last().unwrap().id;
    clear();
    observe(&mut observer, true, client, 0x18, request);
    observe(&mut observer, false, server, 0x18, response);
    let state = state_info();
    assert_eq!((state.requests.len(), state.evicted), (1, 0));
    assert!(state.requests[0].id > old_id);
    assert!(detail(old_id).is_err());

    let first = Ipv4Addr::new(192, 0, 2, 1);
    let second = Ipv4Addr::new(192, 0, 2, 2);
    capture_addresses_changed(&HashSet::new());
    assert!(state_info().error.is_some());
    capture_addresses_changed(&HashSet::from([first, second]));
    capture_opened(first);
    capture_closed(second, Some("access denied".into()));
    let state = state_info();
    assert_eq!(state.capture_interfaces, 1);
    assert!(state.error.as_deref().unwrap().contains("не на всех"));
    capture_addresses_changed(&HashSet::from([first]));
    assert!(state_info().error.is_none());
    capture_closed(first, None);
    capture_addresses_changed(&HashSet::new());
    assert_eq!(state_info().capture_interfaces, 0);
}

#[test]
fn idle_recognized_keepalive_flow_is_evicted() {
    let (_lock, _cleanup) = setup();
    let mut observer = Observer::new();
    connect(&mut observer, 100, 1000);
    let flow = observer.flows.values_mut().next().unwrap();
    // распознанное keep-alive соединение без активных запросов не должно
    // висеть до FLOW_MAX и вытеснять живые потоки
    flow.recognized = true;
    assert!(flow.inflight.is_empty());
    flow.last = Instant::now() - FLOW_IDLE - Duration::from_secs(1);
    observer.cleanup();
    assert!(observer.flows.is_empty());
}
