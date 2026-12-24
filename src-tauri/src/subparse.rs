// Subscription body parsing and converters - port of Go vpnParseSubscriptionBody,
// vpnDetectBodyFormat, vpnProxyFromOutbound, vpnProxiesFromJSON, vpnProxiesFromClash
// and the userinfo helpers (vpn.go).
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;

use crate::logging::log_add;
use crate::models::VpnProxy;
use crate::vpnlinks::{b64_decode, new_id, parse_link, parse_port, port_ok};
use crate::subfetch::is_client_link;

// parseSubUserinfo — разбор заголовка subscription-userinfo:
// «upload=12; download=34; total=56; expire=1712345678».
pub fn parse_sub_userinfo(s: &str) -> (i64, i64, i64, i64) {
    let (mut up, mut down, mut total, mut expire) = (0i64, 0i64, 0i64, 0i64);
    for part in s.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let Ok(v) = v.trim().parse::<i64>() else {
            continue;
        };
        match k.trim().to_lowercase().as_str() {
            "upload" => up = v,
            "download" => down = v,
            "total" => total = v,
            "expire" => expire = v,
            _ => {}
        }
    }
    (up, down, total, expire)
}

// subMaybeB64 — profile-title и announce часто приходят как «base64:…».
pub fn sub_maybe_b64(s: &str) -> String {
    let s = s.trim();
    if s.len() > 7 && s.get(..7).map(|p| p.eq_ignore_ascii_case("base64:")).unwrap_or(false) {
        let rest = s[7..].trim();
        if let Ok(dec) = b64_decode(rest) {
            let dec = dec.trim().to_string();
            if !dec.is_empty() {
                return dec;
            }
        }
        // декод не удался: пустая строка теряла название профиля/объявление
        // полностью — оставляем исходник
        return s.to_string();
    }
    s.to_string()
}

// ---------- конвертеры форматов ----------

fn vpn_j_str(m: &serde_json::Map<String, Value>, k: &str) -> String {
    m.get(k)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn vpn_j_int(m: &serde_json::Map<String, Value>, k: &str) -> i32 {
    m.get(k).and_then(|v| v.as_f64()).map(|f| f as i32).unwrap_or(0)
}

fn vpn_j_bool(m: &serde_json::Map<String, Value>, k: &str) -> bool {
    m.get(k).and_then(|v| v.as_bool()).unwrap_or(false)
}

fn obj(v: &Value) -> Option<&serde_json::Map<String, Value>> {
    v.as_object()
}

// jstr_list — поле бывает строкой ("h2,http/1.1") или массивом (["h2"]):
// alpn и path в Xray-конфигах встречаются в обоих видах.
fn jstr_list(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Array(arr)) => {
            let mut parts = Vec::new();
            for it in arr {
                if let Some(s) = it.as_str() {
                    let t = s.trim();
                    if !t.is_empty() {
                        parts.push(t.to_string());
                    }
                }
            }
            parts.join(",")
        }
        _ => String::new(),
    }
}

fn first_nonempty(vals: impl IntoIterator<Item = String>) -> String {
    vals.into_iter().find(|s| !s.is_empty()).unwrap_or_default()
}

// jbool_lenient — bool, но панели пишут и "true"/1 строкой.
fn jbool_lenient(m: &serde_json::Map<String, Value>, k: &str) -> bool {
    match m.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => matches!(s.trim().to_lowercase().as_str(), "1" | "true" | "yes"),
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        _ => false,
    }
}

// jport — порт числом или строкой ("443"), как в v2rayN-ветке.
fn jport(m: &serde_json::Map<String, Value>, k: &str) -> i32 {
    match m.get(k) {
        Some(Value::Number(n)) => n.as_f64().map(|f| f as i32).unwrap_or(0),
        Some(Value::String(s)) => parse_port(s),
        _ => 0,
    }
}

// json_cfg_name — имя конфига целиком: "remarks" у Xray/v2ray, "tag" у sing-box.
fn json_cfg_name(m: &serde_json::Map<String, Value>) -> String {
    first_nonempty([vpn_j_str(m, "remarks"), vpn_j_str(m, "tag")])
}

// vpnProxyFromOutbound — outbound из sing-box JSON → VpnProxy
fn proxy_from_outbound(m: &serde_json::Map<String, Value>) -> Option<VpnProxy> {
    let mut proto = vpn_j_str(m, "type").to_lowercase();
    if proto == "shadowsocks" {
        proto = "ss".into();
    }
    let host = vpn_j_str(m, "server");
    let port = vpn_j_int(m, "server_port");
    if host.is_empty() || !port_ok(port) {
        return None;
    }
    match proto.as_str() {
        "vless" | "vmess" | "trojan" | "ss" | "hysteria2" => {}
        _ => return None, // direct/block/other — не серверы
    }
    let mut extra: HashMap<String, String> = HashMap::new();
    match proto.as_str() {
        "vless" | "vmess" => {
            extra.insert("cred".into(), vpn_j_str(m, "uuid"));
            if proto == "vmess" {
                extra.insert("aid".into(), vpn_j_int(m, "alter_id").to_string());
            }
        }
        "trojan" | "hysteria2" => {
            extra.insert("cred".into(), vpn_j_str(m, "password"));
            if proto == "hysteria2" {
                // из sing-box JSON обфускация и порты-хопы терялись молча —
                // ключ с обязательным obfs не подключался
                if let Some(o) = m.get("obfs").and_then(obj) {
                    let ot = vpn_j_str(o, "type");
                    if !ot.is_empty() {
                        extra.insert("obfs".into(), ot);
                        let op = vpn_j_str(o, "password");
                        if !op.is_empty() {
                            extra.insert("obfs-password".into(), op);
                        }
                    }
                }
                let sp = match m.get("server_ports") {
                    // sing-box сериализует server_ports МАССИВОМ ["2000:4000", …]:
                    // строковый vpn_j_str молча терял mport целиком, и
                    // port hopping у ключей из sing-box-конфигов не работал
                    Some(Value::Array(arr)) => {
                        let mut parts = Vec::new();
                        for it in arr {
                            if let Some(s) = it.as_str() {
                                let t = s.trim();
                                if !t.is_empty() {
                                    parts.push(t.to_string());
                                }
                            }
                        }
                        parts.join(",")
                    }
                    _ => vpn_j_str(m, "server_ports"),
                };
                if !sp.is_empty() {
                    extra.insert("mport".into(), sp);
                }
            }
        }
        "ss" => {
            extra.insert("method".into(), vpn_j_str(m, "method"));
            extra.insert("cred".into(), vpn_j_str(m, "password"));
        }
        _ => {}
    }
    let flow = vpn_j_str(m, "flow");
    if !flow.is_empty() {
        extra.insert("flow".into(), flow);
    }
    // TLS ставим только если он реально включён: "tls": {"enabled": false}
    // не должен конвертироваться как TLS-ключ.
    if let Some(t) = m.get("tls").and_then(obj) {
        if vpn_j_bool(t, "enabled") {
            let sni = vpn_j_str(t, "server_name");
            if !sni.is_empty() {
                extra.insert("sni".into(), sni);
            }
            if vpn_j_bool(t, "insecure") {
                extra.insert("allowInsecure".into(), "1".into());
            }
            if let Some(u) = t.get("utls").and_then(obj) {
                let fp = vpn_j_str(u, "fingerprint");
                if !fp.is_empty() {
                    extra.insert("fp".into(), fp);
                }
            }
            match t.get("reality").and_then(obj) {
                Some(rl) => {
                    let pk = vpn_j_str(rl, "public_key");
                    if !pk.is_empty() {
                        extra.insert("security".into(), "reality".into());
                        extra.insert("pbk".into(), pk);
                        let sid = vpn_j_str(rl, "short_id");
                        if !sid.is_empty() {
                            extra.insert("sid".into(), sid);
                        }
                    } else {
                        // reality-объект есть, но public_key пуст (битая панель):
                        // без фолбэка узел уходил в конфиг ВООБЩЕ без TLS,
                        // хотя tls.enabled=true
                        extra.insert("security".into(), "tls".into());
                    }
                }
                None => {
                    extra.insert("security".into(), "tls".into());
                }
            }
        }
    }
    if let Some(tr) = m.get("transport").and_then(obj) {
        let tt = vpn_j_str(tr, "type");
        if !tt.is_empty() {
            extra.insert("type".into(), tt);
        }
        let pt = vpn_j_str(tr, "path");
        if !pt.is_empty() {
            extra.insert("path".into(), pt);
        }
        if let Some(hh) = tr.get("headers").and_then(obj) {
            let h = vpn_j_str(hh, "Host");
            if !h.is_empty() {
                extra.insert("host".into(), h);
            }
        }
        let sn = vpn_j_str(tr, "service_name");
        if !sn.is_empty() {
            extra.insert("servicename".into(), sn);
        }
    }
    let mut name = vpn_j_str(m, "tag");
    if name.is_empty() {
        name = host.clone();
    }
    Some(VpnProxy {
        id: new_id(),
        proto,
        name,
        host,
        port,
        raw: String::new(),
        sub_id: None,
        manual: None,
        extra: Some(extra),
    })
}

// xray_stream_extra — streamSettings Xray-outbound → поля extra. Ключи те же,
// что читает vpnconfig::xray_outbound, поэтому импортированный из конфига ключ
// снова собирается в рабочий outbound.
fn xray_stream_extra(m: &serde_json::Map<String, Value>, extra: &mut HashMap<String, String>) {
    let Some(ss) = m.get("streamSettings").and_then(obj) else {
        return;
    };
    let mut net = vpn_j_str(ss, "network").to_lowercase();
    // Xray 25+ называет TCP-транспорт «raw» — для Sentor это обычный tcp
    // (иначе flow xtls-rprx-vision терялся, а network=raw не понимался).
    if net.is_empty() || net == "raw" {
        net = "tcp".into();
    }
    // splithttp — прежнее имя xhttp
    if net == "splithttp" {
        net = "xhttp".into();
    }
    match net.as_str() {
        "tcp" => {}
        "h2" | "h2c" | "http" => {
            extra.insert("type".into(), "h2".into());
        }
        _ => {
            extra.insert("type".into(), net.clone());
        }
    }
    // Транспортные настройки: path/host/serviceName у каждого свои.
    match net.as_str() {
        "ws" => {
            if let Some(w) = ss.get("wsSettings").and_then(obj) {
                let path = vpn_j_str(w, "path");
                if !path.is_empty() {
                    extra.insert("path".into(), path);
                }
                if let Some(h) = w.get("headers").and_then(obj) {
                    let host = first_nonempty([vpn_j_str(h, "Host"), vpn_j_str(h, "host")]);
                    if !host.is_empty() {
                        extra.insert("host".into(), host);
                    }
                }
            }
        }
        "grpc" => {
            if let Some(g) = ss.get("grpcSettings").and_then(obj) {
                let sn = vpn_j_str(g, "serviceName");
                if !sn.is_empty() {
                    extra.insert("servicename".into(), sn);
                }
            }
        }
        "httpupgrade" => {
            if let Some(h) = ss.get("httpupgradeSettings").and_then(obj) {
                let path = vpn_j_str(h, "path");
                if !path.is_empty() {
                    extra.insert("path".into(), path);
                }
                let host = vpn_j_str(h, "host");
                if !host.is_empty() {
                    extra.insert("host".into(), host);
                }
            }
        }
        "xhttp" => {
            if let Some(x) = ss.get("xhttpSettings").and_then(obj) {
                let path = vpn_j_str(x, "path");
                if !path.is_empty() {
                    extra.insert("path".into(), path);
                }
                let host = vpn_j_str(x, "host");
                if !host.is_empty() {
                    extra.insert("host".into(), host);
                }
                let mode = vpn_j_str(x, "mode");
                if !mode.is_empty() {
                    extra.insert("mode".into(), mode);
                }
            }
        }
        "h2" | "h2c" | "http" => {
            if let Some(h) = ss.get("httpSettings").and_then(obj) {
                let path = vpn_j_str(h, "path");
                if !path.is_empty() {
                    extra.insert("path".into(), path);
                }
                let host = jstr_list(h.get("host"));
                if !host.is_empty() {
                    extra.insert("host".into(), host);
                }
            }
        }
        "tcp" => {
            // tcpSettings.header.type == "http": маскировка под HTTP
            if let Some(hd) = ss.get("tcpSettings").and_then(obj).and_then(|t| t.get("header")).and_then(obj) {
                if vpn_j_str(hd, "type").eq_ignore_ascii_case("http") {
                    if let Some(req) = hd.get("request").and_then(obj) {
                        let path = jstr_list(req.get("path"));
                        if !path.is_empty() {
                            extra.insert("path".into(), path);
                        }
                        if let Some(h) = req.get("headers").and_then(obj) {
                            let host = jstr_list(h.get("Host"));
                            if !host.is_empty() {
                                extra.insert("host".into(), host);
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    // security: none/tls/reality/xtls (xtls ядро ведёт как tls)
    let sec = vpn_j_str(ss, "security").to_lowercase();
    match sec.as_str() {
        "tls" | "xtls" => {
            extra.insert("security".into(), "tls".into());
            if let Some(t) = ss.get("tlsSettings").and_then(obj) {
                let sni = first_nonempty([vpn_j_str(t, "serverName"), vpn_j_str(t, "sni")]);
                if !sni.is_empty() {
                    extra.insert("sni".into(), sni);
                }
                if jbool_lenient(t, "allowInsecure") {
                    extra.insert("allowInsecure".into(), "1".into());
                }
                let fp = vpn_j_str(t, "fingerprint");
                if !fp.is_empty() {
                    extra.insert("fp".into(), fp);
                }
                let alpn = jstr_list(t.get("alpn"));
                if !alpn.is_empty() {
                    extra.insert("alpn".into(), alpn);
                }
            }
        }
        "reality" => {
            extra.insert("security".into(), "reality".into());
            if let Some(r) = ss.get("realitySettings").and_then(obj) {
                let sni = first_nonempty([vpn_j_str(r, "serverName"), vpn_j_str(r, "sni")]);
                if !sni.is_empty() {
                    extra.insert("sni".into(), sni);
                }
                let pbk = first_nonempty([vpn_j_str(r, "publicKey"), vpn_j_str(r, "pbk")]);
                if !pbk.is_empty() {
                    extra.insert("pbk".into(), pbk);
                }
                let sid = first_nonempty([vpn_j_str(r, "shortId"), vpn_j_str(r, "sid")]);
                if !sid.is_empty() {
                    extra.insert("sid".into(), sid);
                }
                let fp = vpn_j_str(r, "fingerprint");
                if !fp.is_empty() {
                    extra.insert("fp".into(), fp);
                }
                if jbool_lenient(r, "allowInsecure") {
                    extra.insert("allowInsecure".into(), "1".into());
                }
                let alpn = jstr_list(r.get("alpn"));
                if !alpn.is_empty() {
                    extra.insert("alpn".into(), alpn);
                }
            }
            // без publicKey reality-ключ всё равно не подключится: оставляем
            // TLS, как в sing-box-ветке, а не нерабочий reality
            if extra.get("pbk").map(|s| s.is_empty()).unwrap_or(true) {
                extra.insert("security".into(), "tls".into());
            }
        }
        "" | "none" => {}
        other => {
            extra.insert("security".into(), other.to_string());
        }
    }
}

// xrayOutboundToProxy — Xray-core outbound (protocol/settings/streamSettings)
// → VpnProxy. Имя: tag outbound'а, иначе remarks/tag конфига, иначе адрес.
// freedom/blackhole/dns/direct и пустые outbound'ы пропускаются.
fn proxy_from_xray(m: &serde_json::Map<String, Value>, cfg_name: &str) -> Option<VpnProxy> {
    // В Sentor Shadowsocks называется «ss» (так его ждёт vpnconfig).
    // Xray-протокол «hysteria» с version=2 — это Hysteria2.
    let proto = match vpn_j_str(m, "protocol").to_lowercase().as_str() {
        "shadowsocks" => "ss".to_string(),
        "hysteria" => "hysteria2".to_string(),
        other => other.to_string(),
    };
    let settings = m.get("settings").and_then(obj);
    let stream = m.get("streamSettings").and_then(obj);
    let (host, port, cred, mut extra) = match proto.as_str() {
        "vless" | "vmess" => {
            // Два вида settings:
            //  • flat:  {"address":"…","port":443,"id":"…","flow":"…"} (так пишут many panels)
            //  • vnext: {"vnext":[{"address":"…","port":443,"users":[{"id":"…"}]}]}
            let (endpoint, user) = if let Some(vnext) = settings
                .and_then(|s| s.get("vnext"))
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
            {
                let user = vnext.get("users")?.as_array()?.first()?.as_object()?;
                (vnext, user)
            } else {
                let flat = settings?;
                (flat, flat)
            };
            let host = vpn_j_str(endpoint, "address");
            let port = jport(endpoint, "port");
            let cred = vpn_j_str(user, "id");
            let mut extra: HashMap<String, String> = HashMap::new();
            extra.insert("cred".into(), cred.clone());
            if proto == "vmess" {
                extra.insert("aid".into(), vpn_j_int(user, "alterId").to_string());
                let scy = vpn_j_str(user, "security");
                if !scy.is_empty() {
                    extra.insert("scy".into(), scy);
                }
            } else {
                let flow = vpn_j_str(user, "flow");
                if !flow.is_empty() {
                    extra.insert("flow".into(), flow);
                }
                let enc = vpn_j_str(user, "encryption");
                if !enc.is_empty() {
                    extra.insert("encryption".into(), enc);
                }
            }
            (host, port, cred, extra)
        }
        "trojan" => {
            let srv = settings
                .and_then(|s| s.get("servers"))
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object());
            let (host, port, pw) = if let Some(srv) = srv {
                (vpn_j_str(srv, "address"), jport(srv, "port"), vpn_j_str(srv, "password"))
            } else {
                let flat = settings?;
                (vpn_j_str(flat, "address"), jport(flat, "port"), vpn_j_str(flat, "password"))
            };
            let mut extra: HashMap<String, String> = HashMap::new();
            extra.insert("cred".into(), pw.clone());
            (host, port, pw, extra)
        }
        "ss" | "shadowsocks" => {
            let srv = settings
                .and_then(|s| s.get("servers"))
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object());
            let (host, port, pw, method) = if let Some(srv) = srv {
                (vpn_j_str(srv, "address"), jport(srv, "port"), vpn_j_str(srv, "password"), vpn_j_str(srv, "method"))
            } else {
                let flat = settings?;
                (vpn_j_str(flat, "address"), jport(flat, "port"), vpn_j_str(flat, "password"), vpn_j_str(flat, "method"))
            };
            let mut extra: HashMap<String, String> = HashMap::new();
            extra.insert("method".into(), method);
            extra.insert("cred".into(), pw.clone());
            (host, port, pw, extra)
        }
        "hysteria2" => {
            // Xray: protocol="hysteria", settings.version=2, пароль в
            // streamSettings.hysteriaSettings.auth. Hysteria v1 не поддерживается.
            let flat = settings?;
            let hs = stream.and_then(|s| s.get("hysteriaSettings")).and_then(obj);
            let ver = vpn_j_int(flat, "version");
            let hver = hs.map(|x| vpn_j_int(x, "version")).unwrap_or(0);
            if ver != 2 && hver != 2 {
                return None;
            }
            let auth = first_nonempty([
                hs.map(|x| vpn_j_str(x, "auth")).unwrap_or_default(),
                vpn_j_str(flat, "auth"),
            ]);
            let mut extra: HashMap<String, String> = HashMap::new();
            extra.insert("cred".into(), auth.clone());
            (vpn_j_str(flat, "address"), jport(flat, "port"), auth, extra)
        }
        // freedom/blackhole/dns/direct и прочие не-серверы
        _ => return None,
    };
    if host.is_empty() || !port_ok(port) || cred.is_empty() {
        return None;
    }
    xray_stream_extra(m, &mut extra);
    // имя: tag outbound'а → remarks/tag конфига → пусто (по требованию;
    // существующие sing-box/v2rayN-ветки оставляют свой host-фолбэк)
    let mut name = vpn_j_str(m, "tag");
    if name.is_empty() {
        name = cfg_name.to_string();
    }
    Some(VpnProxy {
        id: new_id(),
        proto,
        name,
        host,
        port,
        raw: String::new(),
        sub_id: None,
        manual: None,
        extra: Some(extra),
    })
}

// v2rayN-JSON (массив объектов v/ps/add/port/id/...): распространённый формат
// панелей. Отличается от sing-box outbound именами полей; протокол в объекте
// не указан — эвристика: scy (vmess-шифр) есть → vmess, иначе vless.
fn v2rayn_str(m: &serde_json::Map<String, Value>, k: &str) -> String {
    match m.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn proxy_from_v2rayn(m: &serde_json::Map<String, Value>) -> Option<VpnProxy> {
    let host = v2rayn_str(m, "add").trim().to_string();
    // порт бывает и «443», и 443.0 (float): строковый parse::<i32> давал 0,
    // и узел молча выбрасывался
    let port = parse_port(v2rayn_str(m, "port").trim());
    let cred = v2rayn_str(m, "id").trim().to_string();
    if host.is_empty() || !port_ok(port) || cred.is_empty() {
        return None;
    }
    let proto = if !v2rayn_str(m, "scy").trim().is_empty() { "vmess" } else { "vless" };
    let mut extra: HashMap<String, String> = HashMap::new();
    extra.insert("cred".into(), cred);
    if proto == "vmess" {
        let aid = v2rayn_str(m, "aid");
        if !aid.is_empty() {
            extra.insert("aid".into(), aid);
        }
    }
    let flow = v2rayn_str(m, "flow");
    if !flow.is_empty() {
        extra.insert("flow".into(), flow);
    }
    let net = v2rayn_str(m, "net").trim().to_lowercase();
    match net.as_str() {
        "ws" | "grpc" | "httpupgrade" | "xhttp" | "h2" | "h2c" => {
            let t = if net == "h2c" { "h2".to_string() } else { net.clone() };
            extra.insert("type".into(), t);
        }
        "" | "tcp" => {}
        _ => {
            extra.insert("type".into(), net);
        }
    }
    let path = v2rayn_str(m, "path");
    if !path.is_empty() {
        extra.insert("path".into(), path);
    }
    let host_hdr = v2rayn_str(m, "host");
    if !host_hdr.is_empty() {
        extra.insert("host".into(), host_hdr);
    }
    // tls: "tls" | "reality" | "" (v2rayN пишет строкой)
    let tls = v2rayn_str(m, "tls").trim().to_lowercase();
    let sni = v2rayn_str(m, "sni").trim().to_string();
    let fp = v2rayn_str(m, "fp").trim().to_string();
    let pbk = v2rayn_str(m, "pbk").trim().to_string();
    if tls == "reality" || !pbk.is_empty() {
        extra.insert("security".into(), "reality".into());
        if !pbk.is_empty() {
            extra.insert("pbk".into(), pbk);
        }
        let sid = v2rayn_str(m, "sid").trim().to_string();
        if !sid.is_empty() {
            extra.insert("sid".into(), sid);
        }
    } else if tls == "tls" || !sni.is_empty() {
        extra.insert("security".into(), "tls".into());
    }
    if !sni.is_empty() {
        extra.insert("sni".into(), sni);
    }
    if !fp.is_empty() {
        extra.insert("fp".into(), fp);
    }
    let alpn = v2rayn_str(m, "alpn").trim().to_string();
    if !alpn.is_empty() {
        extra.insert("alpn".into(), alpn);
    }
    let mut name = v2rayn_str(m, "ps");
    if name.is_empty() {
        name = host.clone();
    }
    Some(VpnProxy {
        id: new_id(),
        proto: proto.into(),
        name,
        host,
        port,
        raw: String::new(),
        sub_id: None,
        manual: None,
        extra: Some(extra),
    })
}

pub fn proxies_from_json(body: &str) -> Vec<VpnProxy> {
    let Ok(root) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    let mut out: Vec<VpnProxy> = Vec::new();
    collect_json_node(&root, "", &mut out);
    dedupe_json_proxies(&mut out);
    out
}

// Полный Xray-ответ из нескольких конфигов (профили «Автовыбор», «Германия»
// и т.п.) делит одни и те же узлы: один сервер встречается в десятках профилей.
// Оставляем первое вхождение одинакового (proto, host, port, extra), чтобы
// импорт не создавал сотни дубликатов.
fn dedupe_json_proxies(list: &mut Vec<VpnProxy>) {
    let mut seen: HashSet<String> = HashSet::new();
    list.retain(|p| {
        let mut parts: Vec<String> = p
            .extra
            .as_ref()
            .map(|e| e.iter().map(|(k, v)| format!("{}={}", k, v)).collect())
            .unwrap_or_default();
        parts.sort();
        let key = format!("{}\u{0}{}\u{0}{}\u{0}{}", p.proto, p.host, p.port, parts.join("\u{1}"));
        seen.insert(key)
    });
}

// collect_json_node — обход JSON. Массив может содержать и отдельные
// outbound'ы, и целые конфиги с "outbounds" (Xray/sing-box), поэтому рекурсия:
// один плоский проход терял вложенные конфиги. cfg_name — remarks/tag конфига,
// он становится именем прокси, если у outbound'а нет своего tag.
fn collect_json_node(v: &Value, cfg_name: &str, out: &mut Vec<VpnProxy>) {
    match v {
        Value::Array(arr) => {
            for it in arr {
                collect_json_node(it, cfg_name, out);
            }
        }
        Value::Object(m) => {
            if let Some(Value::Array(ob)) = m.get("outbounds") {
                let own = json_cfg_name(m);
                let name = if own.is_empty() { cfg_name.to_string() } else { own };
                for it in ob {
                    collect_json_node(it, &name, out);
                }
                return;
            }
            // сначала sing-box outbound (по полю "type"), затем Xray
            // (protocol/settings/streamSettings), затем v2rayN (add/id)
            if let Some(p) = proxy_from_outbound(m) {
                out.push(p);
                return;
            }
            if let Some(p) = proxy_from_xray(m, cfg_name) {
                out.push(p);
                return;
            }
            if m.contains_key("add") && m.contains_key("id") {
                if let Some(p) = proxy_from_v2rayn(m) {
                    out.push(p);
                }
            }
        }
        Value::String(s) => {
            if let Ok(p) = parse_link(s) {
                out.push(p);
            }
        }
        _ => {}
    }
}

// clashNode — прокси из clash/mihomo YAML
#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct ClashReality {
    #[serde(rename = "public-key")]
    public_key: String,
    #[serde(rename = "short-id")]
    short_id: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct ClashWS {
    path: String,
    headers: HashMap<String, String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct ClashGRPC {
    #[serde(rename = "grpc-service-name")]
    service_name: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct ClashNode {
    name: String,
    #[serde(rename = "type")]
    node_type: String,
    server: String,
    port: i32,
    uuid: String,
    password: String,
    cipher: String,
    #[serde(rename = "alterId")]
    alter_id: i32,
    tls: bool,
    servername: String,
    sni: String,
    network: String,
    flow: String,
    #[serde(rename = "client-fingerprint")]
    client_fp: String,
    #[serde(rename = "skip-cert-verify")]
    skip_verify: bool,
    #[serde(rename = "reality-opts")]
    reality: Option<ClashReality>,
    #[serde(rename = "ws-opts")]
    ws: Option<ClashWS>,
    #[serde(rename = "grpc-opts")]
    grpc: Option<ClashGRPC>,
    obfs: String,
    #[serde(rename = "obfs-password")]
    obfs_password: String,
    ports: Option<serde_yaml::Value>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct ClashCfg {
    // Поузловой разбор: ноды идут как сырые Value, каждая конвертируется
    // отдельно. Строгая типизация на весь документ теряла ВСЕ узлы подписки
    // из-за одной ноды с нетипизированным полем (port: "443", tls: "true",
    // числовой заголовок в ws-opts) — панели такое выдают регулярно.
    proxies: Vec<serde_yaml::Value>,
}

fn clash_ports_string(v: Option<&serde_yaml::Value>) -> String {
    let Some(v) = v else { return String::new() };
    match v {
        serde_yaml::Value::String(s) => s.trim().to_string(),
        serde_yaml::Value::Number(n) => n.to_string(),
        serde_yaml::Value::Sequence(arr) => {
            let mut parts = Vec::new();
            for it in arr {
                match it {
                    serde_yaml::Value::String(s) => {
                        let t = s.trim();
                        if !t.is_empty() {
                            parts.push(t.to_string());
                        }
                    }
                    serde_yaml::Value::Number(n) => parts.push(n.to_string()),
                    _ => {}
                }
            }
            parts.join(",")
        }
        _ => String::new(),
    }
}

pub fn proxies_from_clash(body: &str) -> Vec<VpnProxy> {
    let Ok(cfg) = serde_yaml::from_str::<ClashCfg>(body) else {
        return Vec::new();
    };
    if cfg.proxies.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut skipped = 0usize;
    for raw in cfg.proxies {
        // одна битая нода пропускается с логом, остальные продолжают работать
        let Ok(n) = serde_yaml::from_value::<ClashNode>(raw) else {
            skipped += 1;
            continue;
        };
        let mut proto = n.node_type.to_lowercase();
        if proto == "shadowsocks" {
            proto = "ss".into();
        }
        match proto.as_str() {
            "vless" | "vmess" | "trojan" | "ss" | "hysteria2" => {}
            _ => continue,
        }
        if n.server.is_empty() || !port_ok(n.port) {
            continue;
        }
        let mut extra: HashMap<String, String> = HashMap::new();
        match proto.as_str() {
            "vless" | "vmess" => {
                extra.insert("cred".into(), n.uuid.clone());
                if proto == "vmess" {
                    extra.insert("aid".into(), n.alter_id.to_string());
                }
                if !n.flow.is_empty() {
                    extra.insert("flow".into(), n.flow.clone());
                }
            }
            "trojan" | "hysteria2" => {
                extra.insert("cred".into(), n.password.clone());
                if proto == "hysteria2" {
                    if !n.obfs.is_empty() {
                        extra.insert("obfs".into(), n.obfs.clone());
                    }
                    if !n.obfs_password.is_empty() {
                        extra.insert("obfs-password".into(), n.obfs_password.clone());
                    }
                    let ports = clash_ports_string(n.ports.as_ref());
                    if !ports.is_empty() {
                        extra.insert("mport".into(), ports);
                    }
                }
            }
            "ss" => {
                extra.insert("method".into(), n.cipher.clone());
                extra.insert("cred".into(), n.password.clone());
            }
            _ => {}
        }
        let mut sec = String::new();
        if n.tls || proto == "trojan" || proto == "hysteria2" {
            sec = "tls".into();
        }
        if let Some(rl) = &n.reality {
            if !rl.public_key.is_empty() {
                sec = "reality".into();
                extra.insert("pbk".into(), rl.public_key.clone());
                extra.insert("sid".into(), rl.short_id.clone());
            }
        }
        if !sec.is_empty() {
            extra.insert("security".into(), sec);
        }
        let mut sni = n.servername.clone();
        if sni.is_empty() {
            sni = n.sni.clone();
        }
        if !sni.is_empty() {
            extra.insert("sni".into(), sni);
        }
        if !n.client_fp.is_empty() {
            extra.insert("fp".into(), n.client_fp.clone());
        }
        if n.skip_verify {
            extra.insert("allowInsecure".into(), "1".into());
        }
        if !n.network.is_empty() && n.network != "tcp" {
            extra.insert("type".into(), n.network.clone());
        }
        if let Some(ws) = &n.ws {
            extra.insert("path".into(), ws.path.clone());
            let mut h = ws.headers.get("Host").cloned().unwrap_or_default();
            if h.is_empty() {
                h = ws.headers.get("host").cloned().unwrap_or_default();
            }
            if !h.is_empty() {
                extra.insert("host".into(), h);
            }
        }
        if let Some(grpc) = &n.grpc {
            extra.insert("servicename".into(), grpc.service_name.clone());
        }
        let mut name = n.name.clone();
        if name.is_empty() {
            name = n.server.clone();
        }
        out.push(VpnProxy {
            id: new_id(),
            proto,
            name,
            host: n.server.clone(),
            port: n.port,
            raw: String::new(),
            sub_id: None,
            manual: None,
            extra: Some(extra),
        });
    }
    if skipped > 0 {
        log_add(
            "vpn",
            &format!("clash: пропущено нод с некорректными полями: {} (остальные добавлены)", skipped),
        );
    }
    out
}

// vpnParseSubscriptionBody — определяет формат тела и превращает в серверы:
// base64 (в т.ч. вложенный) → JSON → YAML (clash) → построчные ссылки.
pub fn parse_subscription_body(tools: &Path, body: &str) -> Vec<VpnProxy> {
    detect_body_format(tools, body.trim(), 0)
}

fn detect_body_format(tools: &Path, body: &str, depth: i32) -> Vec<VpnProxy> {
    if depth > 2 || body.is_empty() {
        return Vec::new();
    }
    // JSON: объект с outbounds (sing-box/v2ray-стиль) или массив ссылок/объектов
    if body.starts_with('{') || body.starts_with('[') {
        let px = proxies_from_json(body);
        if !px.is_empty() {
            return px;
        }
        // JSON разобрался, но серверов в нём нет: отличаем «конфиг из одних
        // freedom/blackhole/dns» от мусора — общий текст «не удалось
        // распознать» вводил в заблуждение.
        if serde_json::from_str::<Value>(body).is_ok() {
            log_add(
                "sub",
                "JSON-конфиг без поддерживаемых серверов (только freedom/blackhole/dns?)",
            );
        }
    }
    // YAML: clash/mihomo-конфиг с секцией proxies
    if body.starts_with("proxies:") || body.contains("\nproxies:") {
        let px = proxies_from_clash(body);
        if !px.is_empty() {
            return px;
        }
    }
    // base64: декодируем и пробуем снова (внутри может быть JSON/YAML/ссылки)
    if !body.contains("://") {
        if let Ok(dec) = b64_decode(body) {
            let px = detect_body_format(tools, dec.trim(), depth + 1);
            if !px.is_empty() {
                return px;
            }
        }
    }
    // построчные ссылки
    let mut out = Vec::new();
    // Внутренние загрузки ограничиваем и по числу, и по бюджету: раньше каждая
    // клиентская ссылка получала свежий 90-с дедлайн без лимита ширины —
    // подписка из N ссылок могла висеть часами.
    let mut inner_fetches = 0usize;
    const INNER_FETCH_MAX: usize = 8;
    const INNER_FETCH_BUDGET: Duration = Duration::from_secs(20);
    for line in body.split('\n') {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if !line.contains("://") {
            continue;
        }
        // Тело подписки может само состоять из happ/incy/v2raytun-ссылок
        if is_client_link(line) {
            match crate::happcrypt::vpn_resolve_link(line, 0) {
                Err(e) => {
                    log_add("decrypt", &format!("клиентская ссылка в подписке не расшифровалась: {}", e));
                    continue;
                }
                Ok((inner_url, text, _)) => {
                    if !text.trim().is_empty() {
                        out.extend(detect_body_format(tools, text.trim(), depth + 1));
                        continue;
                    }
                    if !inner_url.is_empty() {
                        if inner_fetches >= INNER_FETCH_MAX {
                            log_add(
                                "sub",
                                &format!("внутренних загрузок больше {} — остальные пропущены", INNER_FETCH_MAX),
                            );
                        } else {
                            inner_fetches += 1;
                            let budget = Instant::now() + INNER_FETCH_BUDGET;
                            if let Ok(fetched) = fetch_subscription_budgeted(tools, inner_url.trim(), Some(budget)) {
                                out.extend(detect_body_format(tools, &fetched, depth + 1));
                            }
                        }
                    }
                    continue;
                }
            }
        }
        if let Ok(p) = parse_link(line) {
            out.push(p);
        }
    }
    out
}

// Загрузка с ограниченным бюджетом — для внутренних ссылок из тела подписки
// (см. detect_body_format): без него каждая ссылка получала свои 90 с.
fn fetch_subscription_budgeted(tools: &Path, link: &str, budget: Option<Instant>) -> Result<String, String> {
    let st = crate::store::load_vpn_settings(tools);
    let spoof = crate::subfetch::Spoof::from_settings(&st);
    crate::subfetch::sub_fetch_content_info(link, &spoof, 0, None, budget)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn userinfo_parsing() {
        let (up, down, total, exp) = parse_sub_userinfo("upload=12; download=34; total=56; expire=1712345678");
        assert_eq!((up, down, total, exp), (12, 34, 56, 1712345678));
        let (up, down, total, exp) = parse_sub_userinfo("garbage; Upload=5; expire=abc");
        assert_eq!((up, down, total, exp), (5, 0, 0, 0));
    }

    #[test]
    fn maybe_b64() {
        let payload = base64::engine::general_purpose::STANDARD.encode("Мой профиль".as_bytes());
        assert_eq!(sub_maybe_b64(&format!("base64:{}", payload)), "Мой профиль");
        assert_eq!(sub_maybe_b64("Happ"), "Happ");
        // декод не удался — возвращается исходник (пустая строка теряла
        // название профиля/объявление полностью)
        assert_eq!(sub_maybe_b64("base64:!!!not-b64!!!"), "base64:!!!not-b64!!!");
    }

    #[test]
    fn json_outbounds() {
        let body = r#"{"outbounds":[
            {"type":"vless","tag":"srv-1","server":"1.1.1.1","server_port":443,"uuid":"u-1","flow":"xtls-rprx-vision",
             "tls":{"enabled":true,"server_name":"ex.com","utls":{"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"PBK","short_id":"SID"}},
             "transport":{"type":"ws","path":"/wspath","headers":{"Host":"h.com"}}},
            {"type":"shadowsocks","tag":"ss1","server":"2.2.2.2","server_port":8388,"method":"aes-128-gcm","password":"pp"},
            {"type":"direct","tag":"direct"}
        ]}"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 2);
        assert_eq!(px[0].proto, "vless");
        assert_eq!(px[0].host, "1.1.1.1");
        assert_eq!(px[0].port, 443);
        let e = px[0].extra.as_ref().unwrap();
        assert_eq!(e.get("cred").unwrap(), "u-1");
        assert_eq!(e.get("flow").unwrap(), "xtls-rprx-vision");
        assert_eq!(e.get("security").unwrap(), "reality");
        assert_eq!(e.get("pbk").unwrap(), "PBK");
        assert_eq!(e.get("sid").unwrap(), "SID");
        assert_eq!(e.get("sni").unwrap(), "ex.com");
        assert_eq!(e.get("fp").unwrap(), "chrome");
        assert_eq!(e.get("type").unwrap(), "ws");
        assert_eq!(e.get("path").unwrap(), "/wspath");
        assert_eq!(e.get("host").unwrap(), "h.com");
        assert_eq!(px[1].proto, "ss");
        assert_eq!(px[1].extra.as_ref().unwrap().get("method").unwrap(), "aes-128-gcm");
    }

    #[test]
    fn json_array_of_strings() {
        let body = r#"["vless://u@h.io:443#one","ss://YWVzLTI1Ni1nY206cGFzcw==@2.2.2.2:8388#two"]"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 2);
        assert_eq!(px[0].proto, "vless");
        assert_eq!(px[1].proto, "ss");
    }

    #[test]
    fn json_v2rayn_array() {
        let body = r#"[
            {"v":"2","ps":"DE-1","add":"de.example.com","port":"443","id":"uuid-abc","aid":"0",
             "net":"ws","host":"cdn.example.com","path":"/wsp","tls":"tls","sni":"de.example.com","fp":"chrome"},
            {"v":"2","ps":"NL-1","add":"nl.example.com","port":8443,"id":"uuid-def","aid":0,
             "scy":"auto","net":"tcp","tls":""}
        ]"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 2);
        assert_eq!(px[0].proto, "vless");
        assert_eq!(px[0].host, "de.example.com");
        assert_eq!(px[0].port, 443);
        assert_eq!(px[0].name, "DE-1");
        let e = px[0].extra.as_ref().unwrap();
        assert_eq!(e.get("cred").unwrap(), "uuid-abc");
        assert_eq!(e.get("security").unwrap(), "tls");
        assert_eq!(e.get("sni").unwrap(), "de.example.com");
        assert_eq!(e.get("type").unwrap(), "ws");
        assert_eq!(e.get("path").unwrap(), "/wsp");
        assert_eq!(e.get("host").unwrap(), "cdn.example.com");
        assert_eq!(px[1].proto, "vmess");
        assert_eq!(px[1].port, 8443);
        let e1 = px[1].extra.as_ref().unwrap();
        assert_eq!(e1.get("aid").unwrap(), "0");
        assert!(!e1.contains_key("security"));
    }

    #[test]
    fn json_hysteria2_keeps_obfs_and_ports() {
        let body = r#"{"outbounds":[{"type":"hysteria2","tag":"hy2","server":"4.4.4.4","server_port":443,
            "password":"pw","obfs":{"type":"salamander","password":"op"},"server_ports":"2000-4000,5000-6000"}]}"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 1);
        let e = px[0].extra.as_ref().unwrap();
        assert_eq!(e.get("cred").unwrap(), "pw");
        assert_eq!(e.get("obfs").unwrap(), "salamander");
        assert_eq!(e.get("obfs-password").unwrap(), "op");
        assert_eq!(e.get("mport").unwrap(), "2000-4000,5000-6000");
    }

    #[test]
    fn json_tls_disabled_not_tls() {
        let body = r#"{"outbounds":[{"type":"vless","tag":"x","server":"h","server_port":443,"uuid":"u","tls":{"enabled":false}}]}"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 1);
        let e = px[0].extra.as_ref().unwrap();
        assert!(!e.contains_key("security"));
    }

    #[test]
    fn clash_yaml() {
        let body = r#"
proxies:
  - name: "RU-1"
    type: vless
    server: 3.3.3.3
    port: 443
    uuid: uuid-1
    tls: true
    servername: real.sni
    network: ws
    client-fingerprint: chrome
    reality-opts:
      public-key: pubk
      short-id: "0123"
    ws-opts:
      path: /ws
      headers:
        Host: ws.host
  - name: "HY"
    type: hysteria2
    server: 4.4.4.4
    port: 36812
    password: secret
    obfs: salamander
    obfs-password: obfsp
    ports: 2000-4000,5000-6000
  - name: "bad"
    type: http
    server: 5.5.5.5
    port: 80
"#;
        let px = proxies_from_clash(body);
        assert_eq!(px.len(), 2);
        assert_eq!(px[0].proto, "vless");
        let e = px[0].extra.as_ref().unwrap();
        assert_eq!(e.get("cred").unwrap(), "uuid-1");
        assert_eq!(e.get("security").unwrap(), "reality");
        assert_eq!(e.get("pbk").unwrap(), "pubk");
        assert_eq!(e.get("sid").unwrap(), "0123");
        assert_eq!(e.get("sni").unwrap(), "real.sni");
        assert_eq!(e.get("type").unwrap(), "ws");
        assert_eq!(e.get("path").unwrap(), "/ws");
        assert_eq!(e.get("host").unwrap(), "ws.host");
        assert_eq!(e.get("fp").unwrap(), "chrome");
        assert_eq!(px[1].proto, "hysteria2");
        let e = px[1].extra.as_ref().unwrap();
        assert_eq!(e.get("cred").unwrap(), "secret");
        assert_eq!(e.get("obfs").unwrap(), "salamander");
        assert_eq!(e.get("obfs-password").unwrap(), "obfsp");
        assert_eq!(e.get("mport").unwrap(), "2000-4000,5000-6000");
        // hysteria2: TLS подразумевается
        assert_eq!(e.get("security").unwrap(), "tls");
    }

    #[test]
    fn body_format_line_links_with_comments() {
        let body = "# comment\n\nvless://u@1.1.1.1:443#a\n// commented\nnot-a-link\nss://YWVzLTI1Ni1nY206cGFzcw==@2.2.2.2:8388#b\n";
        let px = parse_subscription_body(Path::new("Z:\\nonexistent"), body);
        assert_eq!(px.len(), 2);
        assert_eq!(px[0].proto, "vless");
        assert_eq!(px[1].proto, "ss");
    }

    #[test]
    fn body_format_nested_base64() {
        let inner = "vless://u@7.7.7.7:443#nested\nvless://u2@8.8.8.8:443#nested2";
        let outer = base64::engine::general_purpose::STANDARD.encode(inner.as_bytes());
        let px = parse_subscription_body(Path::new("Z:\\nonexistent"), &outer);
        assert_eq!(px.len(), 2);
        assert_eq!(px[0].host, "7.7.7.7");
    }

    // ---------- Xray-конфиги (protocol/settings/streamSettings) ----------
    // Все id/пароли/домены ниже вымышлены.

    #[test]
    fn xray_config_vless_reality_ws() {
        let body = r#"{
            "remarks": "Нидерланды",
            "log": {"loglevel": "warning"},
            "dns": {"queryStrategy": "UseIP"},
            "outbounds": [
                {
                    "tag": "nl-1",
                    "protocol": "vless",
                    "settings": {"vnext": [{
                        "address": "nl.example.com",
                        "port": 443,
                        "users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none", "flow": "xtls-rprx-vision"}]
                    }]},
                    "streamSettings": {
                        "network": "ws",
                        "security": "reality",
                        "realitySettings": {"serverName": "cdn.example.com", "publicKey": "FAKE-PBK", "shortId": "0123abcd", "fingerprint": "chrome"},
                        "wsSettings": {"path": "/ray", "headers": {"Host": "ws.example.com"}}
                    }
                },
                {"tag": "direct", "protocol": "freedom"}
            ]
        }"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 1);
        let p = &px[0];
        assert_eq!(p.proto, "vless");
        assert_eq!(p.host, "nl.example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.name, "nl-1");
        let e = p.extra.as_ref().unwrap();
        assert_eq!(e.get("cred").unwrap(), "11111111-2222-3333-4444-555555555555");
        assert_eq!(e.get("flow").unwrap(), "xtls-rprx-vision");
        assert_eq!(e.get("security").unwrap(), "reality");
        assert_eq!(e.get("pbk").unwrap(), "FAKE-PBK");
        assert_eq!(e.get("sid").unwrap(), "0123abcd");
        assert_eq!(e.get("sni").unwrap(), "cdn.example.com");
        assert_eq!(e.get("fp").unwrap(), "chrome");
        assert_eq!(e.get("type").unwrap(), "ws");
        assert_eq!(e.get("path").unwrap(), "/ray");
        assert_eq!(e.get("host").unwrap(), "ws.example.com");
    }

    #[test]
    fn xray_config_vmess_grpc_tls() {
        // порт строкой ("8443") — панели так тоже пишут
        let body = r#"{
            "remarks": "Германия",
            "outbounds": [{
                "protocol": "vmess",
                "settings": {"vnext": [{"address": "de.example.com", "port": "8443", "users": [{"id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "alterId": 0, "security": "auto"}]}]},
                "streamSettings": {
                    "network": "grpc",
                    "security": "tls",
                    "tlsSettings": {"serverName": "de.example.com", "allowInsecure": true, "fingerprint": "firefox", "alpn": ["h2", "http/1.1"]},
                    "grpcSettings": {"serviceName": "gsvc"}
                }
            }]
        }"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 1);
        let p = &px[0];
        assert_eq!(p.proto, "vmess");
        assert_eq!(p.host, "de.example.com");
        assert_eq!(p.port, 8443);
        // нет tag outbound'а — имя из remarks конфига
        assert_eq!(p.name, "Германия");
        let e = p.extra.as_ref().unwrap();
        assert_eq!(e.get("cred").unwrap(), "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        assert_eq!(e.get("aid").unwrap(), "0");
        assert_eq!(e.get("scy").unwrap(), "auto");
        assert_eq!(e.get("security").unwrap(), "tls");
        assert_eq!(e.get("sni").unwrap(), "de.example.com");
        assert_eq!(e.get("allowInsecure").unwrap(), "1");
        assert_eq!(e.get("fp").unwrap(), "firefox");
        assert_eq!(e.get("alpn").unwrap(), "h2,http/1.1");
        assert_eq!(e.get("type").unwrap(), "grpc");
        assert_eq!(e.get("servicename").unwrap(), "gsvc");
    }

    #[test]
    fn xray_config_trojan_ws() {
        let body = r#"{
            "remarks": "Троян",
            "outbounds": [{
                "protocol": "trojan",
                "settings": {"servers": [{"address": "tj.example.com", "port": 443, "password": "fake-pass"}]},
                "streamSettings": {"network": "ws", "security": "tls", "tlsSettings": {"serverName": "tj.example.com"}, "wsSettings": {"path": "/tj"}}
            }]
        }"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 1);
        let p = &px[0];
        assert_eq!(p.proto, "trojan");
        assert_eq!(p.host, "tj.example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.name, "Троян");
        let e = p.extra.as_ref().unwrap();
        assert_eq!(e.get("cred").unwrap(), "fake-pass");
        assert_eq!(e.get("security").unwrap(), "tls");
        assert_eq!(e.get("sni").unwrap(), "tj.example.com");
        assert_eq!(e.get("type").unwrap(), "ws");
        assert_eq!(e.get("path").unwrap(), "/tj");
    }

    #[test]
    fn xray_config_shadowsocks() {
        let body = r#"{
            "remarks": "Шифр",
            "outbounds": [{
                "protocol": "shadowsocks",
                "settings": {"servers": [{"address": "ss.example.com", "port": 8388, "method": "aes-256-gcm", "password": "fake-ss-pass"}]}
            }]
        }"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 1);
        let p = &px[0];
        assert_eq!(p.proto, "ss");
        assert_eq!(p.host, "ss.example.com");
        assert_eq!(p.port, 8388);
        assert_eq!(p.name, "Шифр");
        let e = p.extra.as_ref().unwrap();
        assert_eq!(e.get("method").unwrap(), "aes-256-gcm");
        assert_eq!(e.get("cred").unwrap(), "fake-ss-pass");
    }

    #[test]
    fn xray_config_xhttp_and_httpupgrade() {
        let body = r#"{"outbounds":[
            {"tag":"x","protocol":"vless","settings":{"vnext":[{"address":"x.example.com","port":443,"users":[{"id":"u-x"}]}]},
             "streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"x.example.com"},
                               "xhttpSettings":{"path":"/xh","host":"xh.example.com","mode":"packet-up"}}},
            {"tag":"hu","protocol":"vless","settings":{"vnext":[{"address":"hu.example.com","port":443,"users":[{"id":"u-hu"}]}]},
             "streamSettings":{"network":"httpupgrade","httpupgradeSettings":{"path":"/hu","host":"hu.example.com"}}}
        ]}"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 2);
        let e = px[0].extra.as_ref().unwrap();
        assert_eq!(e.get("type").unwrap(), "xhttp");
        assert_eq!(e.get("path").unwrap(), "/xh");
        assert_eq!(e.get("host").unwrap(), "xh.example.com");
        assert_eq!(e.get("mode").unwrap(), "packet-up");
        assert_eq!(e.get("security").unwrap(), "tls");
        let e = px[1].extra.as_ref().unwrap();
        assert_eq!(e.get("type").unwrap(), "httpupgrade");
        assert_eq!(e.get("path").unwrap(), "/hu");
        assert_eq!(e.get("host").unwrap(), "hu.example.com");
        assert!(!e.contains_key("security"));
    }

    #[test]
    fn xray_config_array_of_configs() {
        let body = r#"[
            {"remarks": "Конфиг A", "outbounds": [
                {"tag": "a-1", "protocol": "vless", "settings": {"vnext": [{"address": "a.example.com", "port": 443, "users": [{"id": "uuid-a"}]}]}}
            ]},
            {"remarks": "Конфиг B", "outbounds": [
                {"protocol": "trojan", "settings": {"servers": [{"address": "b.example.com", "port": 8443, "password": "pw-b"}]}}
            ]}
        ]"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 2);
        assert_eq!(px[0].name, "a-1");
        assert_eq!(px[0].proto, "vless");
        assert_eq!(px[1].name, "Конфиг B");
        assert_eq!(px[1].proto, "trojan");
        assert_eq!(px[1].host, "b.example.com");
        assert_eq!(px[1].port, 8443);
    }

    #[test]
    fn xray_config_flat_vless_raw_vision() {
        let body = r#"{
            "remarks": "Финляндия",
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"address": "fi.example.com", "port": 443, "id": "231feefb-a936-42f1-8d30-1fe424a7fb2c", "encryption": "none", "flow": "xtls-rprx-vision", "level": 0},
                "streamSettings": {
                    "network": "raw", "security": "reality",
                    "realitySettings": {"serverName": "www.example.com", "fingerprint": "firefox", "publicKey": "FAKE-PBK", "shortId": "abcd", "spiderX": "/"}
                }
            }]
        }"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 1);
        let p = &px[0];
        assert_eq!(p.proto, "vless");
        assert_eq!(p.host, "fi.example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.name, "proxy");
        let e = p.extra.as_ref().unwrap();
        assert_eq!(e.get("cred").unwrap(), "231feefb-a936-42f1-8d30-1fe424a7fb2c");
        assert_eq!(e.get("flow").unwrap(), "xtls-rprx-vision");
        assert_eq!(e.get("security").unwrap(), "reality");
        assert_eq!(e.get("pbk").unwrap(), "FAKE-PBK");
        assert_eq!(e.get("sid").unwrap(), "abcd");
        assert_eq!(e.get("sni").unwrap(), "www.example.com");
        assert_eq!(e.get("fp").unwrap(), "firefox");
        // network raw нормализован в tcp: транспорт не нужен, flow остаётся
        assert!(!e.contains_key("type"));
        let sb = crate::vpnconfig::vpn_outbound(p, "").unwrap();
        assert_eq!(sb["flow"], "xtls-rprx-vision");
        assert!(sb.get("transport").is_none());
        let xr = crate::vpnconfig::xray_outbound(p, "").unwrap();
        assert_eq!(xr["streamSettings"]["network"], "tcp");
        assert_eq!(xr["settings"]["vnext"][0]["users"][0]["flow"], "xtls-rprx-vision");
    }

    #[test]
    fn xray_config_hysteria_v2_outbound() {
        let body = r#"{
            "remarks": "NL",
            "outbounds": [{
                "tag": "proxy-1",
                "protocol": "hysteria",
                "settings": {"address": "nl.example.com", "port": 54183, "version": 2},
                "streamSettings": {
                    "network": "hysteria", "security": "tls",
                    "hysteriaSettings": {"version": 2, "auth": "hy-auth-pass"},
                    "tlsSettings": {"serverName": "nl.example.com", "fingerprint": "firefox"}
                }
            }]
        }"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 1);
        let p = &px[0];
        assert_eq!(p.proto, "hysteria2");
        assert_eq!(p.host, "nl.example.com");
        assert_eq!(p.port, 54183);
        let e = p.extra.as_ref().unwrap();
        assert_eq!(e.get("cred").unwrap(), "hy-auth-pass");
        assert_eq!(e.get("sni").unwrap(), "nl.example.com");
        assert_eq!(e.get("fp").unwrap(), "firefox");
        let sb = crate::vpnconfig::vpn_outbound(p, "").unwrap();
        assert_eq!(sb["type"], "hysteria2");
        assert_eq!(sb["password"], "hy-auth-pass");
    }

    #[test]
    fn xray_config_array_dedupes_shared_outbounds() {
        let shared = r#"{"tag":"proxy-1","protocol":"vless","settings":{"address":"shared.example.com","port":443,"id":"uuid-shared"},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverName":"s.example.com","publicKey":"PBK","shortId":"01"}}}"#;
        let body = format!(
            r#"[{{"remarks":"A","outbounds":[{},{{"protocol":"freedom","tag":"direct"}}]}},{{"remarks":"B","outbounds":[{}]}}]"#,
            shared, shared
        );
        let px = proxies_from_json(&body);
        assert_eq!(px.len(), 1);
        assert_eq!(px[0].host, "shared.example.com");
    }

    #[test]
    fn xray_config_mixed_array() {
        let body = r#"[
            {"protocol": "vless", "settings": {"vnext": [{"address": "m1.example.com", "port": 443, "users": [{"id": "uuid-m1"}]}]}},
            "trojan://pw-m2@m2.example.com:443#link-name",
            {"remarks": "Вложенный", "outbounds": [
                {"protocol": "shadowsocks", "settings": {"servers": [{"address": "m3.example.com", "port": 8388, "method": "chacha20-ietf-poly1305", "password": "pw-m3"}]}}
            ]},
            {"type": "direct", "tag": "direct"}
        ]"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 3);
        assert_eq!((px[0].proto.as_str(), px[0].host.as_str()), ("vless", "m1.example.com"));
        assert_eq!((px[1].proto.as_str(), px[1].name.as_str()), ("trojan", "link-name"));
        assert_eq!((px[2].proto.as_str(), px[2].host.as_str()), ("ss", "m3.example.com"));
        assert_eq!(px[2].name, "Вложенный");
    }

    #[test]
    fn xray_config_name_empty_without_tag_or_remarks() {
        // ни tag у outbound'а, ни remarks/tag у конфига → имя пустое (host
        // в имя не подставляется: так задано для Xray-ветки)
        let body = r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"n.example.com","port":443,"users":[{"id":"u-n"}]}]}}]}"#;
        let px = proxies_from_json(body);
        assert_eq!(px.len(), 1);
        assert_eq!(px[0].name, "");
        assert_eq!(px[0].host, "n.example.com");
    }

    #[test]
    fn xray_config_only_freedom_dns_is_empty() {
        let body = r#"{"remarks":"x","outbounds":[
            {"protocol":"freedom","tag":"direct"},
            {"protocol":"blackhole"},
            {"protocol":"dns"},
            {"protocol":"vless","settings":{"vnext":[{"address":"","port":443,"users":[{"id":"u"}]}]}}
        ]}"#;
        assert!(proxies_from_json(body).is_empty());
        // общий путь не падает и не выдумывает серверы
        assert!(parse_subscription_body(Path::new("Z:\\nonexistent"), body).is_empty());
    }

    #[test]
    fn xray_config_broken_json_is_empty() {
        let body = r#"{"outbounds":[{"protocol":"vless","#;
        assert!(proxies_from_json(body).is_empty());
        assert!(parse_subscription_body(Path::new("Z:\\nonexistent"), body).is_empty());
    }
}
