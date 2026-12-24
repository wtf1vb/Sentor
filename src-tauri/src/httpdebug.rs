// DTO и ограничение заголовков для системного HTTP-наблюдателя.
// Соединения и системные настройки этот модуль не меняет.
// Отдельный модуль firewall настраивает разрешение только по команде пользователя.
use hyper::header::{HeaderMap, HOST};
use hyper::{Method, Uri};
use serde::Serialize;

#[path = "httpfirewall.rs"]
pub(crate) mod firewall;

#[derive(Serialize)]
pub struct FullState {
    #[serde(flatten)]
    http: passive::StateInfo,
    https: crate::httphttps::CaptureInfo,
}

pub fn full_state() -> FullState {
    FullState { http: passive::state_info(), https: crate::httphttps::state_info() }
}

const REQUEST_MAX: usize = 500;
const HEADER_BYTES_MAX: usize = 16384;

#[derive(Clone, Serialize)]
pub struct Header {
    name: String,
    value: String,
}

#[derive(Clone, Serialize)]
pub struct ConnectionInfo {
    pub id: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
}

#[derive(Clone, Serialize)]
pub struct RequestInfo {
    id: u64,
    pub app: String,
    path: String,
    pid: Option<u32>,
    method: String,
    url: String,
    version: String,
    kind: &'static str,
    status: Option<u16>,
    started_at: u64,
    duration_ms: Option<u64>,
    request_bytes: u64,
    response_bytes: u64,
    state: &'static str,
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capture_note: Option<String>,
    pub connection: Option<ConnectionInfo>,
}

#[derive(Clone, Serialize)]
pub struct RequestDetail {
    pub request: RequestInfo,
    request_headers: Vec<Header>,
    response_headers: Vec<Header>,
    request_headers_truncated: bool,
    response_headers_truncated: bool,
}

fn safe_headers(headers: &HeaderMap) -> (Vec<Header>, bool) {
    let mut size = 0;
    let mut result = Vec::new();
    for (name, value) in headers {
        let value = if matches!(
            name.as_str(),
            "authorization"
                | "proxy-authorization"
                | "cookie"
                | "set-cookie"
                | "x-api-key"
                | "api-key"
                | "x-auth-token"
        ) {
            "[скрыто]".to_string()
        } else {
            String::from_utf8_lossy(value.as_bytes()).into_owned()
        };
        size += name.as_str().len() + value.len();
        if size > HEADER_BYTES_MAX {
            return (result, true);
        }
        result.push(Header {
            name: name.to_string(),
            value,
        });
    }
    (result, false)
}

struct Target {
    url: String,
    authority: String,
}

fn target(method: &Method, uri: &Uri, headers: &HeaderMap) -> Result<Target, &'static str> {
    if method == Method::CONNECT {
        let authority = uri.authority().ok_or("CONNECT требует адрес host:port")?;
        authority
            .port_u16()
            .filter(|port| *port != 0)
            .ok_or("CONNECT требует корректный порт")?;
        if authority.as_str().contains('@') || authority.host().is_empty() || uri.path_and_query().is_some() {
            return Err("Некорректный адрес CONNECT");
        }
        return Ok(Target {
            url: format!("https://{authority}"),
            authority: authority.to_string(),
        });
    }
    if uri.scheme_str().is_some_and(|scheme| scheme != "http") {
        return Err("Зашифрованный HTTPS не разбирается пассивным захватом");
    }
    let authority = if let Some(authority) = uri.authority() {
        authority.clone()
    } else {
        let mut hosts = headers.get_all(HOST).iter();
        let host = hosts
            .next()
            .and_then(|value| value.to_str().ok())
            .ok_or("Запрос не содержит Host")?;
        if hosts.next().is_some() {
            return Err("Несколько заголовков Host");
        }
        host.parse::<hyper::http::uri::Authority>()
            .map_err(|_| "Некорректный Host")?
    };
    if authority.as_str().contains('@') || authority.host().is_empty() {
        return Err("Некорректный адрес сервера");
    }
    if authority.port().is_some() && authority.port_u16().filter(|port| *port != 0).is_none() {
        return Err("Некорректный порт");
    }
    let path = uri
        .path_and_query()
        .map(|path| path.as_str())
        .unwrap_or("/");
    if !path.starts_with('/') {
        return Err("Нужен HTTP URL с путём");
    }
    Ok(Target {
        url: format!("http://{authority}{path}"),
        authority: authority.to_string(),
    })
}

#[path = "httppassive.rs"]
pub mod passive;
