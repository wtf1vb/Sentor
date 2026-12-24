"""Sentor bridge for mitmdump: bounded metadata only, bodies are streamed."""
import asyncio
import json
import os
import secrets
import sys
import threading
import time

from mitmproxy import certs, ctx, http

PREFIX = "SENTOR_HTTPS "
HEADER_LIMIT = 16384
SECRETS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "x-auth-token",
}
local_server = None
crl_path = None
crl_url = None
crl_port = 0
pac_path = None
pac_body = b""
local_clients = 0
crl_store = None
crl_updated = 0
probe_host = "sentor-check.invalid"
probe_path = "/" + secrets.token_hex(16)
passthrough = {}
heartbeat = None
# Своя страница вместо ошибки блокировки: решение у Sentor (dns_check/dns_allow)
ALLOW_PATH = "/__sentor_dns/allow"
ALLOW_ONCE_PATH = "/__sentor_dns/pass"
TOKEN_HEADER = "X-Sentor-Token"
PAGE_CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
PAGE_HEADERS = {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
                "Content-Security-Policy": PAGE_CSP}
pending = {}
ask_seq = 0
decisions = {}


def proxy_config(port):
    # Clients may cache the PAC after the worker exits. DIRECT also covers
    # a dead listener while Windows is refreshing its per-user settings.
    return ('''function FindProxyForURL(url, host) {
    if (!/^(https|wss):/i.test(url) || isPlainHostName(host) ||
        /(^|\\.)(localhost|local|internal)$/i.test(host) ||
        /^(127\\.|0\\.|10\\.|169\\.254\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)/.test(host) ||
        host.indexOf(":") !== -1) return "DIRECT";
    return "PROXY 127.0.0.1:%d; DIRECT";
}''' % port).encode("ascii")


def prepare_certstore():
    """Always advertise our CA's reachable CRL, including sites without a CDP."""
    global crl_store, crl_updated, crl_path, crl_url
    store = ctx.master.addons.get("tlsconfig").certstore
    # tlsconfig может перезагрузить CA: путь CRL привязан к серийнику,
    # иначе сертификаты укажут на старый URL, а serve_local вернёт 404.
    path = f"/sentor-{store.default_ca.serial}.crl"
    if path != crl_path:
        crl_path = path
        if crl_port:
            crl_url = f"http://127.0.0.1:{crl_port}{crl_path}"
    if getattr(store, "_sentor_crl_url", None) != crl_url:
        # оборачиваем исходный метод, а не свою же прошлую обёртку
        original = getattr(store, "_sentor_original_get_cert", store.get_cert)
        store._sentor_original_get_cert = original
        local_url = crl_url
        def get_cert(commonname, sans, organization=None, crl_url=None):
            return original(commonname, sans, organization, local_url)
        store.get_cert = get_cert
        store._sentor_crl_url = crl_url
    if store is not crl_store or time.monotonic() - crl_updated >= 86400:
        # mitmproxy's signed empty CRL expires after five days. Renew it during
        # long capture sessions as well as when the TLS addon reloads its store.
        store.default_crl = certs.dummy_crl(store.default_privatekey, store.default_ca._cert)
        crl_store, crl_updated = store, time.monotonic()
    return store


async def serve_local(reader, writer):
    global local_clients
    if local_clients >= 16:
        writer.close()
        return
    local_clients += 1
    try:
        request = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
        line = request.split(b"\r\n", 1)[0].split()
        path = line[1] if len(line) == 3 and line[0] in (b"GET", b"HEAD") else b""
        content_type = b"application/pkix-crl"
        if path == crl_path.encode("ascii"):
            body = prepare_certstore().default_crl
            status = b"200 OK"
        elif path == pac_path.encode("ascii"):
            body, status = pac_body, b"200 OK"
            content_type = b"application/x-ns-proxy-autoconfig"
        else:
            body, status = b"", b"404 Not Found"
        writer.write(b"HTTP/1.1 " + status + b"\r\nContent-Type: " + content_type +
                     b"\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n")
        if line and line[0] != b"HEAD":
            writer.write(body)
        await asyncio.wait_for(writer.drain(), 2)
    except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    finally:
        local_clients -= 1
        writer.close()


async def prepare_runtime():
    global local_server, crl_path, crl_url, crl_port, pac_path, pac_body, heartbeat
    try:
        proxy = ctx.master.addons.get("proxyserver")
        # Server startup is asynchronous relative to the script's running hook.
        for _ in range(200):
            listeners = proxy.listen_addrs()
            if listeners:
                break
            await asyncio.sleep(0.05)
        if len(listeners) != 1 or listeners[0][0] != "127.0.0.1" or not listeners[0][1]:
            raise RuntimeError("Локальный прокси HTTPS не запущен")
        proxy_port = listeners[0][1]
        pac_path = f"/sentor-https-{secrets.token_hex(16)}.pac"
        pac_body = proxy_config(proxy_port)
        store = ctx.master.addons.get("tlsconfig").certstore
        crl_path = f"/sentor-{store.default_ca.serial}.crl"
        local_server = await asyncio.start_server(serve_local, "127.0.0.1", 0, limit=4096, backlog=16)
        crl_port = local_server.sockets[0].getsockname()[1]
        crl_url = f"http://127.0.0.1:{crl_port}{crl_path}"
        prepare_certstore()
        emit("ready", proxy_port=proxy_port, pac_url=f"http://127.0.0.1:{crl_port}{pac_path}", probe_path=probe_path)
        heartbeat = asyncio.create_task(check_listeners(proxy, proxy_port))
    except Exception as error:
        emit("startup_error", message=f"Не удалось подготовить проверку сертификата HTTPS: {error}")
        ctx.master.shutdown()


async def check_listeners(proxy, port):
    while local_server.is_serving() and ("127.0.0.1", port) in proxy.listen_addrs():
        await asyncio.sleep(2)
        emit("heartbeat")


def emit(kind, **values):
    # ASCII keeps the protocol independent of the Windows console code page.
    print(PREFIX + json.dumps(dict(kind=kind, **values), ensure_ascii=True), flush=True)


def settle(future, message):
    if not future.done():
        future.set_result(message)


async def ask_gui(kind, timeout, **values):
    # Вопрос Sentor: блокирует ли резолвер домен, разрешить ли его. Медленный
    # ответ = Sentor занят: не перехватываем, mitmdump поведёт себя как раньше
    global ask_seq
    loop = asyncio.get_running_loop()
    ask_seq += 1
    seq = ask_seq
    future = loop.create_future()
    pending[seq] = future
    try:
        emit(kind, id=seq, **values)
        return await asyncio.wait_for(future, timeout)
    except (asyncio.TimeoutError, OSError):
        return None
    finally:
        # именно свой идентификатор: глобальный ask_seq уже мог уйти вперёд
        # к другому параллельному вопросу, и его future терялся
        pending.pop(seq, None)


def fetch_dest(request):
    # Документ верхнего уровня или фоновый запрос: Sec-Fetch у Chromium и
    # Firefox; без них — HTML в Accept и GET
    dest = (request.headers.get("Sec-Fetch-Dest") or "").lower()
    if dest:
        return dest
    if (request.headers.get("Sec-Fetch-Mode") or "").lower() == "navigate":
        return "document"
    accept = (request.headers.get("Accept") or "").lower()
    if request.method == "GET" and "text/html" in accept:
        return "document"
    return ""


def headers(message):
    result, size, truncated = [], 0, False
    for name, value in message.headers.items(multi=True):
        if name.lower() in SECRETS:
            value = "[скрыто]"
        size += len(name.encode("utf-8")) + len(value.encode("utf-8"))
        if size > HEADER_LIMIT:
            truncated = True
            break
        result.append([name, value])
    return result, truncated


def endpoint(address):
    return [str(address[0]), int(address[1])] if address else None


def running():
    if os.environ.get("SENTOR_HTTPS_INIT_ONLY") == "1":
        emit("initialized")
        ctx.master.shutdown()
        return
    master, loop = ctx.master, asyncio.get_running_loop()
    def control():
        try:
            for line in sys.stdin:
                line = line.strip()
                if line == "shutdown":
                    break
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except ValueError:
                    continue
                reply_id = message.pop("reply", None)
                future = pending.get(reply_id) if reply_id is not None else None
                if future is not None:
                    loop.call_soon_threadsafe(settle, future, message)
        finally:
            loop.call_soon_threadsafe(master.shutdown)
    threading.Thread(target=control, daemon=True).start()
    # TlsConfig.running reloads the certstore after script hooks. Prepare the
    # service on the next loop turn, then announce readiness only on success.
    loop.call_soon(lambda: asyncio.create_task(prepare_runtime()))


def tls_clienthello(data):
    host = (data.client_hello.sni or "").lower()
    if passthrough.get(host, 0) > time.monotonic():
        # Один повтор уходит напрямую (end-to-end TLS без записи). Запись
        # снимаем сразу: если причина сбоя исчезла, перехват вернётся, а не
        # будет отключён для хоста ещё десять минут.
        passthrough.pop(host, None)
        data.ignore_connection = True
        return
    if crl_url:
        prepare_certstore()


def done():
    if heartbeat:
        heartbeat.cancel()
    if local_server:
        local_server.close()


def client_connected(client):
    emit("connection", connection=client.id,
         peer=endpoint(client.peername), destination=endpoint(client.sockname))


def client_disconnected(client):
    emit("disconnected", connection=client.id)


def server_connected(data):
    if data.server.transport_protocol == "tcp":
        emit("upstream", connection=data.client.id, engine_pid=os.getpid(),
             peer=endpoint(data.client.peername), upstream=endpoint(data.server.sockname),
             destination=endpoint(data.server.peername), host=data.server.address[0])


async def requestheaders(flow):
    request = flow.request
    if request.host == probe_host and request.path == probe_path:
        # The initial Schannel check is entirely local, even when offline.
        flow.metadata["sentor_probe"] = True
        flow.response = http.Response.make(204, b"", {"Cache-Control": "no-store"})
        return
    host = request.host.lower()
    # Разрешение со страницы блокировки: ключ приходит только в заголовке
    if request.method == "POST" and request.path in (ALLOW_PATH, ALLOW_ONCE_PATH):
        kind = "dns_pass" if request.path == ALLOW_ONCE_PATH else "dns_allow"
        answer = await ask_gui(kind, 10, host=host, token=request.headers.get(TOKEN_HEADER, "")) or {}
        if answer.get("ok"):
            flow.response = http.Response.make(200, b'{"ok":true}', {"Content-Type": "application/json", "Cache-Control": "no-store"})
        else:
            error = (answer.get("error") or "нет ответа от Sentor — обновите страницу").encode("utf-8")
            flow.response = http.Response.make(403, error, {"Content-Type": "application/json", "Cache-Control": "no-store"})
        return
    # Своя страница вместо 502: документу верхнего уровня — 403 с кнопками,
    # фону внутри страниц — пустой 403. Фоновые домены держим в коротком
    # кэше, чтобы не спрашивать Sentor о каждом запросе заново
    if fetch_dest(request) == "document":
        answer = await ask_gui("dns_check", 6, host=host, path=request.path, navigate=True) or {}
        html = answer.get("html") or ""
        if answer.get("blocked"):
            flow.response = http.Response.make(403, html.encode("utf-8"), PAGE_HEADERS)
            return
        if html:
            # Домен уже разрешили, а кэш DNS браузера ещё держит блок
            flow.response = http.Response.make(200, html.encode("utf-8"), PAGE_HEADERS)
            return
    else:
        cached = decisions.get(host)
        now = time.monotonic()
        if cached is None or cached[0] <= now:
            answer = await ask_gui("dns_check", 6, host=host, path="", navigate=False) or {}
            blocked = bool(answer.get("blocked"))
            decisions[host] = (now + 3, blocked)
            if len(decisions) > 2048:
                for name in [key for key, (until, _) in decisions.items() if until <= now]:
                    del decisions[name]
                if len(decisions) > 4096:
                    decisions.clear()
            cached = (None, blocked)
        if cached[1]:
            flow.response = http.Response.make(403, b"", {"Cache-Control": "no-store"})
            return
    values, truncated = headers(request)
    flow.metadata["sentor_request_bytes"] = 0
    flow.metadata["sentor_response_bytes"] = 0
    def count(data):
        flow.metadata["sentor_request_bytes"] += len(data)
        return data
    request.stream = count
    url = request.pretty_url
    emit("request", flow=flow.id, connection=flow.client_conn.id,
         peer=endpoint(flow.client_conn.peername),
         destination=endpoint(flow.server_conn.peername or flow.server_conn.address or flow.client_conn.sockname),
         method=request.method[:32], url=url[:8192], url_truncated=len(url) > 8192,
         version=request.http_version, started_at=int(request.timestamp_start * 1000),
         headers=values, headers_truncated=truncated)


def request(flow):
    if flow.metadata.get("sentor_probe"):
        return
    emit("request_done", flow=flow.id,
         request_bytes=flow.metadata.get("sentor_request_bytes", 0))


def responseheaders(flow):
    if flow.metadata.get("sentor_probe"):
        return
    values, truncated = headers(flow.response)
    def count(data):
        flow.metadata["sentor_response_bytes"] = flow.metadata.get("sentor_response_bytes", 0) + len(data)
        return data
    flow.response.stream = count
    emit("response", flow=flow.id, status=flow.response.status_code,
         headers=values, headers_truncated=truncated)


def response(flow):
    if flow.metadata.get("sentor_probe"):
        return
    emit("response_done", flow=flow.id,
         request_bytes=flow.metadata.get("sentor_request_bytes", 0),
         response_bytes=flow.metadata.get("sentor_response_bytes", 0),
         finished_at=int((flow.response.timestamp_end or flow.response.timestamp_start) * 1000))


def error(flow):
    if flow.metadata.get("sentor_probe"):
        return
    emit("error", flow=flow.id,
         message=(flow.error.msg if flow.error else "HTTP exchange interrupted")[:512],
         request_bytes=flow.metadata.get("sentor_request_bytes", 0),
         response_bytes=flow.metadata.get("sentor_response_bytes", 0))


def tls_failed_client(data):
    client = data.context.client
    host = (client.sni or "").lower()
    message = client.error or "TLS handshake failed"
    if host and host != probe_host:
        # Пропуск напрямую нужен только когда клиент отверг НАШ сертификат.
        # Случайный сбой (таймаут, сброс) не должен выключать перехват хоста.
        low = message.lower()
        certificate_rejected = any(
            marker in low for marker in ("cert", "unknown ca", "unknown_ca", "self signed", "self-signed")
        )
        if certificate_rejected:
            if len(passthrough) >= 512:
                passthrough.pop(next(iter(passthrough)), None)
            passthrough[host] = time.monotonic() + 120
    emit("tls_error", connection=client.id,
         peer=endpoint(client.peername), destination=endpoint(client.sockname),
         host=(client.sni or "")[:255], message=message[:512])


def websocket_message(flow):
    # Forwarding still uses the event's current message; no history is retained.
    flow.websocket.messages.clear()


def tcp_message(flow):
    flow.messages.clear()


def udp_message(flow):
    flow.messages.clear()
