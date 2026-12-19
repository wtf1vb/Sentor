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
pac_path = None
pac_body = b""
local_clients = 0
crl_store = None
crl_updated = 0
probe_host = "sentor-check.invalid"
probe_path = "/" + secrets.token_hex(16)
passthrough = {}
heartbeat = None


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
    global crl_store, crl_updated
    store = ctx.master.addons.get("tlsconfig").certstore
    if getattr(store, "_sentor_crl_url", None) != crl_url:
        original = store.get_cert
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
    global local_server, crl_path, crl_url, pac_path, pac_body, heartbeat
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
        port = local_server.sockets[0].getsockname()[1]
        crl_url = f"http://127.0.0.1:{port}{crl_path}"
        prepare_certstore()
        emit("ready", proxy_port=proxy_port, pac_url=f"http://127.0.0.1:{port}{pac_path}", probe_path=probe_path)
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
                if line.strip() == "shutdown":
                    break
        finally:
            loop.call_soon_threadsafe(master.shutdown)
    threading.Thread(target=control, daemon=True).start()
    # TlsConfig.running reloads the certstore after script hooks. Prepare the
    # service on the next loop turn, then announce readiness only on success.
    loop.call_soon(lambda: asyncio.create_task(prepare_runtime()))


def tls_clienthello(data):
    host = (data.client_hello.sni or "").lower()
    if passthrough.get(host, 0) > time.monotonic():
        # An application rejected the local certificate. Let its retry use
        # end-to-end TLS without recording the contents of the connection.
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


def requestheaders(flow):
    request = flow.request
    if request.host == probe_host and request.path == probe_path:
        # The initial Schannel check is entirely local, even when offline.
        flow.metadata["sentor_probe"] = True
        flow.response = http.Response.make(204, b"", {"Cache-Control": "no-store"})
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
    if host and host != probe_host:
        if len(passthrough) >= 512:
            del passthrough[next(iter(passthrough))]
        passthrough[host] = time.monotonic() + 600
    emit("tls_error", connection=client.id,
         peer=endpoint(client.peername), destination=endpoint(client.sockname),
         host=(client.sni or "")[:255], message=(client.error or "TLS handshake failed")[:512])


def websocket_message(flow):
    # Forwarding still uses the event's current message; no history is retained.
    flow.websocket.messages.clear()


def tcp_message(flow):
    flow.messages.clear()


def udp_message(flow):
    flow.messages.clear()
