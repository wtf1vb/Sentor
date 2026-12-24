# Happ capture addon: каждый ответ mitm-прокси пишется JSONL-строкой в файл
# из HAPP_CAPTURE_LOG. Тело ответа может содержать токены подписки, поэтому
# файл живёт только на время перехвата во временном каталоге и удаляется
# стражем в Sentor; в журнал приложения тело не попадает.
import json
import os

# 4 МБ в БАЙТАХ UTF-8 (а не в символах): Rust-читатель ограничен 16 МБ, и
# строка из многобайтовых символов не должна выбрасываться как «слишком длинная».
MAX_BODY = 4 * 1024 * 1024
SECRETS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "x-auth-token",
}


def bounded_text(body):
    # get_text(strict=False) для невалидного UTF-8 возвращает строку с
    # суррогатами. encode('utf-8') на них падал, и строка журнала терялась
    # целиком. Заменяем суррогаты и режем ровно по границе символа.
    raw = body.encode("utf-8", "replace")
    if len(raw) > MAX_BODY:
        return raw[:MAX_BODY].decode("utf-8", "ignore")
    return raw.decode("utf-8", "replace")


class HappCapture:
    def __init__(self):
        path = os.environ.get("HAPP_CAPTURE_LOG", "")
        # backslashreplace: даже одиночный суррогат в URL/заголовке не уронит
        # запись строки
        self._out = open(path, "a", encoding="utf-8", errors="backslashreplace") if path else None
        # уже виденные клиентские адреса: не раздуваем журнал повторами
        self._seen = set()

    def client_connected(self, client):
        # Кто вообще пришёл на прокси: по этому журналу Sentor скажет, дошёл ли
        # до нас Happ или он ходит мимо системного прокси.
        if self._out is None:
            return
        try:
            peer = client.peername
            if isinstance(peer, (tuple, list)):
                peer = "%s:%s" % (peer[0], peer[1])
            else:
                peer = str(peer or "")
        except Exception:
            peer = ""
        if not peer or peer in self._seen:
            return
        if len(self._seen) > 4096:
            self._seen.clear()
        self._seen.add(peer)
        self._write({"kind": "client", "peer": peer})

    def _write(self, entry):
        try:
            self._out.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._out.flush()
        except Exception:
            # не теряем строку молча: ASCII-экранирование спасает невалидные
            # символы, которые не прошли прямую UTF-8 запись
            try:
                self._out.write(json.dumps(entry) + "\n")
                self._out.flush()
            except Exception:
                pass

    def _diagnostic(self, kind, host="", url="", error=""):
        # Без этих записей неудачный перехват выглядел бы как «ничего не пришло»:
        # Sentor покажет причину в состоянии сессии.
        if self._out is None:
            return
        self._write({"kind": kind, "host": host, "url": url, "error": str(error)[:300]})

    def tls_failed_client(self, data):
        # Клиент не принял сертификат Sentor (pin или свой CA) — типичный случай,
        # когда чужое приложение не перехватывается.
        host = ""
        try:
            address = data.context.server.address
            if address:
                host = str(address[0])
        except Exception:
            host = ""
        self._diagnostic("tls_error", host=host, error=getattr(data, "error", "") or "handshake failed")

    def error(self, flow):
        # Сбой вышестоящего соединения / ошибка прокси
        try:
            url = flow.request.pretty_url if flow.request else ""
        except Exception:
            url = ""
        try:
            message = str(flow.error.msg) if flow.error else ""
        except Exception:
            message = "error"
        self._diagnostic("net_error", url=url, error=message)

    def response(self, flow):
        if self._out is None or flow.response is None:
            return
        # бинарные/битые тела get_text не превращает в текст — пропускаем
        try:
            body = flow.response.get_text(strict=False)
        except Exception:
            return
        if body is None:
            return
        body = bounded_text(body)
        headers = []
        for key, value in flow.response.headers.items():
            if str(key).lower() in SECRETS:
                value = "[скрыто]"
            headers.append([str(key), str(value)])
        # адрес клиента соединения ("ip:port"): Sentor по таблице TCP узнаёт
        # процесс (Happ, ...) и подписывает пойманную подписку источником
        peer = ""
        try:
            address = flow.client_conn.peername
            if isinstance(address, (tuple, list)) and len(address) >= 2:
                peer = "%s:%s" % (address[0], address[1])
            elif address:
                # на случай, если версия mitmproxy отдаст готовую строку
                peer = str(address)
        except Exception:
            peer = ""
        entry = {
            "method": flow.request.method,
            "url": flow.request.pretty_url,
            "peer": peer,
            "status": flow.response.status_code,
            "content_type": flow.response.headers.get("content-type", ""),
            "headers": headers,
            "body": body,
        }
        try:
            self._out.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._out.flush()
        except Exception:
            # не теряем строку молча: ASCII-экранирование спасает невалидные
            # символы, которые не прошли прямую UTF-8 запись
            try:
                self._out.write(json.dumps(entry) + "\n")
                self._out.flush()
            except Exception:
                pass


addons = [HappCapture()]
