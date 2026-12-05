"""A minimal Discord client: REST over urllib, gateway over a raw socket WebSocket.

reconx has no runtime dependencies, and the bot is part of reconx, so this speaks the two
protocols it needs directly instead of pulling in a library:

* REST  — ``POST/PATCH/GET /api/v10/...`` with a bot token (JSON in, JSON out).
* Gateway — identify, heartbeat, receive dispatch events. No compression, no resume
  across restarts: a dropped connection re-identifies and the bot re-registers commands.

Only what the bot uses is implemented, and every call is bounded by a timeout so a stuck
connection cannot wedge a run.
"""
from __future__ import annotations

import base64
import json
import os
import socket
import ssl
import struct
import threading
import time
import urllib.error
import urllib.request

API = "https://discord.com/api/v10"
GATEWAY_URL = "wss://gateway.discord.gg/?v=10&encoding=json"

# Intents: GUILDS | GUILD_MESSAGES | MESSAGE_CONTENT is 0b1000000101, but a bot that
# only answers slash commands needs none of the message ones.
INTENTS_GUILDS = 1 << 0


class DiscordError(RuntimeError):
    pass


class Rest:
    """The bits of the HTTP API a bot needs."""

    def __init__(self, token: str, timeout: float = 20):
        if not token:
            raise DiscordError("no bot token")
        self.token = token
        self.timeout = timeout

    def _call(self, method: str, path: str, payload: dict | None = None,
              auth: bool = True) -> dict:
        url = path if path.startswith("http") else API + path
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("content-type", "application/json")
        req.add_header("user-agent", "reconx-bot (1.0)")
        if auth:
            req.add_header("authorization", f"Bot {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read()[:400].decode("utf-8", "replace")
            raise DiscordError(f"{method} {path.rsplit('/', 1)[-1]} -> {exc.code} {detail}")
        except (urllib.error.URLError, TimeoutError) as exc:
            raise DiscordError(f"{method} {path.rsplit('/', 1)[-1]} -> {exc}")

    def get(self, path: str) -> dict:
        return self._call("GET", path)

    def post(self, path: str, payload: dict | None = None) -> dict:
        return self._call("POST", path, payload or {})

    def put(self, path: str, payload) -> dict:
        return self._call("PUT", path, payload)

    def patch(self, path: str, payload: dict) -> dict:
        return self._call("PATCH", path, payload)

    def delete(self, path: str) -> dict:
        return self._call("DELETE", path, None)

    # ---- conveniences -------------------------------------------------------
    def me(self) -> dict:
        return self.get("/users/@me")

    def send_message(self, channel_id: str, payload: dict) -> dict:
        return self.post(f"/channels/{channel_id}/messages", payload)

    def register_commands(self, application_id: str, commands: list[dict],
                          guild_id: str | None = None) -> list[dict]:
        """PUT the command list — idempotent, so it is safe on every start."""
        path = (f"/applications/{application_id}/guilds/{guild_id}/commands"
                if guild_id else f"/applications/{application_id}/commands")
        return self.put(path, commands)

    def interaction_reply(self, interaction_id: str, token: str, payload: dict) -> dict:
        """Answer an interaction (type 4 = channel message, 5 = deferred)."""
        return self.post(f"/interactions/{interaction_id}/{token}/callback", payload, auth=False)

    def interaction_followup(self, application_id: str, token: str, payload: dict) -> dict:
        return self.post(f"/webhooks/{application_id}/{token}", payload, auth=False)

    def edit_original(self, application_id: str, token: str, payload: dict) -> dict:
        return self.patch(f"/webhooks/{application_id}/{token}/messages/@original", payload)


class _WebSocket:
    """Just enough RFC 6455 for the Discord gateway: text frames, ping/pong, close."""

    def __init__(self, url: str, timeout: float = 30):
        if not url.startswith("wss://"):
            raise DiscordError("gateway url must be wss://")
        rest = url[len("wss://"):]
        hostport, path = rest.split("/", 1)
        host, _, port = hostport.partition(":")
        ctx = ssl.create_default_context()
        self.sock = socket.create_connection((host, int(port or 443)), timeout=timeout)
        self.sock = ctx.wrap_socket(self.sock, server_hostname=host)
        key = base64.b64encode(os.urandom(16)).decode()
        request = (f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\n"
                   f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                   f"Sec-WebSocket-Version: 13\r\n\r\n")
        self.sock.sendall(request.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise DiscordError("gateway closed during handshake")
            buf += chunk
        status = buf.split(b"\r\n", 1)[0]
        if b"101" not in status:
            raise DiscordError(f"gateway refused the upgrade: {status!r}")
        self._buf = buf.split(b"\r\n\r\n", 1)[1]

    def send(self, payload: dict) -> None:
        data = json.dumps(payload).encode()
        header = bytearray([0x81])
        mask = os.urandom(4)
        n = len(data)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack("!H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack("!Q", n)
        header += mask
        self.sock.sendall(bytes(header) + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _read(self, n: int) -> bytes:
        out = b""
        while len(out) < n:
            if self._buf:
                take = self._buf[: n - len(out)]
                self._buf = self._buf[len(take):]
                out += take
                continue
            chunk = self.sock.recv(max(4096, n - len(out)))
            if not chunk:
                raise DiscordError("gateway closed")
            self._buf = chunk
        return out

    def recv(self) -> dict | None:
        b1, b2 = self._read(2)
        opcode = b1 & 0x0F
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._read(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._read(8))[0]
        payload = self._read(length)
        if opcode == 0x8:
            raise DiscordError("gateway sent close")
        if opcode == 0x9:
            self.send({"op": 10, "d": payload.decode("utf-8", "replace")})
            return None
        if opcode not in (0x1, 0x2):
            return None
        try:
            return json.loads(payload.decode())
        except json.JSONDecodeError:
            return None

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class Gateway:
    """Identify, heartbeat, dispatch — the three things a slash-command bot needs."""

    def __init__(self, token: str, on_event, *, intents: int = INTENTS_GUILDS,
                 on_ready=None, log=print):
        self.token = token
        self.on_event = on_event
        self.on_ready = on_ready
        self.intents = intents
        self.log = log
        self.seq: int | None = None
        self.running = False
        self._hb_thread: threading.Thread | None = None
        self._hb_interval = 41.25
        self._hb_ack = True

    def _heartbeat(self, ws: _WebSocket) -> None:
        while self.running:
            time.sleep(self._hb_interval)
            if not self.running:
                return
            if not self._hb_ack:
                self.log("gateway missed a heartbeat ack — reconnecting")
                try:
                    ws.close()
                except Exception:
                    pass
                return
            self._hb_ack = False
            try:
                ws.send({"op": 1, "d": self.seq})
            except OSError:
                return

    def run(self) -> None:
        self.running = True
        backoff = 2
        while self.running:
            try:
                ws = _WebSocket(GATEWAY_URL)
                hello = ws.recv() or {}
                if hello.get("op") == 10:
                    self._hb_interval = hello["d"]["heartbeat_interval"] / 1000.0
                ws.send({"op": 2, "d": {
                    "token": self.token, "intents": self.intents,
                    "properties": {"os": "linux", "browser": "reconx", "device": "reconx"},
                }})
                self._hb_ack = True
                self._hb_thread = threading.Thread(target=self._heartbeat, args=(ws,),
                                                   daemon=True)
                self._hb_thread.start()
                backoff = 2
                while self.running:
                    event = ws.recv()
                    if event is None:
                        continue
                    if event.get("s"):
                        self.seq = event["s"]
                    op = event.get("op")
                    if op == 11:
                        self._hb_ack = True
                        continue
                    if op == 1:
                        ws.send({"op": 1, "d": self.seq})
                        continue
                    if op == 7:            # server asked us to reconnect
                        raise DiscordError("gateway requested reconnect")
                    if op == 9:            # invalid session
                        time.sleep(3)
                        raise DiscordError("invalid session")
                    if op == 0:
                        if event.get("t") == "READY" and self.on_ready:
                            try:
                                self.on_ready(event.get("d") or {})
                            except Exception as exc:      # noqa: BLE001
                                self.log(f"on_ready failed: {type(exc).__name__}: {exc}")
                        try:
                            self.on_event(event)
                        except Exception as exc:          # noqa: BLE001
                            self.log(f"event handler failed: {type(exc).__name__}: {exc}")
            except (DiscordError, OSError, ssl.SSLError) as exc:
                if not self.running:
                    break
                self.log(f"gateway: {exc} — reconnecting in {backoff}s")
                time.sleep(backoff)
                backoff = min(60, backoff * 2)
            finally:
                try:
                    ws.close()      # noqa: F821 - set on the first successful pass
                except Exception:
                    pass

    def stop(self) -> None:
        self.running = False
