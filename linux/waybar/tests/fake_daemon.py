#!/usr/bin/env python3
"""Fake aws-vpn-cli daemon on a Unix socket.

The tests use this server. You can also run it to look at the panel in
each state without the real daemon:

    python3 tests/fake_daemon.py --socket /tmp/fake-vpn.sock --scenario saml
    ./aws-vpn-panel --socket /tmp/fake-vpn.sock
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import queue
import select
import socket
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

_END = object()
_ABORT = object()

ROUTES = [
    "172.18.32.0/19", "172.18.192.16/28", "172.22.192.128/28", "172.18.128.0/19",
    "104.18.0.0/16", "10.54.99.0/24", "172.20.0.0/16", "10.54.0.0/24",
    "172.22.64.0/19", "172.18.0.0/19", "172.22.160.0/19",
]

SCENARIOS = {
    "disconnected": {"state": "disconnected"},
    "error": {"state": "disconnected", "last_error": "SAML authentication timed out after 120s"},
    "connecting": {
        "state": "connecting", "session_id": "s1", "profile": "manta", "auth_mode": "saml",
    },
    "saml": {
        "state": "awaiting_auth", "session_id": "s1", "profile": "manta", "auth_mode": "saml",
        "auth_url": "https://portal.sso.us-west-2.amazonaws.com/saml/assertion/x?SAMLRequest=abc&RelayState=1",
    },
    "credentials": {
        "state": "awaiting_credentials", "session_id": "s1", "profile": "corp",
        "auth_mode": "user-pass",
    },
    "mfa": {
        "state": "awaiting_credentials", "session_id": "s1", "profile": "corp",
        "auth_mode": "user-pass", "challenge_prompt": "Enter MFA code:", "challenge_echo": True,
    },
    "connected": {
        "state": "connected", "session_id": "s1", "profile": "manta", "auth_mode": "saml",
        "server_ip": "34.218.202.238", "server_port": 443, "proto": "udp",
        "tun_iface": "awsvpn0", "tunnel_ip": "10.101.0.168", "tunnel_mode": "split",
        "routes": ROUTES, "dns_servers": ["172.20.0.2"], "dns_domains": ["corp.internal"],
        "rx_bytes": 26783335, "tx_bytes": 8247373,
    },
    "full": {
        "state": "connected", "session_id": "s1", "profile": "corp", "auth_mode": "mutual-tls",
        "server_ip": "2600:1f14::10", "server_port": 443, "proto": "tcp",
        "tun_iface": "awsvpn0", "tunnel_ip": "10.200.0.2", "tunnel_ipv6": "fd00::2",
        "tunnel_mode": "full", "routes": ["0.0.0.0/0", "::/0"], "dns_servers": ["10.200.0.1"],
        "rx_bytes": 3 * 1024 ** 3, "tx_bytes": 512 * 1024 ** 2,
    },
    "reconnecting": {
        "state": "reconnecting", "session_id": "s1", "profile": "manta", "auth_mode": "saml",
        "server_ip": "34.218.202.238", "server_port": 443, "proto": "udp",
        "tun_iface": "awsvpn0", "tunnel_ip": "10.101.0.168", "tunnel_mode": "split",
        "routes": ROUTES, "dns_servers": ["172.20.0.2"], "last_error": "network changed",
    },
}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".123456789Z"


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


class FakeDaemon:
    """Threaded HTTP/1.1 server that speaks the `/v1/*` contract."""

    def __init__(self, socket_path: str, status: dict | None = None, chunk_split: int = 0) -> None:
        self.socket_path = str(socket_path)
        # A value above zero cuts each event line into two chunks at that offset.
        self.chunk_split = chunk_split
        self.requests: list[tuple[str, str, object]] = []
        self.responses: dict[tuple[str, str], tuple[int, object]] = {}
        self.events_status = 200
        self.interactive = False
        self._lock = threading.Lock()
        self._seq = 1
        self._status = {"seq": 1, "state": "disconnected"}
        self._streams: list[queue.Queue] = []
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None
        if status is not None:
            self._status = self._stamp(status)

    # Lifecycle ----------------------------------------------------------

    def start(self) -> "FakeDaemon":
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)
        daemon = self

        class Handler(_Handler):
            fake = daemon

        self._server = _Server(self.socket_path, Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.close_streams()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(2)
            self._thread = None
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)

    def __enter__(self) -> "FakeDaemon":
        return self.start()

    def __exit__(self, *_exc) -> None:
        self.stop()

    # State --------------------------------------------------------------

    def _stamp(self, status: dict) -> dict:
        stamped = copy.deepcopy(status)
        self._seq += 1
        stamped["seq"] = self._seq
        stamped.setdefault("timestamp", _now())
        if stamped.get("state") == "connected":
            stamped.setdefault("connected_since", _now())
        return stamped

    @property
    def status(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._status)

    @property
    def stream_count(self) -> int:
        with self._lock:
            return len(self._streams)

    def push(self, status: dict) -> dict:
        """Set the current status and send it to each event stream."""
        with self._lock:
            self._status = self._stamp(status)
            snapshot = copy.deepcopy(self._status)
            streams = list(self._streams)
        payload = json.dumps(snapshot).encode() + b"\n"
        for stream in streams:
            stream.put(payload)
        return snapshot

    def push_raw(self, payload: bytes) -> None:
        """Send bytes to each event stream as one chunk."""
        with self._lock:
            streams = list(self._streams)
        for stream in streams:
            stream.put(payload)

    def close_streams(self, abort: bool = False) -> None:
        """End each event stream. `abort` drops the connection without an end chunk."""
        with self._lock:
            streams = list(self._streams)
        for stream in streams:
            stream.put(_ABORT if abort else _END)

    def _attach(self) -> tuple[queue.Queue, bytes]:
        stream: queue.Queue = queue.Queue()
        with self._lock:
            self._streams.append(stream)
            first = json.dumps(self._status).encode() + b"\n"
        return stream, first

    def _detach(self, stream: queue.Queue) -> None:
        with self._lock:
            if stream in self._streams:
                self._streams.remove(stream)

    # Scenario transitions for manual use --------------------------------

    def _react(self, method: str, path: str, body: object) -> None:
        if not self.interactive or method != "POST":
            return
        current = self.status
        if path == "/v1/disconnect":
            self.push({"state": "disconnected"})
        elif path == "/v1/auth":
            self.push({**current, "state": "authenticating", "challenge_prompt": "", "auth_url": ""})
            threading.Timer(1.2, lambda: self.push({**SCENARIOS["connected"], "profile": current.get("profile", "manta")})).start()
        elif path == "/v1/connect":
            profile = body.get("profile", "manta") if isinstance(body, dict) else "manta"
            self.push({"state": "connecting", "session_id": "s2", "profile": profile})
            threading.Timer(0.8, lambda: self.push({**SCENARIOS["saml"], "session_id": "s2", "profile": profile})).start()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    fake: FakeDaemon

    def log_message(self, *_args) -> None:
        pass

    def address_string(self) -> str:
        return "unix"

    def _send_json(self, code: int, payload: object) -> None:
        data = json.dumps(payload).encode() + b"\n"
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self) -> object:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if not raw.strip():
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return raw.decode("utf-8", "replace")

    def do_GET(self) -> None:  # noqa: N802
        url = urlsplit(self.path)
        self.fake.requests.append(("GET", self.path, None))
        override = self.fake.responses.get(("GET", url.path))
        if override:
            self._send_json(*override)
        elif url.path == "/v1/health":
            self._send_json(200, {"version": "v0.0.0-fake", "pid": os.getpid(), "os": "linux", "arch": "amd64"})
        elif url.path == "/v1/status":
            self._send_json(200, self.fake.status)
        elif url.path == "/v1/events":
            self._stream_events(parse_qs(url.query))
        else:
            self._send_json(404, {"code": "not_found", "message": f"unknown endpoint GET {url.path}"})

    def do_POST(self) -> None:  # noqa: N802
        url = urlsplit(self.path)
        body = self._read_body()
        self.fake.requests.append(("POST", url.path, body))
        override = self.fake.responses.get(("POST", url.path))
        if override:
            self._send_json(*override)
        elif url.path == "/v1/disconnect":
            self.fake._react("POST", url.path, body)
            self._send_json(200, self.fake.status)
        elif url.path == "/v1/auth":
            self._send_json(200, {"ok": True})
            self.fake._react("POST", url.path, body)
        elif url.path == "/v1/connect":
            self.fake._react("POST", url.path, body)
            self._send_json(202, {"session_id": "s2", "status": self.fake.status})
        else:
            self._send_json(404, {"code": "not_found", "message": f"unknown endpoint POST {url.path}"})

    def _write_chunk(self, data: bytes) -> None:
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def _client_gone(self) -> bool:
        readable, _, _ = select.select([self.connection], [], [], 0)
        if not readable:
            return False
        try:
            return self.connection.recv(1, socket.MSG_PEEK) == b""
        except OSError:
            return True

    def _stream_events(self, query: dict) -> None:
        if self.fake.events_status != 200:
            self._send_json(self.fake.events_status, {"code": "shutting_down", "message": "daemon is shutting down"})
            return
        if query.get("format", ["ndjson"])[0] != "ndjson":
            self._send_json(400, {"code": "bad_request", "message": "unsupported event format"})
            return
        self.close_connection = True
        stream, first = self.fake._attach()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            item: object = first
            while True:
                if item is _END:
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                    return
                if item is _ABORT:
                    return
                if isinstance(item, bytes):
                    split = self.fake.chunk_split
                    if 0 < split < len(item):
                        self._write_chunk(item[:split])
                        time.sleep(0.01)
                        self._write_chunk(item[split:])
                    else:
                        self._write_chunk(item)
                while True:
                    try:
                        item = stream.get(timeout=0.05)
                        break
                    except queue.Empty:
                        if self._client_gone():
                            return
        except OSError:
            pass
        finally:
            self.fake._detach(stream)


def _main() -> None:
    parser = argparse.ArgumentParser(description="Fake aws-vpn-cli daemon for the panel.")
    parser.add_argument("--socket", default="/tmp/fake-vpn.sock")
    parser.add_argument("--scenario", default="connected", choices=sorted(SCENARIOS))
    parser.add_argument("--traffic", action="store_true", help="increase the byte counters every 2 seconds")
    args = parser.parse_args()

    fake = FakeDaemon(args.socket, SCENARIOS[args.scenario])
    fake.interactive = True
    fake.start()
    print(f"fake daemon on {args.socket} (scenario: {args.scenario})", flush=True)
    try:
        step = 0
        while True:
            time.sleep(2)
            current = fake.status
            if args.traffic and current.get("state") == "connected":
                step += 1
                current["rx_bytes"] += 180_000 + (step % 5) * 240_000
                current["tx_bytes"] += 22_000 + (step % 3) * 9_000
                current.pop("timestamp", None)
                fake.push(current)
    except KeyboardInterrupt:
        pass
    finally:
        fake.stop()


if __name__ == "__main__":
    _main()
