"""HTTP/1.1 client for the daemon Unix socket, and the NDJSON event stream."""

from __future__ import annotations

import http.client
import json
import os
import socket
import threading
from typing import Any, Callable

from .models import Status

ENV_SOCKET = "AWS_VPN_CLI_SOCKET"
DEFAULT_SOCKET = "/run/aws-vpn-cli/daemon.sock"

# Reasons for an offline daemon.
NOT_RUNNING = "not_running"
PERMISSION = "permission"
TIMEOUT = "timeout"
CLOSED = "closed"
FAILED = "failed"


def default_socket_path(environ: dict | None = None) -> str:
    """Return the socket path. The environment variable has priority."""
    environ = os.environ if environ is None else environ
    return environ.get(ENV_SOCKET, "").strip() or DEFAULT_SOCKET


class DaemonError(Exception):
    """Base class for the daemon client errors."""


class DaemonOffline(DaemonError):
    """The client cannot get an answer from the daemon socket."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail


class ApiError(DaemonError):
    """The daemon answered with an error status."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message or code or f"HTTP {status}")
        self.status = status
        self.code = code
        self.message = message or code or f"HTTP {status}"


def classify_failure(exc: BaseException) -> DaemonOffline:
    """Change a transport error into a `DaemonOffline` with a reason."""
    if isinstance(exc, DaemonOffline):
        return exc
    if isinstance(exc, (FileNotFoundError, ConnectionRefusedError)):
        return DaemonOffline(NOT_RUNNING, str(exc))
    if isinstance(exc, PermissionError):
        return DaemonOffline(PERMISSION, str(exc))
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return DaemonOffline(TIMEOUT, str(exc))
    if isinstance(exc, (ConnectionError, http.client.RemoteDisconnected)):
        return DaemonOffline(CLOSED, str(exc))
    return DaemonOffline(FAILED, str(exc))


class UnixHTTPConnection(http.client.HTTPConnection):
    """`http.client` connection that uses a Unix stream socket."""

    def __init__(self, socket_path: str, timeout: float | None) -> None:
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self.socket_path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def _decode_error(status: int, body: bytes) -> ApiError:
    code = message = ""
    try:
        payload = json.loads(body.decode("utf-8", "replace"))
        if isinstance(payload, dict):
            code = str(payload.get("code") or "")
            message = str(payload.get("message") or "")
    except ValueError:
        message = body.decode("utf-8", "replace").strip()
    return ApiError(status, code, message)


class DaemonClient:
    """Client for the `/v1/*` endpoints. Each call uses a new connection."""

    def __init__(self, socket_path: str | None = None, timeout: float = 5.0) -> None:
        self.socket_path = socket_path or default_socket_path()
        self.timeout = timeout

    def connection(self, timeout: float | None = None) -> UnixHTTPConnection:
        return UnixHTTPConnection(self.socket_path, self.timeout if timeout is None else timeout)

    def request(self, method: str, path: str, body: Any = None, timeout: float | None = None) -> Any:
        """Send one request. Return the decoded JSON body."""
        conn = self.connection(timeout)
        headers = {"Accept": "application/json", "Connection": "close"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=data, headers=headers)
            response = conn.getresponse()
            raw = response.read()
        except (OSError, http.client.HTTPException) as exc:
            raise classify_failure(exc) from exc
        finally:
            conn.close()
        if not 200 <= response.status < 300:
            raise _decode_error(response.status, raw)
        if not raw.strip():
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            raise DaemonError(f"invalid JSON from the daemon: {exc}") from exc

    def health(self, timeout: float | None = None) -> dict:
        payload = self.request("GET", "/v1/health", timeout=timeout)
        return payload if isinstance(payload, dict) else {}

    def status(self, timeout: float | None = None) -> Status:
        return Status.from_json(self.request("GET", "/v1/status", timeout=timeout))

    def connect(self, payload: dict, timeout: float | None = None) -> dict:
        result = self.request("POST", "/v1/connect", body=payload, timeout=timeout)
        return result if isinstance(result, dict) else {}

    def submit_auth(self, payload: dict, timeout: float | None = None) -> None:
        self.request("POST", "/v1/auth", body=payload, timeout=timeout)

    def disconnect(self, timeout: float | None = None) -> Status:
        return Status.from_json(self.request("POST", "/v1/disconnect", timeout=timeout))


class EventStream:
    """Background reader for GET /v1/events in NDJSON format.

    The reader thread calls `on_status` for each snapshot. It calls
    `on_offline` one time for each connection loss, then connects again.
    The callbacks run on the reader thread.
    """

    def __init__(
        self,
        client: DaemonClient,
        on_status: Callable[[Status], None],
        on_offline: Callable[[DaemonOffline], None],
        stats_interval: str = "2s",
        connect_timeout: float = 3.0,
        backoff_initial: float = 1.0,
        backoff_max: float = 5.0,
    ) -> None:
        self._client = client
        self._on_status = on_status
        self._on_offline = on_offline
        self._path = f"/v1/events?format=ndjson&stats_interval={stats_interval}"
        self._connect_timeout = connect_timeout
        self._backoff_initial = backoff_initial
        self._backoff_max = backoff_max
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._received = False

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="awsvpn-events", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 1.5) -> bool:
        """Stop the reader. Return True when the thread is stopped."""
        self._stop.set()
        with self._lock:
            sock = self._sock
        if sock is not None:
            # Shutdown stops a blocked recv in the reader thread.
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        thread = self._thread
        if thread is None or thread is threading.current_thread():
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def _run(self) -> None:
        delay = self._backoff_initial
        while not self._stop.is_set():
            self._received = False
            try:
                self._read_stream()
                failure = DaemonOffline(CLOSED, "the daemon closed the event stream")
            except (OSError, http.client.HTTPException, DaemonError, ValueError) as exc:
                failure = classify_failure(exc)
            if self._stop.is_set():
                break
            if self._received:
                # The connection was good. Start the backoff again.
                delay = self._backoff_initial
            self._on_offline(failure)
            if self._stop.wait(delay):
                break
            delay = min(delay * 2, self._backoff_max)

    def _read_stream(self) -> None:
        """Read one stream connection until it ends."""
        conn = self._client.connection(self._connect_timeout)
        try:
            conn.connect()
            with self._lock:
                self._sock = conn.sock
            if self._stop.is_set():
                return
            conn.request("GET", self._path, headers={"Accept": "application/x-ndjson"})
            response = conn.getresponse()
            if response.status != 200:
                raise _decode_error(response.status, response.read())
            # The stream is idle while the state does not change.
            conn.sock.settimeout(None)
            while not self._stop.is_set():
                line = response.readline()
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                except ValueError:
                    continue
                if isinstance(payload, dict):
                    self._received = True
                    self._on_status(Status.from_json(payload))
        finally:
            with self._lock:
                self._sock = None
            conn.close()
