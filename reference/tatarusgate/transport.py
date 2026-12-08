"""Bounded loopback TLS listener and authenticated MCP request entry."""
import collections
import io
import selectors
import ssl
import threading
import time
from contextlib import contextmanager
from http.server import HTTPServer
from socketserver import ThreadingMixIn

from opentelemetry.trace import SpanKind

from .identity import authenticate
from .protocol import Refusal, check_request_headers

TIMEOUT_RESPONSE = (
    b"HTTP/1.1 408 Request Timeout\r\n"
    b"Content-Type: application/json\r\n"
    b"Cache-Control: no-store\r\n"
    b"Content-Length: 27\r\n"
    b"Connection: close\r\n\r\n"
    b'{"error":"request_timeout"}'
)


@contextmanager
def traced_request(tracing, path, headers, peer, issuer, *, leaf=False):
    """Verify the peer before accepting a remote parent. Include verification in span timing."""
    started = time.time_ns()
    try:
        if path != "/mcp/catalog":
            raise Refusal(404, "unknown_route")
        check_request_headers(headers)
        identity = authenticate(headers.get("Authorization", ""), peer, issuer, leaf=leaf)
    except Refusal as denied:
        with tracing.http_span(SpanKind.SERVER, start_time=started) as span:
            yield span, denied
        return
    with tracing.http_span(SpanKind.SERVER, headers, start_time=started) as span:
        yield span, identity


def _tls_call_until(conn, selector, op, deadline, *, on_timeout=None):
    while True:
        try:
            return op()
        except ssl.SSLWantReadError:
            want = selectors.EVENT_READ
        except ssl.SSLWantWriteError:
            want = selectors.EVENT_WRITE
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if on_timeout is not None:
                on_timeout()
            raise TimeoutError("TLS connection deadline exceeded")
        selector.register(conn, want)
        try:
            ready = selector.select(remaining)
        finally:
            selector.unregister(conn)
        if not ready:
            if on_timeout is not None:
                on_timeout()
            raise TimeoutError("TLS connection deadline exceeded")


class _DeadlineReader(io.RawIOBase):
    def __init__(self, connection):
        self._connection = connection

    def readable(self):
        return True

    def readinto(self, buffer):
        if not buffer:
            return 0
        if time.monotonic() >= self._connection.read_deadline:
            self._connection.mark_read_timeout()
            raise TimeoutError("TLS request deadline exceeded")
        return _tls_call_until(
            self._connection.raw,
            self._connection.selector,
            lambda: self._connection.raw.recv_into(buffer),
            self._connection.read_deadline,
            on_timeout=self._connection.mark_read_timeout,
        )


class _DeadlineConnection:
    """Wrap a non-blocking SSLSocket with monotonic read and write deadlines."""

    def __init__(self, raw, selector, read_deadline, write_timeout):
        self.raw = raw
        self.selector = selector
        self.read_deadline = read_deadline
        self.write_timeout = write_timeout
        self.timed_out = False
        self.bytes_sent = 0

    def mark_read_timeout(self):
        self.timed_out = True

    def fileno(self):
        return self.raw.fileno()

    def getpeercert(self, binary_form=False):
        return self.raw.getpeercert(binary_form=binary_form)

    def makefile(self, mode="rb", buffering=-1):
        if "r" not in mode:
            raise ValueError(f"unsupported mode: {mode}")
        raw_reader = _DeadlineReader(self)
        buffer_size = io.DEFAULT_BUFFER_SIZE if buffering is None or buffering < 0 else buffering
        if buffer_size == 0:
            return raw_reader
        return io.BufferedReader(raw_reader, buffer_size)

    def sendall(self, data):
        write_deadline = time.monotonic() + self.write_timeout
        with memoryview(data) as view:
            sent = 0
            total = view.nbytes
            while sent < total:
                if time.monotonic() >= write_deadline:
                    raise TimeoutError("TLS write deadline exceeded")
                chunk = _tls_call_until(
                    self.raw,
                    self.selector,
                    lambda: self.raw.send(view[sent:]),
                    write_deadline,
                )
                if chunk <= 0:
                    raise OSError("TLS socket closed during write")
                sent += chunk
                self.bytes_sent += chunk


class TLSServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    handshake_timeout = 1.5
    request_timeout = 3.0
    write_timeout = 1.0
    close_timeout = 0.5
    _MAX_PER_IP = 8
    _MAX_PENDING = 64

    def __init__(self, state, port, handler):
        self.slots = threading.BoundedSemaphore(16)
        self._ip_counts: dict[str, int] = collections.defaultdict(int)
        self._ip_lock = threading.Lock()
        self._pending = 0
        self._pending_lock = threading.Lock()
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_3
        self.tls.verify_mode = ssl.CERT_REQUIRED
        self.tls.load_verify_locations(str(state / "ca.pem"))
        self.tls.load_cert_chain(str(state / "server.pem"), str(state / "server.key"))
        super().__init__(("127.0.0.1", port), handler)

    def process_request(self, request, addr):
        ip = addr[0]
        with self._pending_lock:
            if self._pending >= self._MAX_PENDING:
                self.shutdown_request(request)
                return
            self._pending += 1
        try:
            with self._ip_lock:
                if self._ip_counts[ip] >= self._MAX_PER_IP:
                    self.shutdown_request(request)
                    return
                self._ip_counts[ip] += 1
            if not self.slots.acquire(blocking=False):
                with self._ip_lock:
                    self._ip_counts[ip] -= 1
                    if self._ip_counts[ip] <= 0:
                        del self._ip_counts[ip]
                self.shutdown_request(request)
                return
            super().process_request(request, addr)
        finally:
            with self._pending_lock:
                self._pending -= 1

    def process_request_thread(self, request, addr):
        ip = addr[0]
        started = time.monotonic()
        handshake_deadline = started + self.handshake_timeout
        request_deadline = started + self.request_timeout
        try:
            request.settimeout(0.0)
            with (
                selectors.DefaultSelector() as selector,
                self.tls.wrap_socket(
                    request, server_side=True, do_handshake_on_connect=False
                ) as conn,
            ):
                conn.settimeout(0.0)
                _tls_call_until(conn, selector, conn.do_handshake, handshake_deadline)
                timed = _DeadlineConnection(conn, selector, request_deadline, self.write_timeout)
                self.finish_request(timed, addr)
                if timed.timed_out and timed.bytes_sent == 0:
                    timed.sendall(TIMEOUT_RESPONSE)
                # Send close_notify before closing TCP. A denied caller may still
                # have body bytes in flight when it receives the HTTP response.
                close_deadline = time.monotonic() + self.close_timeout
                unwrapped = _tls_call_until(conn, selector, conn.unwrap, close_deadline)
                unwrapped.close()
        except (ssl.SSLError, OSError):
            pass
        finally:
            self.shutdown_request(request)
            self.slots.release()
            with self._ip_lock:
                self._ip_counts[ip] -= 1
                if self._ip_counts[ip] <= 0:
                    del self._ip_counts[ip]
