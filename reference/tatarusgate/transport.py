"""Bounded loopback TLS listener shared by the two reference processes."""
import ssl
import threading
from http.server import HTTPServer
from socketserver import ThreadingMixIn


class TLSServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True

    def __init__(self, state, port, handler):
        self.slots = threading.BoundedSemaphore(16)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_3
        self.tls.verify_mode = ssl.CERT_REQUIRED
        self.tls.load_verify_locations(str(state / "ca.pem"))
        self.tls.load_cert_chain(str(state / "server.pem"), str(state / "server.key"))
        super().__init__(("127.0.0.1", port), handler)

    def process_request(self, request, addr):
        if self.slots.acquire(blocking=False):
            super().process_request(request, addr)
        else:
            self.shutdown_request(request)

    def process_request_thread(self, request, addr):
        try:
            request.settimeout(3)
            with self.tls.wrap_socket(request, server_side=True) as conn:
                self.finish_request(conn, addr)
                # Send close_notify before closing TCP. A denied caller may still
                # have body bytes in flight when it receives the HTTP response.
                conn.settimeout(0.5)
                conn.unwrap().close()
        except (ssl.SSLError, OSError):
            pass
        finally:
            self.shutdown_request(request)
            self.slots.release()
