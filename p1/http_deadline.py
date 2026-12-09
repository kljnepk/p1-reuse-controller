"""Bounded HTTP readers and loopback servers for the optional E1 variant."""
import select
import socketserver
import time
from http.server import HTTPServer, ThreadingHTTPServer
from threading import BoundedSemaphore


class RequestReadError(Exception):
    def __init__(self, code, message):
        self.code = code
        self.message = message
        super().__init__(message)


class DeadlineReader:
    def __init__(self, connection, timeout, idle_timeout, max_bytes):
        self.connection = connection
        self.timeout = timeout
        self.idle_timeout = idle_timeout
        self.max_bytes = max_bytes
        self.deadline = 0.0
        self.used = 0
        self.failed = None

    def start_request(self):
        self.deadline = time.monotonic() + self.idle_timeout
        self.used = 0
        self.failed = None

    def _read_exactly(self, count):
        if count < 0:
            raise ValueError("negative read size")
        if count == 0:
            return b""
        result = bytearray()
        while len(result) < count:
            if self.used >= self.max_bytes:
                self.failed = "size"
                raise RequestReadError(413, "request exceeds byte limit")
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                self.failed = "timeout"
                raise RequestReadError(408, "request deadline exceeded")
            ready, _, _ = select.select([self.connection], [], [], remaining)
            if not ready:
                self.failed = "timeout"
                raise RequestReadError(408, "request deadline exceeded")
            amount = min(count - len(result), self.max_bytes - self.used, 65536)
            try:
                chunk = self.connection.recv(amount)
            except OSError as exc:
                self.failed = "socket"
                raise RequestReadError(400, "request read failed") from exc
            if not chunk:
                self.failed = "eof"
                raise RequestReadError(400, "incomplete request body")
            if self.used == 0:
                self.deadline = time.monotonic() + self.timeout
            result.extend(chunk)
            self.used += len(chunk)
        return bytes(result)

    def read(self, count=-1):
        if count is None or count < 0:
            raise ValueError("unbounded reads are not supported")
        return self._read_exactly(count)

    def readline(self, limit=-1):
        if limit is None or limit < 0:
            limit = self.max_bytes
        if limit == 0:
            return b""
        result = bytearray()
        while len(result) < limit:
            part = self._read_exactly(1)
            result.extend(part)
            if part == b"\n":
                break
        return bytes(result)

    def close(self):
        pass


class DeadlineRequestMixin:
    rbufsize = 0

    def setup(self):
        super().setup()
        self.rfile.close()
        self.rfile = DeadlineReader(
            self.connection,
            self.server.request_timeout,
            self.server.idle_timeout,
            self.server.max_request_bytes,
        )

    def _header_error(self):
        if self.command != "POST":
            return None
        values = self.headers.get_all("Content-Length", []) if self.headers else []
        transfer_encoding = self.headers.get_all("Transfer-Encoding", []) if self.headers else []
        if len(values) != 1:
            return 400, "exactly one Content-Length is required"
        if transfer_encoding:
            return 400, "Transfer-Encoding is not supported"
        raw = values[0].strip()
        if not raw or not raw.isascii() or not raw.isdigit():
            return 400, "invalid Content-Length"
        if len(raw) > len(str(self.server.max_request_bytes)):
            return 413, "request exceeds byte limit"
        length = int(raw, 10)
        if length <= 0:
            return 400, "empty request body"
        if self.rfile.used + length > self.server.max_request_bytes:
            return 413, "request exceeds byte limit"
        return None

    def _reject_bad_headers(self):
        error = self._header_error()
        if error is None:
            return False
        self.close_connection = True
        self.send_error(error[0], error[1])
        return True

    def handle_expect_100(self):
        if self._reject_bad_headers():
            return False
        return super().handle_expect_100()

    def parse_request(self):
        if not super().parse_request():
            return False
        return not self._reject_bad_headers()

    def handle_one_request(self):
        self.rfile.start_request()
        try:
            result = super().handle_one_request()
        except RequestReadError as exc:
            self.close_connection = True
            if self.rfile.used:
                try:
                    self.send_error(exc.code, exc.message)
                except OSError:
                    pass
            return
        if self.rfile.failed is not None:
            self.close_connection = True
        return result


class NumericLoopbackBindMixin:
    def server_bind(self):
        # HTTPServer.server_bind calls socket.getfqdn(host). Bind through
        # TCPServer directly to retain numeric loopback without reverse DNS.
        socketserver.TCPServer.server_bind(self)
        if self.server_address[0] != "127.0.0.1":
            raise ValueError("E1 server must bind numeric IPv4 loopback")
        self.server_name, self.server_port = self.server_address[:2]


class HardenedHTTPServer(NumericLoopbackBindMixin, HTTPServer):
    def __init__(
        self,
        server_address,
        request_handler_class,
        bind_and_activate=True,
        request_timeout=1.25,
        idle_timeout=2.0,
        max_request_bytes=2_100_000,
    ):
        if server_address[0] != "127.0.0.1":
            raise ValueError("E1 worker server must bind numeric loopback")
        if request_timeout <= 0 or idle_timeout <= 0 or max_request_bytes <= 0:
            raise ValueError("invalid E1 limits")
        self.request_timeout = request_timeout
        self.idle_timeout = idle_timeout
        self.max_request_bytes = max_request_bytes
        wrapped = type(
            "E1Deadline" + request_handler_class.__name__,
            (DeadlineRequestMixin, request_handler_class),
            {},
        )
        super().__init__(server_address, wrapped, bind_and_activate)


class BoundedThreadingHTTPServer(NumericLoopbackBindMixin, ThreadingHTTPServer):
    """For demo stages only; transform callbacks are already serialized by their Lock."""

    def __init__(
        self,
        server_address,
        request_handler_class,
        bind_and_activate=True,
        request_timeout=1.25,
        idle_timeout=2.0,
        max_request_bytes=131072,
        max_workers=16,
    ):
        if server_address[0] != "127.0.0.1":
            raise ValueError("E1 demo server must bind numeric loopback")
        if request_timeout <= 0 or idle_timeout <= 0 or max_request_bytes <= 0 or max_workers < 1:
            raise ValueError("invalid E1 limits")
        self.request_timeout = request_timeout
        self.idle_timeout = idle_timeout
        self.max_request_bytes = max_request_bytes
        self.max_workers = max_workers
        self._worker_slots = BoundedSemaphore(max_workers)
        wrapped = type(
            "E1Deadline" + request_handler_class.__name__,
            (DeadlineRequestMixin, request_handler_class),
            {},
        )
        super().__init__(server_address, wrapped, bind_and_activate)

    def process_request(self, request, client_address):
        if not self._worker_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._worker_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_slots.release()
