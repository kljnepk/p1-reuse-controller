import socket
import threading
import unittest
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler

from p1.http_deadline import BoundedThreadingHTTPServer, HardenedHTTPServer


class _Counter:
    calls = 0


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        _Counter.calls += 1
        length = int(self.headers["Content-Length"])
        self.rfile.read(length)
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class HttpDeadlineTests(unittest.TestCase):
    def request(self, raw, max_request_bytes=256):
        _Counter.calls = 0
        server = HardenedHTTPServer(
            ("127.0.0.1", 0), _Handler, request_timeout=0.25,
            idle_timeout=0.25, max_request_bytes=max_request_bytes
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with socket.create_connection(server.server_address, timeout=1) as conn:
                conn.settimeout(1)
                conn.sendall(raw)
                response = bytearray()
                while True:
                    try:
                        chunk = conn.recv(4096)
                    except ConnectionResetError:
                        break
                    if not chunk:
                        break
                    response.extend(chunk)
            return bytes(response).split(b"\r\n", 1)[0], _Counter.calls
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=1)

    def test_bad_headers_are_rejected_before_handler_dispatch(self):
        prefix = b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
        cases = [
            (prefix + b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}", 400),
            (prefix + b"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}", 400),
            (prefix + b"Content-Length: nope\r\n\r\n", 400),
            (prefix + b"Content-Length: 0\r\n\r\n", 400),
            (prefix + b"Content-Length: 1000\r\n\r\n", 413),
        ]
        for raw, status in cases:
            with self.subTest(status=status):
                line, calls = self.request(raw, max_request_bytes=256)
                self.assertIn(b" " + str(status).encode() + b" ", line)
                self.assertEqual(calls, 0)

    def test_expect_continue_is_validated_before_100_response(self):
        raw = (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
               b"Expect: 100-continue\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n")
        line, calls = self.request(raw)
        self.assertIn(b" 400 ", line)
        self.assertNotIn(b"100 Continue", line)
        self.assertEqual(calls, 0)

    def test_valid_request_reaches_handler(self):
        raw = (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n"
               b"Content-Length: 2\r\n\r\n{}")
        line, calls = self.request(raw)
        self.assertIn(b" 200 ", line)
        self.assertEqual(calls, 1)

    def test_loopback_servers_do_not_use_reverse_dns(self):
        with patch("socket.getfqdn", side_effect=AssertionError("reverse DNS called")):
            servers = [
                HardenedHTTPServer(("127.0.0.1", 0), _Handler),
                BoundedThreadingHTTPServer(("127.0.0.1", 0), _Handler),
            ]
            try:
                for server in servers:
                    self.assertEqual(server.server_address[0], "127.0.0.1")
                    self.assertEqual(server.server_name, "127.0.0.1")
            finally:
                for server in servers:
                    server.server_close()


if __name__ == "__main__":
    unittest.main()
