from concurrent.futures import ThreadPoolExecutor
import os
import socket
import threading
from unittest import TestCase

from tundock.core import Options, Proxy, ProxyExport, Tunnel, TunnelError


def _read_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError("Connection closed early.")
        data.extend(chunk)
    return bytes(data)


class ProxyExportTests(TestCase):
    def test_stage_a_rejects_local_export_before_network_startup(self):
        export = ProxyExport(port=1089)
        for address in ("socks5://127.0.0.1:1089", "http://localhost:1089", "http://[::1]:1089",
                        "http://[::ffff:127.0.0.1]:1089", "http://alias.example:1089"):
            with self.subTest(address=address):
                proxy = Proxy.parse(address)
                with self.assertRaisesRegex(TunnelError, "Stage A"):
                    Tunnel(proxy, Options(), udp=False, ipv6=False, export=export).start()

    def test_unrelated_upstreams_remain_distinct(self):
        export = ProxyExport(port=1089)
        self.assertFalse(export.feeds(Proxy.parse("127.0.0.1:8083")))
        self.assertFalse(export.feeds(Proxy.parse("socks5://192.0.2.1:1089")))
        self.assertFalse(export.ready)

    def _run_with_mock_upstream(self, body, *, hold_count=1):
        with ProxyExport(port=0) as export:
            upstream_requests = []
            release_hold = threading.Event()
            hold_lock = threading.Lock()
            held = 0
            stop_srv = threading.Event()
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(export.socket_path))
            srv.listen(256)
            export.socket_path.with_suffix(".ready").write_text("ready\n")

            def handle(conn):
                nonlocal held
                try:
                    head = conn.recv(4096)
                    if not head:
                        return
                    if head.startswith(b"\x05"):
                        upstream_requests.append(head)
                        conn.sendall(b"\x05\x00")
                        req = conn.recv(64)
                        if not req:
                            return
                        upstream_requests.append(req)
                        conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                        mode = _read_exact(conn, 4)
                        if mode == b"DUPL":
                            total_up = 8 * 1024 * 1024

                            def send_down():
                                try:
                                    chunk = b"R" * 32768
                                    for _ in range(total_up // len(chunk)):
                                        conn.sendall(chunk)
                                    conn.shutdown(socket.SHUT_WR)
                                except OSError:
                                    pass

                            sender = threading.Thread(target=send_down, daemon=True)
                            sender.start()
                            received = 0
                            while chunk := conn.recv(65536):
                                received += len(chunk)
                            sender.join(timeout=10)
                            self.assertEqual(received, total_up)
                        elif mode == b"HOLD":
                            with hold_lock:
                                held += 1
                                if held >= hold_count:
                                    release_hold.set()
                            release_hold.wait(timeout=8)
                            conn.sendall(b"OK")
                    elif head.startswith(b"CONNECT "):
                        upstream_requests.append(head)
                        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                finally:
                    conn.close()

            def accept_loop():
                srv.settimeout(0.2)
                while not stop_srv.is_set():
                    try:
                        client, _ = srv.accept()
                        threading.Thread(target=handle, args=(client,), daemon=True).start()
                    except socket.timeout:
                        continue
                    except OSError:
                        break

            acceptor = threading.Thread(target=accept_loop, daemon=True)
            acceptor.start()
            try:
                body(export, upstream_requests)
            finally:
                stop_srv.set()
                srv.close()
                acceptor.join(timeout=2)

    def test_full_duplex_transfer_and_high_concurrency(self):
        def check(export, _requests):
            self.assertTrue(export.ready)
            total = 8 * 1024 * 1024
            with socket.create_connection(("127.0.0.1", export.port), timeout=10) as client:
                client.sendall(b"\x05\x01\x00")
                self.assertEqual(_read_exact(client, 2), b"\x05\x00")
                client.sendall(b"\x05\x01\x00\x01\x01\x01\x01\x01\x00\x50")
                self.assertEqual(_read_exact(client, 10)[:2], b"\x05\x00")
                client.sendall(b"DUPL")
                client.sendall(b"W" * total)
                client.shutdown(socket.SHUT_WR)
                received = 0
                while chunk := client.recv(65536):
                    received += len(chunk)
                self.assertEqual(received, total)

            def open_held(_):
                with socket.create_connection(("127.0.0.1", export.port), timeout=8) as sock:
                    sock.sendall(b"\x05\x01\x00")
                    if _read_exact(sock, 2) != b"\x05\x00":
                        return False
                    sock.sendall(b"\x05\x01\x00\x01\x01\x01\x01\x01\x00\x50")
                    if _read_exact(sock, 10)[:2] != b"\x05\x00":
                        return False
                    sock.sendall(b"HOLD")
                    return _read_exact(sock, 2) == b"OK"

            with ThreadPoolExecutor(max_workers=80) as pool:
                results = list(pool.map(open_held, range(80)))
            self.assertEqual(sum(results), 80)

        self._run_with_mock_upstream(check, hold_count=80)

    def test_udp_associate_rejected_and_http_passthrough_preserved(self):
        def check(export, upstream_requests):
            with socket.create_connection(("127.0.0.1", export.port), timeout=5) as sock:
                sock.sendall(b"\x05\x01\x00")
                self.assertEqual(_read_exact(sock, 2), b"\x05\x00")
                sock.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
                self.assertEqual(_read_exact(sock, 10), b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                self.assertEqual(sock.recv(16), b"")
            self.assertEqual(upstream_requests, [b"\x05\x01\x00"])

            upstream_requests.clear()
            with socket.create_connection(("127.0.0.1", export.port), timeout=5) as http_sock:
                req = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
                http_sock.sendall(req)
                self.assertEqual(
                    _read_exact(http_sock, len(b"HTTP/1.1 200 Connection Established\r\n\r\n")),
                    b"HTTP/1.1 200 Connection Established\r\n\r\n",
                )
            self.assertEqual(upstream_requests, [req])

        self._run_with_mock_upstream(check)
