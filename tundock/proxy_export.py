"""Loopback asyncio TCP listener for a VPN Dock process launched in a private namespace."""

import asyncio
import ipaddress
from pathlib import Path
import socket
import tempfile
import threading

MAX_CONNECTIONS = 512
WRITE_HIGH = 262144
WRITE_LOW = 65536
HANDSHAKE_TIMEOUT = 4.0
MAX_HANDSHAKE_BUF = 1024
_UDP_REJECT = b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00"


def _set_nodelay(transport):
    sock = transport.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


def _safe_close(transport):
    if transport is not None and not transport.is_closing():
        transport.close()


class _UpstreamProtocol(asyncio.Protocol):
    """Receive bytes from the private namespace Unix socket and backpressure the host client."""

    def __init__(self, client):
        self.client = client
        self.transport = None
        self.buf = bytearray()
        self.socks_wait = False
        self.eof_seen = False

    def connection_made(self, transport):
        self.transport = transport
        transport.set_write_buffer_limits(high=WRITE_HIGH, low=WRITE_LOW)
        self.client.upstream_connected(self)

    def data_received(self, data):
        if self.socks_wait:
            self.buf.extend(data)
            if len(self.buf) > MAX_HANDSHAKE_BUF:
                self.client._close()
                return
            if len(self.buf) < 2:
                return
            selected = bytes(self.buf[:2])
            del self.buf[:2]
            trailing = bytes(self.buf)
            self.buf.clear()
            self.socks_wait = False
            self.client.on_socks_method_reply(selected, trailing)
            return
        if self.client.transport and not self.client.transport.is_closing():
            self.client.transport.write(data)

    def pause_writing(self):
        if self.client.transport and not self.client.transport.is_closing():
            self.client.transport.pause_reading()

    def resume_writing(self):
        if (self.client.transport and not self.client.transport.is_closing()
                and self.client.state != "socks_method_wait"):
            self.client.transport.resume_reading()

    def eof_received(self):
        if self.socks_wait or self.client.state != "relay":
            self.client._close()
            return False
        self.eof_seen = True
        peer = self.client.transport
        if peer is not None and not peer.is_closing() and peer.can_write_eof():
            peer.write_eof()
        if self.client.eof_seen:
            self.client._close()
            return False
        return True

    def connection_lost(self, exc):
        self.client._close()


class _ClientProtocol(asyncio.Protocol):
    """Relay one host connection after verifying it is HTTP or TCP-only SOCKS5."""

    def __init__(self, loop, export, active_clients):
        self.loop = loop
        self.export = export
        self.active_clients = active_clients
        self.transport = None
        self.upstream = None
        self.state = "init"
        self.buf = bytearray()
        self.eof_seen = False
        self.closed = False
        self._timer = None
        self._connect_task = None

    def connection_made(self, transport):
        if not self.export.ready or len(self.active_clients) >= MAX_CONNECTIONS:
            transport.close()
            return
        self.active_clients.add(self)
        self.transport = transport
        _set_nodelay(transport)
        transport.set_write_buffer_limits(high=WRITE_HIGH, low=WRITE_LOW)
        transport.pause_reading()
        self._timer = self.loop.call_later(HANDSHAKE_TIMEOUT, self._abort_handshake)
        self._connect_task = self.loop.create_task(self._connect_upstream())

    async def _connect_upstream(self):
        try:
            await asyncio.wait_for(
                self.loop.create_unix_connection(
                    lambda: _UpstreamProtocol(self), path=str(self.export.socket_path),
                ),
                timeout=HANDSHAKE_TIMEOUT,
            )
        except Exception:
            self._close()

    def upstream_connected(self, upstream):
        self.upstream = upstream
        if self.closed or not self.transport or self.transport.is_closing():
            _safe_close(upstream.transport)
            return
        self.transport.resume_reading()

    def _cancel_timer(self):
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _abort_handshake(self):
        self._timer = None
        if self.state != "relay":
            self._close()

    def _close(self):
        self.closed = True
        self._cancel_timer()
        self.active_clients.discard(self)
        _safe_close(self.transport)
        if self.upstream is not None:
            _safe_close(self.upstream.transport)

    def force_close(self):
        self.closed = True
        self._cancel_timer()
        self.active_clients.discard(self)
        if self._connect_task is not None and not self._connect_task.done():
            self._connect_task.cancel()
        if self.transport is not None and not self.transport.is_closing():
            self.transport.abort()
        if self.upstream is not None and self.upstream.transport is not None and not self.upstream.transport.is_closing():
            self.upstream.transport.abort()

    def data_received(self, data):
        if self.state == "relay":
            if self.upstream and self.upstream.transport and not self.upstream.transport.is_closing():
                self.upstream.transport.write(data)
            return
        self.buf.extend(data)
        if len(self.buf) > MAX_HANDSHAKE_BUF:
            self._close()
            return
        if self.state == "init":
            if not self.upstream or not self.upstream.transport or self.upstream.transport.is_closing():
                self._close()
                return
            if self.buf[0] != 0x05:
                self._cancel_timer()
                self.state = "relay"
                self.upstream.transport.write(bytes(self.buf))
                self.buf.clear()
                return
            self.state = "socks_greeting"
        if self.state == "socks_greeting":
            if len(self.buf) < 2:
                return
            need = 2 + self.buf[1]
            if len(self.buf) < need:
                return
            greeting = bytes(self.buf[:need])
            del self.buf[:need]
            self.state = "socks_method_wait"
            self.upstream.socks_wait = True
            self.transport.pause_reading()
            self.upstream.transport.write(greeting)
            return
        if self.state == "socks_req":
            self._process_socks_req()

    def on_socks_method_reply(self, selected, trailing):
        if self.closed or not self.transport or self.transport.is_closing():
            return
        self.transport.write(selected)
        if selected != b"\x05\x00":
            self._close()
            return
        if trailing:
            self.transport.write(trailing)
        self.state = "socks_req"
        self.transport.resume_reading()
        if self.buf:
            self._process_socks_req()

    def _process_socks_req(self):
        if len(self.buf) < 4:
            return
        if self.buf[:3] != b"\x05\x01\x00":
            self.transport.write(_UDP_REJECT)
            self._close()
            return
        if not self.upstream or not self.upstream.transport or self.upstream.transport.is_closing():
            self._close()
            return
        self._cancel_timer()
        self.state = "relay"
        self.upstream.transport.write(bytes(self.buf))
        self.buf.clear()
        if self.eof_seen and self.upstream.transport.can_write_eof():
            self.upstream.transport.write_eof()

    def pause_writing(self):
        if self.upstream and self.upstream.transport and not self.upstream.transport.is_closing():
            self.upstream.transport.pause_reading()

    def resume_writing(self):
        if self.upstream and self.upstream.transport and not self.upstream.transport.is_closing():
            self.upstream.transport.resume_reading()

    def eof_received(self):
        self.eof_seen = True
        if self.state != "relay":
            if self.state == "socks_method_wait":
                return True
            self._close()
            return False
        peer = self.upstream.transport if self.upstream else None
        if peer is not None and not peer.is_closing() and peer.can_write_eof():
            peer.write_eof()
        if self.upstream is not None and self.upstream.eof_seen:
            self._close()
            return False
        return True

    def connection_lost(self, exc):
        self._cancel_timer()
        self.active_clients.discard(self)
        if self._connect_task is not None and not self._connect_task.done():
            self._connect_task.cancel()
        self.closed = True
        if self.upstream is not None:
            _safe_close(self.upstream.transport)


class ProxyExport:
    """Own the host loopback end of a VPN Dock session."""

    def __init__(self, port=1089):
        self.port = port
        self.closed = threading.Event()
        self.socket_path = None
        self.directory = None
        self.thread = None
        self._loop = None
        self._stop_event = None

    @property
    def address(self):
        return f"socks5://127.0.0.1:{self.port}"

    @property
    def ready(self):
        return (not self.closed.is_set() and self.socket_path is not None
                and self.socket_path.is_socket() and self.socket_path.with_suffix(".ready").is_file())

    @property
    def environment(self):
        if self.socket_path is None or self.closed.is_set():
            raise RuntimeError("The VPN Dock export is not running.")
        return {"VPNDOCK_EXPORT_SOCKET": str(self.socket_path), "VPNDOCK_EXPORT_PORT": str(self.port)}

    def feeds(self, proxy):
        if proxy.port != self.port:
            return False
        try:
            address = ipaddress.ip_address(proxy.host)
            return address.is_loopback or address.is_unspecified or bool(
                isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped
                and address.ipv4_mapped.is_loopback
            )
        except ValueError:
            # Reject aliases on the same port as well: an alias could resolve to loopback.
            return True

    def __enter__(self):
        self.directory = tempfile.TemporaryDirectory(prefix="tundock-vpndock-", dir="/tmp")
        self.socket_path = Path(self.directory.name) / "proxy.sock"
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", self.port))
            sock.listen(MAX_CONNECTIONS)
            self.port = sock.getsockname()[1]
            sock.setblocking(False)
        except OSError as error:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            self.directory.cleanup()
            raise RuntimeError(f"Cannot open VPN Dock output on 127.0.0.1:{self.port}: {error.strerror}.") from error

        started = threading.Event()
        startup_error = []

        async def serve():
            loop = asyncio.get_running_loop()
            stop_event = asyncio.Event()
            active_clients = set()
            server = await loop.create_server(
                lambda: _ClientProtocol(loop, self, active_clients),
                sock=sock,
            )
            self._loop = loop
            self._stop_event = stop_event
            started.set()
            try:
                await stop_event.wait()
            finally:
                server.close()
                for client in list(active_clients):
                    client.force_close()
                await server.wait_closed()

        def run():
            try:
                asyncio.run(serve())
            except BaseException as exc:
                startup_error.append(exc)
                try:
                    sock.close()
                except OSError:
                    pass
                started.set()

        self.thread = threading.Thread(target=run, name="tundock-proxy-export", daemon=True)
        self.thread.start()
        started.wait()
        if startup_error:
            self.thread.join(timeout=2)
            self.directory.cleanup()
            raise startup_error[0]
        return self

    def __exit__(self, *_):
        self.closed.set()
        if self._loop is not None and self._stop_event is not None:
            try:
                self._loop.call_soon_threadsafe(self._stop_event.set)
            except RuntimeError:
                pass
        if self.thread is not None:
            self.thread.join(timeout=5)
        if self.directory is not None:
            self.directory.cleanup()
