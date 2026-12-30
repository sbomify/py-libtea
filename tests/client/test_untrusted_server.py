"""libtea against a real (loopback) server that misbehaves, for what a mocked transport cannot show."""

import gzip
import http.server
import json
import signal
import socket
import threading
from unittest.mock import patch

import pytest

from libtea._http import TeaHttpClient
from libtea.discovery import fetch_well_known
from libtea.exceptions import TeaConnectionError, TeaDiscoveryError, TeaRequestError, TeaServerError

ENDLESS = 64 * 1024 * 1024  # stands in for a body without end
READ_AHEAD = 16 * 1024 * 1024  # more than the socket buffers hold of a body nobody reads


class Server(http.server.ThreadingHTTPServer):
    """Answers each path with ``routes[path]``, ``(status, headers, body)``; a body of ``None`` is endless."""

    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.routes: dict[str, tuple[int, dict[str, str], bytes | None]] = {}
        self.requests: list[tuple[str, str]] = []
        self.sent = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}"


class Handler(http.server.BaseHTTPRequestHandler):
    server: Server

    def do_GET(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        path = self.path.partition("?")[0]
        self.server.requests.append((path, self.headers.get("Host", "")))
        status, headers, body = self.server.routes[path]
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        if body is not None and "Content-Length" not in headers:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body is not None:
            self.wfile.write(body)
            return
        try:
            for _ in range(0, ENDLESS, 65536):
                self.wfile.write(b" " * 65536)
                self.server.sent += 65536
        except OSError:  # the client hung up
            pass

    do_POST = do_GET

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def server():
    """The server, which every host name resolves to."""

    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port or 0))]

    # The CLI entry point, run by other tests, leaves SIGPIPE fatal; here a client hanging up is expected.
    before = signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    httpd = Server()
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    with patch("socket.getaddrinfo", side_effect=resolve):
        yield httpd
    httpd.shutdown()
    httpd.server_close()
    signal.signal(signal.SIGPIPE, before)


class TestRedirectBodyIsNotRead:
    """A redirect carries nothing libtea needs, so its body must not get around the size limits."""

    @pytest.fixture(autouse=True)
    def _redirect(self, server):
        for path in ("/thing", "/token", "/file", "/.well-known/tea"):
            server.routes[path] = (302, {"Location": "/elsewhere"}, None)

    def test_api_request(self, server):
        with TeaHttpClient(server.url) as client, pytest.raises(TeaRequestError, match="Unexpected redirect"):
            client.get_json("/thing")
        assert server.sent < READ_AHEAD

    def test_token_request(self, server):
        # An API key is refused over plain HTTP, so it is set behind the constructor's back.
        with TeaHttpClient(server.url) as client:
            client._api_key = ("id", "secret")
            with pytest.raises(TeaRequestError, match="Unexpected redirect"):
                client.get_json("/thing")
        assert server.requests == [("/token", f"127.0.0.1:{server.server_port}")]
        assert server.sent < READ_AHEAD

    def test_download(self, server, tmp_path):
        server.routes["/elsewhere"] = (200, {}, b"content")
        with TeaHttpClient(server.url) as client:
            client.download_with_hashes(
                f"{server.url}/file", tmp_path / "f", max_download_bytes=100, allow_private_ips=True
            )
        assert (tmp_path / "f").read_bytes() == b"content"
        assert server.sent < READ_AHEAD

    def test_discovery(self, server):
        with pytest.raises(TeaDiscoveryError):
            fetch_well_known("tea.example.com", scheme="http", port=server.server_port)
        assert server.sent < READ_AHEAD


def test_body_of_a_retried_error_is_not_read(server):
    server.routes["/thing"] = (503, {}, None)
    with TeaHttpClient(server.url, max_retries=1, backoff_factor=0) as client, pytest.raises(TeaServerError):
        client.get_json("/thing")
    assert len(server.requests) == 2  # the retry still happens
    assert server.sent < READ_AHEAD


class TestDiscoveryDocument:
    def _fetch(self, server):
        return fetch_well_known("tea.example.com", scheme="http", port=server.server_port)

    def test_endless_document_is_refused(self, server):
        server.routes["/.well-known/tea"] = (200, {}, None)
        with pytest.raises(TeaDiscoveryError, match="exceeds limit"):
            self._fetch(server)
        assert server.sent < READ_AHEAD

    def test_limit_counts_decompressed_bytes(self, server):
        bomb = gzip.compress(b" " * ENDLESS)
        server.routes["/.well-known/tea"] = (200, {"Content-Encoding": "gzip"}, bomb)
        with pytest.raises(TeaDiscoveryError, match="exceeds limit"):
            self._fetch(server)

    def test_document_cut_short_is_a_discovery_error(self, server):
        server.routes["/.well-known/tea"] = (200, {"Content-Length": "1000"}, b'{"schemaVersion": 1')
        with pytest.raises(TeaDiscoveryError):
            self._fetch(server)

    def test_document_with_many_endpoints_is_read(self, server):
        endpoints = [{"url": f"https://tea{i}.example.com/tea", "versions": ["1.0.0"]} for i in range(1000)]
        server.routes["/.well-known/tea"] = (
            200,
            {},
            json.dumps({"schemaVersion": 1, "endpoints": endpoints}).encode(),
        )
        assert len(self._fetch(server).endpoints) == 1000


def test_api_answer_cut_short_is_a_connection_error(server):
    server.routes["/thing"] = (200, {"Content-Length": "1000"}, b'{"uuid": ')
    with TeaHttpClient(server.url) as client, pytest.raises(TeaConnectionError):
        client.get_json("/thing")
