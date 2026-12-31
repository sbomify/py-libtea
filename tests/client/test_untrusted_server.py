"""libtea against a real (loopback) server that misbehaves, for what a mocked transport cannot show."""

import gzip
import http.server
import json
import signal
import socket
import threading
from unittest.mock import patch

import pytest
import responses

from libtea._http import TeaHttpClient, probe_endpoint
from libtea.client import TeaClient
from libtea.discovery import fetch_well_known
from libtea.exceptions import (
    TeaConnectionError,
    TeaDiscoveryError,
    TeaRequestError,
    TeaServerError,
    TeaValidationError,
)
from libtea.models import TeaWellKnown

UUID = "d4d9f54a-abcf-11ee-ac79-1a52914d44b1"
TEI = f"tei://tea.example.com/uuid/{UUID}"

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
    threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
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
        server.routes["/elsewhere"] = (404, {}, b"")
        with pytest.raises(TeaDiscoveryError, match="/elsewhere: HTTP 404"):
            fetch_well_known("tea.example.com", scheme="http", port=server.server_port, allow_private_ips=True)
        assert server.sent < READ_AHEAD


def test_body_of_a_retried_error_is_not_read(server):
    server.routes["/thing"] = (503, {}, None)
    with TeaHttpClient(server.url, max_retries=1, backoff_factor=0) as client, pytest.raises(TeaServerError):
        client.get_json("/thing")
    assert len(server.requests) == 2  # the retry still happens
    assert server.sent < READ_AHEAD


class TestDiscoveryDocument:
    def _fetch(self, server):
        return fetch_well_known("tea.example.com", scheme="http", port=server.server_port, allow_private_ips=True)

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


PUBLIC = "93.184.216.34"


@pytest.fixture
def dns():
    """What each host name resolves to: one list of addresses per lookup, the last one repeated."""
    answers: dict[str, list[list[str]]] = {}

    def resolve(host, port, *args, **kwargs):
        if host[0].isdigit() or ":" in host:
            addresses = [host]
        elif len(answers[host]) > 1:
            addresses = answers[host].pop(0)
        else:
            addresses = answers[host][0]
        family = {True: socket.AF_INET6, False: socket.AF_INET}
        return [(family[":" in ip], socket.SOCK_STREAM, 6, "", (ip, port or 0)) for ip in addresses]

    with patch("socket.getaddrinfo", side_effect=resolve):
        yield answers


def well_known(*urls: str) -> tuple[int, dict[str, str], bytes]:
    endpoints = [{"url": url, "versions": ["1.0.0"], "priority": round(1 - i / 10, 1)} for i, url in enumerate(urls)]
    return 200, {}, json.dumps({"schemaVersion": 1, "endpoints": endpoints}).encode()


class TestAddressIsCheckedWhenConnecting:
    """A name that passes the check and then resolves to an internal address must not be connected to."""

    REBIND = [[PUBLIC], ["127.0.0.1"]]

    def test_download(self, server, dns, tmp_path):
        dns["cdn.example.com"] = list(self.REBIND)
        server.routes["/file"] = (200, {}, b"internal")
        with TeaClient(server.url) as client, pytest.raises(TeaValidationError, match="resolves to private/internal"):
            client.download_artifact(f"http://cdn.example.com:{server.server_port}/file", tmp_path / "f")
        assert server.requests == []
        assert not (tmp_path / "f").exists()

    def test_download_redirect(self, server, dns, tmp_path):
        """The API base is the user's own and may be private; where it redirects to may not."""
        dns["cdn.example.com"] = list(self.REBIND)
        target = f"http://cdn.example.com:{server.server_port}/file"
        server.routes[f"/artifact/{UUID}/latest/download"] = (302, {"Location": target}, b"")
        with TeaClient(server.url) as client, pytest.raises(TeaValidationError, match="resolves to private/internal"):
            client.download_artifact_content(UUID, tmp_path / "f", media_type="application/json")
        assert [path for path, _ in server.requests] == [f"/artifact/{UUID}/latest/download"]

    def test_discovery(self, server, dns):
        dns["tea.example.com"] = list(self.REBIND)
        with pytest.raises(TeaDiscoveryError, match="resolves to private/internal"):
            fetch_well_known("tea.example.com", scheme="http", port=server.server_port)
        assert server.requests == []

    @pytest.mark.parametrize("connect", [TeaClient.from_well_known, lambda d, **kw: TeaClient.from_tei(TEI, **kw)])
    def test_endpoint(self, server, dns, connect):
        dns["api.example.com"] = list(self.REBIND)
        document = TeaWellKnown.model_validate_json(well_known(f"http://api.example.com:{server.server_port}")[2])
        with (
            patch("libtea.client.fetch_well_known", return_value=document),
            pytest.raises(TeaDiscoveryError, match="resolves to private/internal"),
        ):
            connect("tea.example.com", scheme="http", max_retries=0)
        assert server.requests == []

    def test_later_api_request(self, server, dns):
        """The client keeps checking after the endpoint was accepted."""
        dns["api.example.com"] = [["127.0.0.1"]]
        with TeaHttpClient(f"http://api.example.com:{server.server_port}") as client:
            client.check_addresses(allow_private_ips=False)
            with pytest.raises(TeaValidationError, match="resolves to private/internal"):
                client.get_json("/thing")
        assert server.requests == []


class TestLearnedEndpointOnPrivateAddress:
    """An endpoint a .well-known document lists is no more trusted than a download URL."""

    @pytest.fixture(autouse=True)
    def _dns(self, dns):
        dns["tea.example.com"] = dns["good.example.com"] = [[PUBLIC]]
        dns["inside.example.com"] = [["10.0.0.5"]]

    @pytest.mark.parametrize(
        "url",
        [
            "https://10.0.0.5",
            "https://localhost:8443",
            "https://169.254.169.254",
            "https://[::1]",
            "https://inside.example.com/tea",
            "https://[x",
        ],
    )
    @responses.activate
    def test_refused_and_next_one_used(self, url):
        document = json.loads(well_known(url, "https://good.example.com/tea")[2])
        responses.get("https://tea.example.com/.well-known/tea", json=document)
        responses.head("https://good.example.com/tea/v1.0.0")
        with TeaClient.from_well_known("tea.example.com") as client:
            assert client._http._base_url == "https://good.example.com/tea/v1.0.0"
        assert len(responses.calls) == 2

    @responses.activate
    def test_refused_for_a_tei_without_sending_the_token(self):
        responses.get("https://tea.example.com/.well-known/tea", json=json.loads(well_known("https://10.0.0.5")[2]))
        with pytest.raises(TeaDiscoveryError, match="must not target private/internal IP.*--allow-private-ips"):
            TeaClient.from_tei(TEI, token="secret")
        assert len(responses.calls) == 1

    @pytest.mark.parametrize("domain", ["localhost", "10.0.0.5", "inside.example.com"])
    @responses.activate
    def test_discovery_domain_itself(self, domain):
        with pytest.raises(TeaDiscoveryError, match="--allow-private-ips"):
            fetch_well_known(domain)
        assert len(responses.calls) == 0


class TestPrivateServerOnPurpose:
    """What someone running a TEA server on localhost or a private network relies on."""

    @pytest.fixture(autouse=True)
    def _server(self, server, dns):
        dns["localhost"] = dns["tea.example.com"] = [["::1", "127.0.0.1"]]  # only the second one answers
        base = f"http://localhost:{server.server_port}"
        server.routes["/.well-known/tea"] = (302, {"Location": "/.well-known/tea/"}, b"")
        server.routes["/.well-known/tea/"] = well_known(f"{base}/tea")
        result = [{"productReleaseUuid": UUID, "servers": [{"rootUrl": base, "versions": ["1.0.0"]}]}]
        server.routes["/tea/v1.0.0/discovery"] = (200, {}, json.dumps(result).encode())
        server.routes["/tea/v1.0.0"] = (200, {}, b"")
        server.routes["/file"] = (200, {}, b"content")

    @pytest.mark.parametrize("domain", ["localhost", "tea.example.com"])
    def test_discovered_with_the_option(self, server, tmp_path, domain):
        client, results = TeaClient.from_tei(
            TEI, domain=domain, scheme="http", port=server.server_port, allow_private_ips=True
        )
        with client:
            assert results[0].product_release_uuid == UUID
            client.download_artifact(f"http://localhost:{server.server_port}/file", tmp_path / "f")
        assert (tmp_path / "f").read_bytes() == b"content"
        # Connecting to a checked address does not change the name the server is asked for.
        assert server.requests[0] == ("/.well-known/tea", f"{domain}:{server.server_port}")

    def test_cli_with_the_option(self, server):
        pytest.importorskip("click", reason="click not installed (install libtea[cli])")
        from click.testing import CliRunner

        from libtea.cli import app

        args = ["discover", TEI, "-q", "--domain", "localhost", "--use-http", "--port", str(server.server_port)]
        refused = CliRunner().invoke(app, args)
        assert refused.exit_code == 1
        assert "--allow-private-ips" in refused.stderr
        assert CliRunner().invoke(app, [*args, "--allow-private-ips"]).stdout == f"{UUID}\n"

    def test_base_url_needs_no_option(self, server):
        with TeaClient(f"http://localhost:{server.server_port}/tea/v1.0.0") as client:
            assert client.discover(TEI)[0].product_release_uuid == UUID

    @pytest.mark.parametrize("ip", ["169.254.169.254", "fd00:ec2::254"])
    def test_metadata_address_is_refused_even_so(self, server, dns, ip):
        dns["localhost"] = [[ip]]
        with pytest.raises(TeaDiscoveryError, match="resolves to private/internal"):
            fetch_well_known("localhost", scheme="http", port=server.server_port, allow_private_ips=True)

    def test_proxy_on_a_private_address(self, server, dns, monkeypatch):
        """The address check is about the server, not about the proxy the user set up."""
        dns["tea.example.com"] = [[PUBLIC]]
        monkeypatch.setenv("http_proxy", server.url)
        server.routes["http://tea.example.com/.well-known/tea"] = well_known("https://api.example.com/tea")
        assert fetch_well_known("tea.example.com", scheme="http").endpoints[0].url == "https://api.example.com/tea"

    def test_proxy_that_alone_resolves_names(self, server, dns, monkeypatch):
        monkeypatch.setenv("http_proxy", server.url)
        server.routes["http://tea.example.com/.well-known/tea"] = well_known("https://api.example.com/tea")
        with patch("libtea._security.socket.getaddrinfo", side_effect=socket.gaierror("unknown")):
            with pytest.raises(TeaDiscoveryError, match="only your HTTP proxy resolves names.*--allow-private-ips"):
                fetch_well_known("tea.example.com", scheme="http")
        assert fetch_well_known("tea.example.com", scheme="http", allow_private_ips=True).endpoints

    @pytest.mark.parametrize("ip", ["169.254.169.254", "fd00:ec2::254", "168.63.129.16"])
    def test_metadata_address_is_refused_behind_a_proxy(self, server, dns, monkeypatch, tmp_path, ip):
        """The proxy would connect to it, and no connection of ours sees the address."""
        dns["tea.example.com"] = [["10.0.0.5", ip]]
        monkeypatch.setenv("http_proxy", server.url)
        with pytest.raises(TeaDiscoveryError, match="resolves to private/internal"):
            fetch_well_known("tea.example.com", scheme="http", allow_private_ips=True)
        with TeaHttpClient(server.url) as client, pytest.raises(TeaValidationError, match="resolves to private"):
            client.download_with_hashes("http://tea.example.com/file", tmp_path / "f", allow_private_ips=True)
        assert server.requests == []

    @pytest.mark.parametrize(
        "host",
        [
            "169.254.169.254.",
            "169.254.169.254%2E",
            "metadata.google.internal..",
            "2852039166.",
            "0169.254.169.254.",
            "169.254.169.254%20",
            "metadata..google.internal",
            "metadata.google%E3%80%82internal",
            "x" * 64 + ".example.com",
        ],
    )
    def test_only_a_dns_name_is_left_to_the_proxy(self, server, monkeypatch, tmp_path, host):
        """The proxy may read these as an address or a blocked name, which this machine does not resolve."""
        monkeypatch.setenv("http_proxy", server.url)
        with (
            patch("libtea._security.socket.getaddrinfo", side_effect=socket.gaierror("unknown")),
            TeaHttpClient(server.url) as client,
            pytest.raises(TeaValidationError),
        ):
            client.download_with_hashes(f"http://{host}/file", tmp_path / "f", allow_private_ips=True)
        assert server.requests == []

    @pytest.mark.parametrize("host", ["tea", "tea.corp.", "my_tea.corp", "web-1.xn--bcher-kva", "3com.4u"])
    def test_name_that_only_the_proxy_knows(self, server, dns, monkeypatch, tmp_path, host):
        monkeypatch.setenv("http_proxy", server.url)
        server.routes[f"http://{host}/file"] = server.routes["/file"]
        real = socket.getaddrinfo

        def resolve(name, *args, **kwargs):
            if name == host:
                raise socket.gaierror("unknown")
            return real(name, *args, **kwargs)

        with patch("socket.getaddrinfo", side_effect=resolve), TeaHttpClient(server.url) as client:
            client.download_with_hashes(f"http://{host}/file", tmp_path / "f", allow_private_ips=True)
        assert (tmp_path / "f").read_bytes() == b"content"

    @pytest.mark.parametrize("no_proxy", ["", "tea.example.com"])
    def test_private_server_behind_a_proxy_or_not(self, server, dns, monkeypatch, tmp_path, no_proxy):
        """Either way the name is resolved once: by the URL check for the proxy, else by the connection."""
        dns["tea.example.com"] = [["127.0.0.1"]]
        monkeypatch.setenv("http_proxy", server.url)
        monkeypatch.setenv("no_proxy", no_proxy)
        url = f"http://tea.example.com:{server.server_port}/file"
        server.routes[url] = server.routes["/file"]
        with TeaHttpClient(server.url) as client:
            client.download_with_hashes(url, tmp_path / "f", allow_private_ips=True)
        assert (tmp_path / "f").read_bytes() == b"content"
        assert [path for path, _ in server.requests] == ["/file" if no_proxy else url]
        assert [call.args[0] for call in socket.getaddrinfo.call_args_list].count("tea.example.com") == 1


class TestCredentialsAfterPlaintextDiscovery:
    """Anyone on the network path can edit a .well-known document fetched over HTTP, but not get a certificate."""

    @pytest.mark.parametrize("credentials", [{"token": "secret"}, {"basic_auth": ("key", "secret")}])
    @responses.activate
    def test_not_sent_to_another_host(self, credentials):
        document = json.loads(well_known("https://attacker.example.com", "https://tea.example.com/api")[2])
        responses.get("http://tea.example.com/.well-known/tea", json=document)
        responses.head("https://tea.example.com/api/v1.0.0")
        with TeaClient.from_well_known("tea.example.com", scheme="http", **credentials) as client:
            assert client._http._base_url == "https://tea.example.com/api/v1.0.0"
        assert not any("attacker" in call.request.url for call in responses.calls)

    @responses.activate
    def test_host_is_compared_as_it_is_requested(self):
        """Not as urllib.parse reads it: that depends on the Python version, and differs for both of these."""
        document = json.loads(
            well_known(r"https://attacker.example.com\[tea.example.com]", "https://tea%2Eexample.com")[2]
        )
        responses.get("http://tea.example.com/.well-known/tea", json=document)
        responses.head("https://tea.example.com/v1.0.0")
        with TeaClient.from_well_known("tea.example.com", scheme="http", token="secret") as client:
            assert client._http._base_url == "https://tea%2Eexample.com/v1.0.0"
        assert not any("attacker" in call.request.url for call in responses.calls)

    @responses.activate
    def test_error_says_why(self):
        responses.get("http://tea.example.com/.well-known/tea", json=json.loads(well_known("https://a.example.com")[2]))
        with pytest.raises(TeaDiscoveryError, match="credentials are not sent to an endpoint outside tea.example.com"):
            TeaClient.from_tei(TEI, scheme="http", token="secret")

    @pytest.mark.parametrize("scheme, credentials", [("http", {}), ("https", {"token": "secret"})])
    @responses.activate
    def test_other_uses_reach_another_host(self, scheme, credentials):
        document = json.loads(well_known("https://api.example.com")[2])
        responses.get(f"{scheme}://tea.example.com/.well-known/tea", json=document)
        responses.head("https://api.example.com/v1.0.0")
        with TeaClient.from_well_known("tea.example.com", scheme=scheme, **credentials) as client:
            assert client._http._base_url == "https://api.example.com/v1.0.0"


def test_name_that_no_longer_resolves_is_a_connection_error():
    with TeaHttpClient("https://gone.invalid", max_retries=0) as client:
        client.check_addresses(allow_private_ips=False)
        with pytest.raises(TeaConnectionError, match="Failed to resolve"):
            client.get_json("/thing")


def test_api_answer_cut_short_is_a_connection_error(server):
    server.routes["/thing"] = (200, {"Content-Length": "1000"}, b'{"uuid": ')
    with TeaHttpClient(server.url) as client, pytest.raises(TeaConnectionError):
        client.get_json("/thing")


class TestMalformedServerData:
    """It must fail as a TeaError, which is what callers catch."""

    API = "https://api.example.com/v1.0.0"
    REDIRECT = {"status": 302, "headers": {"Location": "https://[cdn/file"}}

    @pytest.mark.parametrize(
        "url, location",
        [("https://cdn.example.com/file", "https://[cdn/file"), ("https://us[er@cdn.example.com/file", "/other")],
    )
    @responses.activate
    def test_download(self, tmp_path, url, location):
        responses.get(url.replace("[", "%5B"), status=302, headers={"Location": location})
        with TeaClient(self.API) as client, pytest.raises(TeaValidationError, match="Invalid redirect"):
            client.download_artifact(url, tmp_path / "f")

    @responses.activate
    def test_discovery(self):
        responses.get("https://tea.example.com/.well-known/tea", **self.REDIRECT)
        with pytest.raises(TeaDiscoveryError, match="Invalid redirect"):
            fetch_well_known("tea.example.com")

    @responses.activate
    def test_probe(self):
        responses.head(self.API, **self.REDIRECT)
        with pytest.raises(TeaValidationError, match="Invalid redirect"):
            probe_endpoint(self.API)

    @pytest.mark.parametrize("length", ["\u00b2", "1" * 5000])
    def test_content_length(self, server, length):
        server.routes["/thing"] = (200, {"Content-Length": length}, b"{}")
        with TeaHttpClient(server.url) as client:
            assert client.get_json("/thing") == {}


@pytest.mark.parametrize("dead, found", [(19, True), (20, False)])
@responses.activate
def test_a_list_of_dead_endpoints_ends(dead, found):
    endpoints = [{"url": f"https://e{i}.example.com", "versions": ["1.0.0"]} for i in range(dead)]
    endpoints.append({"url": "https://live.example.com", "versions": ["1.0.0"], "priority": 0.5})
    responses.get("https://tea.example.com/.well-known/tea", json={"schemaVersion": 1, "endpoints": endpoints})
    responses.head("https://live.example.com/v1.0.0")
    if found:
        TeaClient.from_well_known("tea.example.com").close()
    else:
        with pytest.raises(TeaDiscoveryError, match="All 20 endpoint"):
            TeaClient.from_well_known("tea.example.com")
    assert len(responses.calls) == 21
