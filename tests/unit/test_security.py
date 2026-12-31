import socket
from unittest.mock import patch
from urllib.parse import urlsplit

import pytest
import requests

from libtea._security import _is_internal_ip, _validate_download_url, _validate_resolved_ips
from libtea.exceptions import TeaValidationError


class TestValidateDownloadUrl:
    def test_rejects_file_scheme(self):
        with pytest.raises(TeaValidationError, match="http or https scheme"):
            _validate_download_url("file:///etc/passwd")

    def test_rejects_ftp_scheme(self):
        with pytest.raises(TeaValidationError, match="http or https scheme"):
            _validate_download_url("ftp://evil.com/file")

    def test_rejects_data_scheme(self):
        with pytest.raises(TeaValidationError, match="http or https scheme"):
            _validate_download_url("data:text/html,<h1>hi</h1>")

    def test_rejects_gopher_scheme(self):
        with pytest.raises(TeaValidationError, match="http or https scheme"):
            _validate_download_url("gopher://evil.com")

    def test_rejects_unknown_scheme(self):
        with pytest.raises(TeaValidationError, match="http or https scheme"):
            _validate_download_url("javascript:alert(1)")

    def test_rejects_missing_hostname(self):
        with pytest.raises(TeaValidationError, match="must include a hostname"):
            _validate_download_url("http:///path/only")

    def test_rejects_the_missing_url_of_an_artifact_format(self):
        """``ArtifactFormat.url`` is None when the TEA server hosts the format itself."""
        with pytest.raises(TeaValidationError, match="must be a string, got None"):
            _validate_download_url(None)

    def test_accepts_http(self):
        _validate_download_url("http://example.com/file.xml")

    def test_accepts_https(self):
        _validate_download_url("https://cdn.example.com/sbom.json")


class TestSsrfProtection:
    """Download URL must not target private/internal networks."""

    @pytest.mark.parametrize(
        "url",
        [
            "http://127.0.0.1/file.xml",
            "http://10.0.0.1/file.xml",
            "http://172.16.0.1/file.xml",
            "http://192.168.1.1/file.xml",
            "http://169.254.169.254/latest/meta-data/",
            "http://0.0.0.0/file.xml",
            "http://[::1]/file.xml",
            "http://localhost/file.xml",
            "http://localhost.localdomain/file.xml",
            "http://metadata.google.internal/computeMetadata/v1/",
        ],
    )
    def test_rejects_internal_urls(self, url):
        with pytest.raises(TeaValidationError):
            _validate_download_url(url)

    def test_rejects_cgnat_ip(self):
        """P0-1: CGNAT range (100.64.0.0/10) must be blocked."""
        with pytest.raises(TeaValidationError, match="private/internal"):
            _validate_download_url("http://100.64.0.1/file.xml")

    def test_accepts_public_url(self):
        with patch("libtea._security.socket.getaddrinfo", return_value=[]):
            _validate_download_url("https://cdn.example.com/sbom.json")

    def test_accepts_public_ip(self):
        _validate_download_url("https://8.8.8.8/file.xml")

    @pytest.mark.parametrize(
        "url",
        [
            "http://127.0.0.1/file.xml",
            "http://10.0.0.1/file.xml",
            "http://192.168.1.1/file.xml",
            "http://100.64.0.1/file.xml",
            "http://localhost/file.xml",
            "http://[::1]/file.xml",
        ],
    )
    def test_allow_private_ips_bypasses_internal_checks(self, url):
        """allow_private_ips=True accepts localhost and private IPs."""
        _validate_download_url(url, allow_private_ips=True)

    @pytest.mark.parametrize(
        "url",
        [
            "https://metadata.google.internal/latest",
            "https://kubernetes.default.svc/api",
        ],
    )
    def test_allow_private_ips_still_rejects_blocked_hostnames(self, url):
        """Blocked hostnames (cloud metadata, k8s) are always enforced."""
        with pytest.raises(TeaValidationError, match="internal hosts"):
            _validate_download_url(url, allow_private_ips=True)

    @pytest.mark.parametrize(
        "host",
        [
            "169.254.169.254",
            "[fe80::1]",
            "[::ffff:169.254.169.254]",
            "[64:ff9b::169.254.169.254]",
            "[fd00:ec2::254]",
            "[fd00:ec2::254%25eth0]",
            "[fd00:ec2::23]",
            "[fd20:ce::254]",
            "168.63.129.16",
            "100.100.100.200",
            "192.0.0.192",
            "[fd00:42::42]",
        ],
    )
    def test_allow_private_ips_still_rejects_metadata_addresses(self, host):
        with pytest.raises(TeaValidationError, match="private/internal") as exc:
            _validate_download_url(f"http://{host}/latest/meta-data/", allow_private_ips=True)
        assert "permits it" not in str(exc.value)

    def test_metadata_address_in_a_public_range_is_rejected_by_default(self):
        with pytest.raises(TeaValidationError, match="private/internal"):
            _validate_download_url("http://168.63.129.16/machine")

    @pytest.mark.parametrize("host", ["localhost", "10.0.0.1", "internal.example.com"])
    def test_refusal_names_the_option(self, host):
        fake_addr = [(2, 1, 6, "", ("10.0.0.1", 0))]
        with patch("libtea._security.socket.getaddrinfo", return_value=fake_addr):
            with pytest.raises(TeaValidationError, match="--allow-private-ips"):
                _validate_download_url(f"https://{host}/file.xml")

    @pytest.mark.parametrize("url", ["https://[x/file.xml", "https://a..example.com/file.xml"])
    def test_malformed_host_is_a_validation_error(self, url):
        """Neither the parser's ValueError nor the resolver's UnicodeError reaches the caller."""
        with patch("libtea._security.socket.getaddrinfo", side_effect=UnicodeError("label empty or too long")):
            with pytest.raises(TeaValidationError):
                _validate_download_url(url)

    @pytest.mark.parametrize("allow_private_ips", [False, True])
    @pytest.mark.parametrize(
        "url",
        [
            r"http://169.254.169.254\@tea.example.com/file.xml",
            r"http://169.254.169.254\.example.com/file.xml",
            "http://169%2e254.169.254/file.xml",
        ],
    )
    def test_judges_the_host_that_requests_asks_for(self, url, allow_private_ips):
        """urllib.parse finds another host in these."""
        assert urlsplit(requests.Request("GET", url).prepare().url).hostname == "169.254.169.254"
        with pytest.raises(TeaValidationError, match="must not target private/internal IP: 169.254.169.254"):
            _validate_download_url(url, allow_private_ips=allow_private_ips)

    def test_returns_the_host_that_requests_asks_for(self):
        """Some Python versions find tea.example.com in this one, others refuse to parse it."""
        url = r"https://CDN.example.com\[tea.example.com]/v1.0.0"
        assert urlsplit(requests.Request("GET", url).prepare().url).hostname == "cdn.example.com"
        assert _validate_download_url(url) == "cdn.example.com"

    @pytest.mark.parametrize("allow_private_ips", [False, True])
    @pytest.mark.parametrize(
        "host",
        [
            "169.254.169.254.",
            "169.254.169.254%2E",
            "169.254.169.254..",
            "168.63.129.16.",
            "2852039166",
            "2852039166.",
            "0xa9fea9fe.",
            "169.254.43518.",
            "168.63.129.016",
            "metadata.google.internal.",
            "metadata.google.internal..",
            "kubernetes.default.svc.",
        ],
    )
    def test_other_spelling_of_a_blocked_host_is_refused_without_dns(self, host, allow_private_ips):
        """A resolver may not know it, or may answer every name with an address of its own."""
        with patch("libtea._security.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]) as dns:
            with pytest.raises(TeaValidationError, match="must not"):
                _validate_download_url(f"http://{host}/file.xml", allow_private_ips=allow_private_ips)
        dns.assert_not_called()

    @pytest.mark.parametrize("host", ["10.0.0.5.", "127.1", "2130706433", "localhost.", "[::1]"])
    def test_other_spelling_of_a_private_host_needs_the_option(self, host):
        with pytest.raises(TeaValidationError, match="must not target.*--allow-private-ips"):
            _validate_download_url(f"http://{host}/file.xml")
        _validate_download_url(f"http://{host}/file.xml", allow_private_ips=True)

    @pytest.mark.parametrize(
        "url, name",
        [
            ("https://tea.example.com./file.xml", "tea.example.com."),
            ("https://b\u00fccher.example.com/file.xml", "xn--bcher-kva.example.com"),
            ("https://user:secret@CDN.example.com:8443/file.xml", "cdn.example.com"),
            (" https://my_bucket.example.com/a file.xml", "my_bucket.example.com"),
        ],
    )
    def test_unusual_but_valid_url_is_accepted(self, url, name):
        with patch("libtea._security.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]) as dns:
            _validate_download_url(url)
        dns.assert_called_once_with(name, None, type=socket.SOCK_STREAM)

    def test_allow_private_ips_still_rejects_bad_scheme(self):
        """Scheme validation is always enforced, even with allow_private_ips."""
        with pytest.raises(TeaValidationError, match="http or https scheme"):
            _validate_download_url("ftp://127.0.0.1/file.xml", allow_private_ips=True)

    def test_allow_private_ips_still_rejects_missing_hostname(self):
        with pytest.raises(TeaValidationError, match="must include a hostname"):
            _validate_download_url("http:///path/only", allow_private_ips=True)


class TestIsInternalIp:
    """Tests for the _is_internal_ip helper."""

    def test_cgnat_is_internal(self):
        import ipaddress

        assert _is_internal_ip(ipaddress.IPv4Address("100.64.0.1"))
        assert _is_internal_ip(ipaddress.IPv4Address("100.127.255.254"))

    def test_public_ip_not_internal(self):
        import ipaddress

        assert not _is_internal_ip(ipaddress.IPv4Address("8.8.8.8"))
        assert not _is_internal_ip(ipaddress.IPv4Address("93.184.216.34"))

    def test_loopback_is_internal(self):
        import ipaddress

        assert _is_internal_ip(ipaddress.IPv4Address("127.0.0.1"))

    def test_link_local_is_internal(self):
        import ipaddress

        assert _is_internal_ip(ipaddress.IPv4Address("169.254.169.254"))

    def test_ipv6_loopback_is_internal(self):
        import ipaddress

        assert _is_internal_ip(ipaddress.IPv6Address("::1"))

    def test_unspecified_is_internal(self):
        import ipaddress

        assert _is_internal_ip(ipaddress.IPv4Address("0.0.0.0"))
        assert _is_internal_ip(ipaddress.IPv6Address("::"))

    def test_multicast_is_internal(self):
        import ipaddress

        assert _is_internal_ip(ipaddress.IPv4Address("224.0.0.1"))
        assert _is_internal_ip(ipaddress.IPv6Address("ff02::1"))

    def test_ipv4_mapped_ipv6_cgnat_is_internal(self):
        """SEC-01: IPv4-mapped IPv6 CGNAT addresses must be blocked."""
        import ipaddress

        assert _is_internal_ip(ipaddress.IPv6Address("::ffff:100.64.0.1"))
        assert _is_internal_ip(ipaddress.IPv6Address("::ffff:100.127.255.254"))

    def test_ipv4_mapped_ipv6_private_is_internal(self):
        import ipaddress

        assert _is_internal_ip(ipaddress.IPv6Address("::ffff:10.0.0.1"))
        assert _is_internal_ip(ipaddress.IPv6Address("::ffff:169.254.169.254"))

    def test_ipv4_mapped_ipv6_public_not_internal(self):
        import ipaddress

        assert not _is_internal_ip(ipaddress.IPv6Address("::ffff:8.8.8.8"))

    @pytest.mark.parametrize(
        "ipv4, internal", [("93.184.216.34", False), ("10.0.0.1", True), ("127.0.0.1", True), ("100.64.0.1", True)]
    )
    def test_nat64_is_judged_by_the_ipv4_address(self, ipv4, internal):
        """DNS64 gives such an address to every IPv4-only server; the public ones must stay reachable."""
        import ipaddress

        addr = ipaddress.IPv6Address(f"64:ff9b::{ipv4}")
        assert _is_internal_ip(addr) is internal
        with patch("libtea._security.socket.getaddrinfo", return_value=[(10, 1, 6, "", (str(addr), 0, 0, 0))]):
            if internal:
                with pytest.raises(TeaValidationError, match="resolves to private/internal IP"):
                    _validate_download_url("https://tea.example.com/file.xml")
            else:
                _validate_download_url("https://tea.example.com/file.xml")

    def test_other_ipv6_ranges_near_nat64_stay_internal(self):
        import ipaddress

        assert _is_internal_ip(ipaddress.IPv6Address("64:ff9b:0:0:0:1:5db8:d822"))  # not in the /96
        assert _is_internal_ip(ipaddress.IPv6Address("::93.184.216.34"))  # IPv4-compatible, deprecated

    def test_skips_unparseable_sockaddr(self):
        """Non-IP address entries in getaddrinfo results are silently skipped."""
        fake_addr = [(1, 1, 0, "", ("/var/run/some.sock",))]
        with patch("libtea._security.socket.getaddrinfo", return_value=fake_addr):
            _validate_resolved_ips("unix-socket.example.com")  # should not raise


class TestDnsRebindingProtection:
    """DNS rebinding protection via hostname resolution check."""

    def test_rejects_hostname_resolving_to_loopback(self):
        fake_addr = [(2, 1, 6, "", ("127.0.0.1", 0))]
        with patch("libtea._security.socket.getaddrinfo", return_value=fake_addr):
            with pytest.raises(TeaValidationError, match="resolves to private/internal IP"):
                _validate_resolved_ips("evil-rebind.example.com")

    def test_rejects_hostname_resolving_to_private(self):
        fake_addr = [(2, 1, 6, "", ("10.0.0.1", 0))]
        with patch("libtea._security.socket.getaddrinfo", return_value=fake_addr):
            with pytest.raises(TeaValidationError, match="resolves to private/internal IP"):
                _validate_resolved_ips("evil-rebind.example.com")

    def test_rejects_hostname_resolving_to_link_local(self):
        fake_addr = [(2, 1, 6, "", ("169.254.169.254", 0))]
        with patch("libtea._security.socket.getaddrinfo", return_value=fake_addr):
            with pytest.raises(TeaValidationError, match="resolves to private/internal IP"):
                _validate_resolved_ips("evil-metadata.example.com")

    def test_accepts_hostname_resolving_to_public_ip(self):
        fake_addr = [(2, 1, 6, "", ("93.184.216.34", 0))]
        with patch("libtea._security.socket.getaddrinfo", return_value=fake_addr):
            _validate_resolved_ips("cdn.example.com")  # should not raise

    def test_rejects_hostname_resolving_to_cgnat(self):
        """P0-1: CGNAT range via DNS rebinding must be blocked."""
        fake_addr = [(2, 1, 6, "", ("100.64.0.1", 0))]
        with patch("libtea._security.socket.getaddrinfo", return_value=fake_addr):
            with pytest.raises(TeaValidationError, match="resolves to private/internal IP"):
                _validate_resolved_ips("evil-cgnat.example.com")

    def test_dns_failure_raises_validation_error(self):
        """DNS failure should raise TeaValidationError (fail-closed)."""
        import socket

        with patch("libtea._security.socket.getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")):
            with pytest.raises(TeaValidationError, match="DNS resolution failed"):
                _validate_resolved_ips("nonexistent.example.com")

    def test_validate_download_url_calls_dns_check(self):
        """Non-IP hostnames trigger DNS resolution check."""
        fake_addr = [(2, 1, 6, "", ("10.0.0.1", 0))]
        with patch("libtea._security.socket.getaddrinfo", return_value=fake_addr):
            with pytest.raises(TeaValidationError, match="resolves to private/internal IP"):
                _validate_download_url("https://evil-rebind.example.com/file.xml")
