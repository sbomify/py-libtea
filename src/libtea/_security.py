"""SSRF protection for every address libtea learns from a server or a TEI.

Validates that URLs target public networks only, blocking private/internal
IPs and cloud metadata endpoints. :func:`_validate_download_url` checks a URL
before it is used; :class:`_CheckedAdapter` checks the address a connection is
made to, so a name that resolves differently the second time gains nothing.
Used by :mod:`libtea._http` (artifact downloads, endpoints found by discovery)
and :mod:`libtea.discovery` (the ``.well-known/tea`` host and its redirects).
"""

import ipaddress
import logging
import re
import socket
from contextlib import suppress
from typing import Any
from urllib.request import getproxies

from requests.adapters import HTTPAdapter
from requests.utils import get_environ_proxies, select_proxy
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError
from urllib3.util import parse_url
from urllib3.util.retry import Retry

from libtea.exceptions import TeaValidationError

logger = logging.getLogger("libtea")

_LOCAL_HOSTNAMES = frozenset({"localhost", "localhost.localdomain"})

_BLOCKED_HOSTNAMES = frozenset(
    {
        # GCP metadata service
        "metadata.google.internal",
        # Kubernetes in-cluster service discovery
        "kubernetes.default.svc",
    }
)

# What DNS can hold. A last label that is a number makes it an IPv4 address, or something that is read as one.
_DNS_NAME = re.compile(r"(?:[a-z0-9_-]{1,63}\.)*(?!(?:[0-9]+|0x[0-9a-f]*)\.?$)[a-z0-9_-]{1,63}\.?")

# RFC 6598 CGNAT range — ipaddress.is_private misses this on Python 3.11+.
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")

# RFC 6052: DNS64 answers with an address in here for a server that has only an IPv4 address, its last 32 bits.
_NAT64_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")

# Metadata and credential services of cloud providers on an address that is not link-local.
_METADATA_IPS = frozenset(
    ipaddress.ip_address(address)
    for address in (
        "fd00:ec2::254",  # AWS
        "fd00:ec2::23",  # AWS, EKS Pod Identity
        "fd20:ce::254",  # Google Cloud
        "168.63.129.16",  # Azure, in a public range
        "100.100.100.200",  # Alibaba Cloud
        "192.0.0.192",  # Oracle Cloud
        "fd00:42::42",  # Scaleway
    )
)

_ALLOW_HINT = "; allow_private_ips=True (tea-cli: --allow-private-ips) permits it"


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return the IP address that ``host`` spells, 2852039166 and 169.254.43518 included, or None for a name.

    Raises:
        TeaValidationError: If programs disagree on the address: 010 is 8 to some of them and 10 to others.
    """
    with suppress(ValueError):
        return ipaddress.ip_address(host)
    with suppress(OSError):
        addr = ipaddress.IPv4Address(socket.inet_aton(host))
        if re.search(r"\b0[0-9]", host):
            raise TeaValidationError(f"URL must not write an IP address with leading zeros: {host!r}")
        return addr
    return None


def _unwrap_ipv4(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Return the IPv4 address that an IPv4-mapped (::ffff:x.x.x.x) or NAT64 address leads to, else ``addr``.

    The checks must see that one: Python calls both prefixes themselves private or reserved, public servers included.
    """
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped:
            return addr.ipv4_mapped
        if addr in _NAT64_NETWORK:
            return ipaddress.IPv4Address(addr.packed[-4:])
    return addr


def _is_internal_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if the IP address is non-global: private, loopback, link-local, reserved, unspecified, multicast, or CGNAT."""
    addr = _unwrap_ipv4(addr)
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
        return True
    if addr.is_unspecified or addr.is_multicast:
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK:
        return True
    return False


def _is_metadata_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True for link-local addresses and known cloud metadata services, which no option makes reachable."""
    addr = _unwrap_ipv4(addr)
    # packed: a zone id (fd00:ec2::254%eth0) would make the address compare unequal
    return addr.is_link_local or ipaddress.ip_address(addr.packed) in _METADATA_IPS


def _check_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, subject: str, *, allow_private_ips: bool) -> None:
    """Raise TeaValidationError, its message starting with ``subject``, if ``addr`` must not be connected to."""
    if _is_metadata_ip(addr):
        raise TeaValidationError(f"{subject} private/internal IP: {addr}")
    if not allow_private_ips and _is_internal_ip(addr):
        raise TeaValidationError(f"{subject} private/internal IP: {addr}{_ALLOW_HINT}")


def _resolve(hostname: str, *, allow_private_ips: bool) -> list[str]:
    """Resolve ``hostname`` to the addresses it may be connected at.

    Raises:
        TeaValidationError: If any of its addresses must not be connected to.
        OSError, UnicodeError: If it does not resolve.
    """
    allowed = []
    for *_, sockaddr in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM):
        try:
            addr = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            continue  # not an IP address, so not one to connect to
        _check_ip(addr, f"URL hostname {hostname!r} resolves to", allow_private_ips=allow_private_ips)
        allowed.append(str(addr))
    return allowed


def _validate_resolved_ips(hostname: str) -> None:
    """Resolve hostname via DNS and reject if any resolved IP is private/internal.

    The answer may be another one by the time a connection is made. :class:`_CheckedAdapter` covers that.
    """
    try:
        _resolve(hostname, allow_private_ips=False)
    except (OSError, UnicodeError) as exc:  # UnicodeError: a label that is empty or too long
        hint = "; if only your HTTP proxy resolves names, use allow_private_ips=True (tea-cli: --allow-private-ips)"
        raise TeaValidationError(
            f"DNS resolution failed for {hostname!r} during SSRF check: {exc}{hint if getproxies() else ''}"
        ) from exc


def _validate_download_url(url: str, *, allow_private_ips: bool = False) -> str:
    """Reject URLs that use non-HTTP schemes or target internal networks.

    Args:
        url: URL to validate.
        allow_private_ips: When ``True``, accept localhost and private IPs, and leave a hostname's addresses
            to the connection, or, if a proxy makes that one, accept a DNS name that does not resolve here.
            Scheme, hostname-presence, blocked-hostname (cloud metadata, k8s), link-local and metadata-address
            validation is always enforced.

    Returns:
        The host that a request to ``url`` goes to, in lower case. ``urlsplit(url).hostname`` can be another one.
    """
    if not isinstance(url, str):  # None: an artifact format without a url
        raise TeaValidationError(f"URL must be a string, got {url!r}")
    try:
        # As requests does it. Another parser can find another host in the same text, and then the wrong one is checked.
        parsed = parse_url(url.lstrip())
    except ValueError as exc:
        raise TeaValidationError(f"Invalid URL {url!r}: {exc}") from exc
    if parsed.scheme not in ("http", "https"):
        raise TeaValidationError(f"URL must use http or https scheme, got {parsed.scheme!r}")
    if not parsed.hostname:
        raise TeaValidationError(f"URL must include a hostname: {url!r}")

    hostname = parsed.hostname.lower().strip("[]")

    # A proxy may drop trailing dots, so they must not hide an address or a blocked name. DNS is asked with them.
    undotted = hostname.rstrip(".")

    # Always enforce blocked hostnames (cloud metadata, k8s) even with allow_private_ips
    if undotted in _BLOCKED_HOSTNAMES:
        raise TeaValidationError(f"URL must not target internal hosts: {hostname!r}")

    if undotted in _LOCAL_HOSTNAMES and not allow_private_ips:
        raise TeaValidationError(f"URL must not target internal hosts: {hostname!r}{_ALLOW_HINT}")

    addr = _parse_ip(undotted)
    if addr is not None:
        _check_ip(addr, "URL must not target", allow_private_ips=allow_private_ips)
    elif not allow_private_ips:
        _validate_resolved_ips(hostname)
    elif select_proxy(parsed.url, get_environ_proxies(parsed.url)):  # so no connection of ours checks the address
        try:
            _resolve(hostname, allow_private_ips=True)
        except (OSError, UnicodeError) as exc:
            if not _DNS_NAME.fullmatch(hostname):
                raise TeaValidationError(f"URL hostname {hostname!r} is neither an IP address nor a DNS name") from exc
            # else maybe only the proxy resolves names
    return hostname


def _checked_pools(allow_private_ips: bool) -> dict[str, type[HTTPConnectionPool]]:
    """urllib3 connection pools whose connections resolve a name once and use only an address that passes."""

    class CheckedConnection(HTTPConnection):
        def _new_conn(self) -> socket.socket:
            name = self._dns_host  # what urllib3 connects to; the Host header and TLS keep using the name
            try:
                addresses = _resolve(name, allow_private_ips=allow_private_ips)
            except (OSError, UnicodeError) as exc:
                raise NewConnectionError(self, f"Failed to resolve {name!r}: {exc}") from exc
            error: NewConnectionError | ConnectTimeoutError = NewConnectionError(self, f"No address for {name!r}")
            try:
                for address in addresses:
                    self._dns_host = address
                    try:
                        return super()._new_conn()
                    except (NewConnectionError, ConnectTimeoutError) as exc:
                        error = exc
            finally:
                self._dns_host = name
            raise error

    class CheckedHTTPSConnection(CheckedConnection, HTTPSConnection):
        pass

    class CheckedPool(HTTPConnectionPool):
        ConnectionCls = CheckedConnection

    class CheckedHTTPSPool(HTTPSConnectionPool):
        ConnectionCls = CheckedHTTPSConnection

    return {"http": CheckedPool, "https": CheckedHTTPSPool}


class _CheckedAdapter(HTTPAdapter):
    """Transport for servers the user did not name: refuses to connect to an address the SSRF check blocks.

    A request through a proxy is not covered: the proxy resolves the name, and may itself be on a private address.
    For those, :func:`_validate_download_url` is the only check.
    """

    def __init__(self, *, allow_private_ips: bool, max_retries: Retry | int = 0) -> None:
        self._allow_private_ips = allow_private_ips
        super().__init__(max_retries=max_retries)

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = _checked_pools(self._allow_private_ips)
