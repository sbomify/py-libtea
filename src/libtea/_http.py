"""Internal HTTP client wrapping ``requests`` with TEA-specific error handling.

This module is an implementation detail. Public consumers should use
:class:`~libtea.client.TeaClient` instead.
"""

import errno
import json
import logging
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
import warnings
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from types import TracebackType
from typing import Any, BinaryIO, Self, cast
from urllib.parse import quote_plus, unquote, urljoin, urlparse, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3 import BaseHTTPResponse
from urllib3.connectionpool import ConnectionPool
from urllib3.exceptions import HTTPError
from urllib3.util.retry import Retry

from libtea._constants import USER_AGENT
from libtea._hashing import _build_hashers
from libtea._security import _CheckedAdapter, _validate_download_url
from libtea.exceptions import (
    TeaAuthenticationError,
    TeaConnectionError,
    TeaInsecureTransportWarning,
    TeaNotFoundError,
    TeaRequestError,
    TeaServerError,
    TeaValidationError,
)

logger = logging.getLogger("libtea")

_MAX_DOWNLOAD_REDIRECTS = 10
_ERROR_BODY_SNIPPET_BYTES = 200
# A TEA error body may carry a long `message`; read enough to parse it so `error` is not lost to the snippet cut.
_ERROR_BODY_PARSE_BYTES = 4096
_DOWNLOAD_CHUNK_SIZE = 8192
# What the system answers for a file that can be written but not replaced: it is mounted on its own (EBUSY), or
# its folder takes no new file (the others).
_NOT_REPLACEABLE = frozenset({errno.EACCES, errno.EBUSY, errno.EPERM, errno.EROFS, errno.EXDEV})
# RFC 6750 section 3: a Bearer challenge whose error attribute (quoted or not) is invalid_token. For match(), and
# atomic (?>...) up to the first Bearer: trying every other one too takes quadratic time on a header full of them.
_INVALID_TOKEN_CHALLENGE = re.compile(r'(?>.*?\bBearer\b).*\berror\s*=\s*"?invalid_token\b', re.IGNORECASE | re.DOTALL)


def _tea_error_type(raw: bytes) -> str | None:
    """Return the ``error`` value of a TEA error body, or ``None``.

    A TEA error is a JSON object with a string ``error`` property. Anything else
    (empty, non-JSON, non-object, non-string ``error``) yields ``None``. Unknown
    ``error`` values are returned as-is; clients must not reject them.
    """
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):  # ValueError: bad JSON/UTF-8, empty; RecursionError: deep nesting on 3.11
        return None
    error = body.get("error") if isinstance(body, dict) else None
    return error if isinstance(error, str) else None


def _read_json(response: requests.Response, limit: int) -> Any:
    """Parse the JSON body of a streamed response, reading at most ``limit`` bytes of it.

    Raises:
        TeaConnectionError: If the connection breaks while reading.
        TeaValidationError: If the body is larger than ``limit`` or not JSON.
    """
    # Read at most limit+1 bytes to detect oversized responses without
    # loading an unbounded body into memory (stream=True defers the read).
    # decode_content=True tells urllib3 to decompress gzip/deflate.
    response.raw.decode_content = True
    try:
        body = response.raw.read(limit + 1)
    except HTTPError as exc:  # requests translates urllib3's errors only for its own body readers
        raise TeaConnectionError(f"Failed to read the response: {exc}") from exc
    if len(body) > limit:
        raise TeaValidationError(f"Response body exceeds limit: >{limit} bytes (limit {limit})")
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:  # RecursionError: deep nesting
        raise TeaValidationError(f"Invalid JSON in response: {exc}") from exc


def _redirect_target(url: str, location: str) -> str:
    """Resolve the ``Location`` header of a redirect from ``url``.

    Raises:
        TeaValidationError: If it is not a URL.
    """
    try:
        return urljoin(url, location)
    except ValueError as exc:
        raise TeaValidationError(f"Invalid redirect to {location!r}: {exc}") from exc


class _Session(requests.Session):
    """A session that never reads the body of a redirect.

    ``requests`` reads all of it to prepare the next request, even with ``allow_redirects=False`` and
    ``stream=True``, which gets around every size limit. libtea follows the ``Location`` header itself.

    Args:
        allow_private_ips: SSRF-check every address connected to, with or without private ones. ``None`` leaves
            connections unchecked, which is for a server the user configured.
    """

    def __init__(self, *, allow_private_ips: bool | None = None) -> None:
        super().__init__()
        self.headers["user-agent"] = USER_AGENT
        if allow_private_ips is not None:
            self.check_addresses(allow_private_ips=allow_private_ips)

    def check_addresses(self, *, allow_private_ips: bool) -> None:
        for prefix, adapter in list(self.adapters.items()):
            retries = cast(HTTPAdapter, adapter).max_retries
            self.mount(prefix, _CheckedAdapter(allow_private_ips=allow_private_ips, max_retries=retries))

    def get_redirect_target(self, resp: requests.Response) -> str | None:
        return None


class _Retry(Retry):
    """Retries that hang up on the failed response, whose body urllib3 would otherwise read to its end."""

    def increment(
        self,
        method: str | None = None,
        url: str | None = None,
        response: BaseHTTPResponse | None = None,
        error: Exception | None = None,
        _pool: ConnectionPool | None = None,
        _stacktrace: TracebackType | None = None,
    ) -> Self:
        retries = super().increment(method, url, response, error, _pool, _stacktrace)
        if response is not None:
            response.close()
        return retries


@contextmanager
def _replacing(dest: Path) -> Iterator[BinaryIO]:
    """Open a file that takes the name ``dest`` only when the block succeeds; a failure leaves ``dest`` as it was.

    Otherwise this behaves like writing to ``dest``: a symlink is followed, an existing file keeps its permissions,
    a read-only one is refused, and what is not a regular file (``/dev/stdout``, a pipe) is written directly.

    A file that can be written but not replaced is overwritten by a copy. If that breaks off, the file is damaged,
    and the error names the temporary file, which is kept. That one is beside ``dest`` if the folder allows it.
    """
    if dest.exists() and not dest.is_file():
        with open(dest, "wb") as f:
            yield f
        return
    final = Path(os.path.realpath(dest))
    exists = final.exists()
    if exists and not os.access(final, os.W_OK):
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(dest))
    part = final.with_name(f".tea-{secrets.token_hex(8)}.part")
    replaceable = True
    try:
        file = open(part, "xb")
    except OSError as exc:
        if not exists or exc.errno not in _NOT_REPLACEABLE:
            raise
        replaceable = False
        fd, name = tempfile.mkstemp(prefix=".tea-", suffix=".part")  # in a shared folder, so for this user only
        file, part = open(fd, "wb"), Path(name)
    keep = False
    try:
        with file:
            if exists and replaceable:
                shutil.copymode(final, part)
            yield file
        if replaceable:
            try:
                os.replace(part, final)
                return
            except OSError as exc:
                if not exists or exc.errno not in _NOT_REPLACEABLE:
                    raise
        keep = True  # copying empties the old file first: do not lose the new content as well
        try:
            shutil.copyfile(part, final)
        except OSError as exc:
            raise OSError(exc.errno, f"{exc.strerror}; the complete download is in {part}", str(dest)) from exc
        keep = False
    finally:
        if not keep:
            part.unlink(missing_ok=True)


def probe_endpoint(url: str, timeout: float = 5.0, *, allow_private_ips: bool = False) -> None:
    """Probe a URL to verify the server is reachable.

    Uses standalone HEAD requests with no auth and no retries so that
    failover between candidates is fast. TEA defines no resource at the API
    base itself, so a 404/410 there counts only if ``/discovery``, which both
    TEA versions define, is not found either.

    Args:
        url: Endpoint URL to probe, the API base.
        timeout: Timeout of each request in seconds.
        allow_private_ips: Probe an endpoint on localhost or a private address too.

    Raises:
        TeaValidationError: If the endpoint is on an address the SSRF check blocks.
        TeaConnectionError: If the endpoint is unreachable, returns
            HTTP 404/410, or redirects to a different path.
        TeaServerError: If the endpoint returns HTTP 5xx.
    """
    try:
        with _Session(allow_private_ips=allow_private_ips) as session:
            resp = session.head(url, timeout=timeout, allow_redirects=False)
            if resp.status_code in (404, 410):
                url = f"{url}/discovery"
                resp = session.head(url, timeout=timeout, allow_redirects=False)
    except requests.RequestException as exc:
        raise TeaConnectionError(str(exc)) from exc
    if 300 <= resp.status_code < 400:
        location = resp.headers.get("Location")
        if not location:
            raise TeaConnectionError(
                f"Endpoint probe returned redirect without Location header: HTTP {resp.status_code}"
            )
        resolved = _redirect_target(url, location)
        # Allow trailing-slash redirects (e.g. /path -> /path/) which are
        # normal server behaviour (Django APPEND_SLASH, Caddy, nginx).
        if resolved.rstrip("/") != url.rstrip("/"):
            raise TeaConnectionError(f"Endpoint probe returned redirect: HTTP {resp.status_code}")
    # 404/410 indicate a wrong path or removed endpoint — failover to next candidate.
    # 401/403 (auth needed) and 405 (HEAD not supported) are fine — server is reachable.
    if resp.status_code in (404, 410):
        raise TeaConnectionError(f"Endpoint probe returned HTTP {resp.status_code}")
    if resp.status_code >= 500:
        raise TeaServerError(f"Server error: HTTP {resp.status_code}")


class TeaHttpClient:
    """Low-level HTTP client for TEA API requests.

    Handles authentication headers, error mapping, and streaming downloads.
    Uses a separate unauthenticated session for artifact downloads to avoid
    leaking bearer tokens to third-party hosts (CDNs, Maven Central, etc.).

    Args:
        base_url: TEA server base URL (e.g. ``https://tea.example.com/v1``).
        token: Optional bearer token. Mutually exclusive with ``basic_auth``.
            Rejected when ``base_url`` uses plaintext HTTP.
        basic_auth: Optional ``(username, password)`` tuple for HTTP Basic auth.
            Mutually exclusive with ``token``. Rejected with plaintext HTTP.
        timeout: Request timeout in seconds (default 30).
        max_retries: Number of retries on 5xx responses (default 3). Set to 0 to disable.
        backoff_factor: Exponential backoff factor between retries (default 0.5).
        api_key_exchange: Treat ``basic_auth`` as a TEA 1.x API key: present it only at
            ``POST /token`` and send the access token it yields as the bearer token. A token rejected
            with an ``invalid_token`` challenge is replaced once per request.

    Raises:
        ValueError: If ``base_url`` is invalid, or both ``token`` and ``basic_auth`` are set,
            or credentials are used with plaintext HTTP.
    """

    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        basic_auth: tuple[str, str] | None = None,
        timeout: float = 30.0,
        max_retries: int = 3,
        backoff_factor: float = 0.5,
        cache_ttl: float | None = None,
        api_key_exchange: bool = False,
    ):
        parsed = urlparse(base_url)
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"base_url must use http or https scheme, got {parsed.scheme!r}")
        if not parsed.hostname:
            raise ValueError(f"base_url must include a hostname: {base_url!r}")
        if token and basic_auth:
            raise ValueError("Cannot use both token and basic_auth.")
        if parsed.scheme == "http" and token:
            raise ValueError("Cannot use bearer token with plaintext HTTP. Use https:// or remove the token.")
        if parsed.scheme == "http" and basic_auth:
            raise ValueError("Cannot use basic auth with plaintext HTTP. Use https:// or remove basic_auth.")
        if max_retries < 0:
            raise ValueError(f"max_retries must be >= 0, got {max_retries}")
        if cache_ttl is not None and cache_ttl <= 0:
            raise ValueError(f"cache_ttl must be > 0, got {cache_ttl}")
        if parsed.scheme == "http":
            warnings.warn(
                "Using plaintext HTTP is insecure. Use HTTPS in production.",
                TeaInsecureTransportWarning,
                stacklevel=2,
            )
        self._base_url = parsed.geturl().rstrip("/")
        self._timeout = timeout
        self._max_response_bytes = 10 * 1024 * 1024  # 10 MB default cap for API responses
        self._session = _Session()

        # TEA 1.x: an API key goes only to POST /token, never to a resource endpoint (auth/readme.md).
        self._api_key = basic_auth if api_key_exchange else None
        self._token_lock = threading.Lock()
        if token:
            self._session.headers["authorization"] = f"Bearer {token}"
        elif basic_auth and not api_key_exchange:
            self._session.auth = basic_auth

        retry = _Retry(
            total=max_retries,
            backoff_factor=backoff_factor,
            status_forcelist=(500, 502, 503, 504),
            allowed_methods=["GET", "HEAD", "OPTIONS"],
            raise_on_status=False,
            respect_retry_after_header=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        self._session.mount("https://", adapter)
        self._session.mount("http://", adapter)

        self._cache_ttl = cache_ttl
        self._cache_max_entries = 256
        self._cache: dict[tuple[str, frozenset[tuple[str, Any]]], tuple[float, Any]] = {}
        self._cache_lock = threading.Lock()

    def check_addresses(self, *, allow_private_ips: bool) -> None:
        """SSRF-check API connections as well: for an API base learned from discovery, not configured by the user."""
        self._session.check_addresses(allow_private_ips=allow_private_ips)

    def get_json(self, path: str, *, params: dict[str, Any] | None = None) -> Any:
        """Send GET request and return parsed JSON.

        Args:
            path: URL path relative to base URL (e.g. ``/product/{uuid}``).
            params: Optional query parameters.

        Returns:
            Parsed JSON response body.

        Raises:
            TeaConnectionError: On network failure.
            TeaNotFoundError: On HTTP 404.
            TeaAuthenticationError: On HTTP 401/403.
            TeaServerError: On HTTP 5xx.
        """
        # Cache lookup — key is (path, params).  Auth is not included because
        # credentials are constructor-only and immutable for the session lifetime;
        # a replaced access token is issued for the same API key.
        cache_key = (
            (path, frozenset(params.items()) if params else frozenset()) if self._cache_ttl is not None else None
        )
        if cache_key is not None:
            ttl = cast(float, self._cache_ttl)  # guaranteed non-None by cache_key construction
            with self._cache_lock:
                cached = self._cache.get(cache_key)
                if cached is not None:
                    ts, value = cached
                    if time.monotonic() - ts < ttl:
                        logger.debug("CACHE HIT %s params=%s", path, params)
                        return value
                    del self._cache[cache_key]

        url = f"{self._base_url}{path}"
        logger.debug("GET %s params=%s", url, params)
        try:
            response = self._send(url, params)
        except requests.ConnectionError as exc:
            logger.warning("Connection error for %s: %s", url, exc)
            raise TeaConnectionError(str(exc)) from exc
        except requests.Timeout as exc:
            logger.warning("Timeout for %s: %s", url, exc)
            raise TeaConnectionError(str(exc)) from exc
        except requests.RequestException as exc:
            logger.warning("Request error for %s: %s", url, exc)
            raise TeaConnectionError(str(exc)) from exc

        try:
            logger.debug("HTTP %d %s (%.3fs)", response.status_code, response.url, response.elapsed.total_seconds())
            self._raise_for_status(response)
            result = _read_json(response, self._max_response_bytes)

            # Cache store (bounded: evict least-recently-stored entry when full)
            if cache_key is not None:
                with self._cache_lock:
                    if len(self._cache) >= self._cache_max_entries and cache_key not in self._cache:
                        oldest_key = min(self._cache, key=lambda k: self._cache[k][0])
                        del self._cache[oldest_key]
                    self._cache[cache_key] = (time.monotonic(), result)

            return result
        finally:
            response.close()

    def _send(self, url: str, params: dict[str, Any] | None) -> requests.Response:
        """GET through the API session; with an API key, replace a token rejected as ``invalid_token`` once."""
        self._authorize()
        sent = self._session.headers.get("authorization")
        response = self._session.get(url, params=params, timeout=self._timeout, allow_redirects=False, stream=True)
        challenge = response.headers.get("WWW-Authenticate", "")
        if self._api_key is not None and response.status_code == 401 and _INVALID_TOKEN_CHALLENGE.match(challenge):
            response.close()
            self._authorize(rejected=sent)
            response = self._session.get(url, params=params, timeout=self._timeout, allow_redirects=False, stream=True)
        return response

    def _authorize(self, rejected: str | bytes | None = None) -> None:
        """Exchange the API key at ``POST /token`` unless a token other than ``rejected`` is already held.

        ponytail: a token is replaced only after an ``invalid_token`` challenge, ``expires_in`` is not used;
        renew ahead of expiry if a server answers an expired token without that challenge.
        """
        if self._api_key is None:
            return
        with self._token_lock:  # concurrent requests share one exchange
            if self._session.headers.get("authorization") != rejected:
                return
            url = f"{self._base_url}/token"
            logger.debug("POST %s", url)
            key_id, secret = self._api_key
            try:
                response = self._session.post(
                    url,
                    data={"grant_type": "client_credentials"},
                    # RFC 6749 section 2.3.1: each part is form-encoded before the Basic encoding.
                    auth=(quote_plus(key_id), quote_plus(secret)),
                    timeout=self._timeout,
                    allow_redirects=False,
                    stream=True,
                )
            except requests.RequestException as exc:
                logger.warning("Token request error for %s: %s", url, exc)
                raise TeaConnectionError(str(exc)) from exc
            try:
                self._raise_for_status(response)
                body = _read_json(response, self._max_response_bytes)
            finally:
                response.close()
            access_token = body.get("access_token") if isinstance(body, dict) else None
            token_type = body.get("token_type") if isinstance(body, dict) else None
            if not (access_token and isinstance(access_token, str) and str(token_type).lower() == "bearer"):
                raise TeaValidationError("Invalid /token response: expected a Bearer access_token")
            self._session.headers["authorization"] = f"Bearer {access_token}"

    def download_with_hashes(
        self,
        url: str,
        dest: Path,
        algorithms: list[str] | None = None,
        *,
        max_download_bytes: int | None = None,
        allow_private_ips: bool = False,
        params: dict[str, str] | None = None,
        authenticated: bool = False,
        verify: Callable[[dict[str, str]], None] | None = None,
    ) -> dict[str, str]:
        """Download a file and compute checksums on-the-fly.

        Uses a separate unauthenticated session so that the bearer token
        is not leaked to third-party artifact hosts (CDNs, Maven Central, etc.).
        Redirects are followed manually with SSRF validation at each hop.

        With ``authenticated=True`` the first request goes through the API session
        (credentials, retries) and, like :meth:`get_json`, trusts the configured API
        base without an SSRF check. Every redirect hop still uses the unauthenticated
        session, so credentials never leave the API base, not even on a same-host redirect.

        Args:
            url: Direct download URL. Must be under the API base when ``authenticated``.
            dest: Local file path to write to. Parent directories are created.
            algorithms: Optional list of checksum algorithm names to compute.
            max_download_bytes: Optional maximum download size in bytes.
            params: Optional query parameters for the first request.
            authenticated: Send the first request with the API credentials.
            verify: Called with the digests before the file takes its name; what it raises fails the download.

        Returns:
            Dict mapping algorithm name to hex digest string.

        Raises:
            ValueError: If ``authenticated`` and ``url`` is not under the API base.
            TeaConnectionError: On network failure. ``dest`` changes only when the download succeeds.
            TeaChecksumError: If an unsupported algorithm is requested.
            TeaValidationError: If download exceeds max_download_bytes, fails SSRF check, or a redirect
                downgrades HTTPS to HTTP.
        """
        if authenticated:
            # Dot segments (also percent-encoded) are resolved by urllib3, so they could leave the API base.
            segments = unquote(urlsplit(url).path).split("/")
            if not url.startswith(f"{self._base_url}/") or "." in segments or ".." in segments:
                raise ValueError(f"Authenticated download URL must be under the API base {self._base_url}")
        else:
            _validate_download_url(url, allow_private_ips=allow_private_ips)
        logger.debug("DOWNLOAD %s -> %s", url, dest)
        hashers = _build_hashers(algorithms) if algorithms else {}

        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            with _Session(allow_private_ips=allow_private_ips) as download_session:
                # Follow redirects manually with SSRF validation at each hop
                current_url = url
                session = self._session if authenticated else download_session
                response = None
                try:
                    redirects = 0
                    while True:
                        if session is self._session:
                            response = self._send(current_url, params)
                        else:
                            response = session.get(
                                current_url, params=params, stream=True, timeout=self._timeout, allow_redirects=False
                            )
                        if 300 <= response.status_code < 400:
                            redirects += 1
                            if redirects > _MAX_DOWNLOAD_REDIRECTS:
                                raise TeaConnectionError(f"Too many redirects (max {_MAX_DOWNLOAD_REDIRECTS})")
                            location = response.headers.get("Location")
                            if not location:
                                raise TeaRequestError(f"Redirect without Location header: HTTP {response.status_code}")
                            next_url = _redirect_target(current_url, location)
                            _validate_download_url(next_url, allow_private_ips=allow_private_ips)
                            if urlparse(current_url).scheme == "https" and urlparse(next_url).scheme == "http":
                                raise TeaValidationError(f"Download redirect downgraded HTTPS to HTTP: {next_url}")
                            current_url = next_url
                            session, params = download_session, None
                            response.close()
                            response = None
                            continue
                        break

                    self._raise_for_status(response)

                    downloaded = 0
                    with _replacing(dest) as f:
                        for chunk in response.iter_content(chunk_size=_DOWNLOAD_CHUNK_SIZE):
                            downloaded += len(chunk)
                            if max_download_bytes is not None and downloaded > max_download_bytes:
                                raise TeaValidationError(
                                    f"Download exceeds size limit of {max_download_bytes} bytes; raise it with "
                                    "max_download_bytes (tea-cli: --max-download-bytes)"
                                )
                            f.write(chunk)
                            for h in hashers.values():
                                h.update(chunk)
                        digests = {alg: h.hexdigest() for alg, h in hashers.items()}
                        if verify is not None:
                            verify(digests)
                finally:
                    if response is not None:
                        response.close()
        except (requests.ConnectionError, requests.Timeout) as exc:
            raise TeaConnectionError(str(exc)) from exc
        except requests.RequestException as exc:
            raise TeaConnectionError(f"Download failed: {exc}") from exc

        return digests

    def clear_cache(self) -> None:
        """Clear all cached responses."""
        with self._cache_lock:
            self._cache.clear()

    def close(self) -> None:
        """Close the HTTP session and clear sensitive credentials from memory."""
        self.clear_cache()
        self._api_key = None
        self._session.headers.pop("authorization", None)
        self._session.auth = None
        self._session.cert = None
        self._session.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    @staticmethod
    def _read_error_body(response: requests.Response) -> bytes:
        """Read a bounded prefix of the response body for error messages and TEA error parsing.

        Returns up to ``_ERROR_BODY_PARSE_BYTES`` bytes; callers compare the
        length with ``_ERROR_BODY_SNIPPET_BYTES`` to detect a truncated snippet.
        Falls back to ``response.content`` when the raw stream is empty
        (e.g. already consumed by the transport layer).
        """
        limit = _ERROR_BODY_PARSE_BYTES
        try:
            if response.raw:
                response.raw.decode_content = True
            raw_bytes = response.raw.read(limit) if response.raw else b""
            if not raw_bytes:
                raw_bytes = response.content[:limit]
        except Exception:
            raw_bytes = b""
        return raw_bytes

    @staticmethod
    def _raise_for_status(response: requests.Response) -> None:
        """Map HTTP status codes to typed :mod:`~libtea.exceptions`.

        2xx passes through, 3xx raises :class:`TeaRequestError`,
        401/403 raises :class:`TeaAuthenticationError`, 404 raises
        :class:`TeaNotFoundError`, 5xx raises :class:`TeaServerError`,
        and remaining 4xx codes raise :class:`TeaRequestError`.
        """
        status = response.status_code
        if 200 <= status < 300:
            return
        if 300 <= status < 400:
            raise TeaRequestError(f"Unexpected redirect: HTTP {status}")
        if status in (401, 403):
            logger.warning("Authentication failed: HTTP %d for %s", status, response.url)
            raise TeaAuthenticationError(f"Authentication failed: HTTP {status}")
        if status >= 500:
            raise TeaServerError(f"Server error: HTTP {status}")
        # 4xx: read the bounded body once; the snippet and the TEA error type both come from it.
        # A TEA error is an application/json response (parameters allowed) with the error body.
        raw_bytes = TeaHttpClient._read_error_body(response)
        media_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        error_type = _tea_error_type(raw_bytes) if media_type == "application/json" else None
        if status == 404:
            raise TeaNotFoundError(f"Not found: HTTP {status}", error_type=error_type)
        # Remaining 4xx codes (400, 405-499 excluding 401/403/404)
        limit = _ERROR_BODY_SNIPPET_BYTES
        body_text = raw_bytes.decode("utf-8", errors="replace")[:limit]
        if len(raw_bytes) > limit:
            body_text += " (truncated)"
        msg = f"Client error: HTTP {status}"
        if body_text:
            msg = f"{msg} — {body_text}"
        raise TeaRequestError(msg, error_type=error_type)
