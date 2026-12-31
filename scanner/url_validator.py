"""URL validation, SSRF protection, and the safe HTTP transport used by WebGuard.

Security model
--------------
WebGuard only talks to public web servers on ports 80 and 443. Every URL is
normalised and every destination is resolved with ``socket.getaddrinfo``.
*All* returned addresses must be publicly routable; if any address is private,
loopback, link-local, reserved, multicast, unspecified, or a cloud metadata
address, the request is refused.

Redirects are never followed automatically. Each redirect target is normalised
and validated before a new connection is made, with a hard limit of five
redirects.

DNS rebinding protection
------------------------
Validating a hostname and then handing the hostname to a normal HTTP client is
not enough: a malicious DNS server can return a public address during the check
and a private address during the real connection. To prevent that, WebGuard
connects to the exact IP address that was resolved and validated. The HTTP
``Host`` header, TLS SNI, and certificate hostname verification still use the
original hostname. This is implemented by a small custom urllib3 connection
pool used through ``requests``:

* ``HTTPConnection._new_conn`` / ``HTTPSConnection._new_conn`` are overridden
  to open the socket to the pinned IP.
* urllib3's HTTPS connection still performs the TLS handshake with
  ``server_hostname`` set to the original hostname, and requests keeps
  certificate verification enabled by default.

If anything about the destination cannot be validated, the code fails closed
and raises an error instead of making the request.

This module is intentionally independent of Flask so it can be unit tested.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection as _Urllib3HTTPConnection
from urllib3.connection import HTTPSConnection as _Urllib3HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool as _Urllib3HTTPConnectionPool
from urllib3.connectionpool import HTTPSConnectionPool as _Urllib3HTTPSConnectionPool
from urllib3.poolmanager import PoolManager as _Urllib3PoolManager

DEFAULT_TIMEOUT = 10.0
DEFAULT_MAX_RESPONSE_SIZE = 5 * 1024 * 1024  # 5 MB
DEFAULT_MAX_REDIRECTS = 5
ALLOWED_SCHEMES = ("http", "https")
ALLOWED_PORTS = (80, 443)
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
USER_AGENT = "WebGuard/1.0 (passive security assessment)"

# Hostnames that should never be accepted even if a DNS server answers them.
_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "broadcasthost",
    "metadata.google.internal",
}
_BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".intranet",
    ".lan",
    ".home.arpa",
)

# Explicitly blocked networks in addition to ipaddress' own properties.
# Cloud metadata endpoints are listed by name so the protection is obvious.
_BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # shared address space
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud metadata
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # includes 169.254.169.254
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("fc00::/7"),  # IPv6 unique-local
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
    ipaddress.ip_network("ff00::/8"),  # IPv6 multicast
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IMDS IPv6
)

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_BAD_SCHEMES = {
    "file",
    "ftp",
    "ftps",
    "javascript",
    "data",
    "mailto",
    "gopher",
    "dict",
    "ldap",
    "ws",
    "wss",
    "telnet",
    "ssh",
}


class URLValidationError(ValueError):
    """The submitted URL is malformed or is not allowed."""


class BlockedDestinationError(URLValidationError):
    """The URL resolves to an address WebGuard must not contact."""


class SafeRequestError(Exception):
    """A request could not be completed safely."""

    def __init__(self, message: str, kind: str = "request") -> None:
        super().__init__(message)
        self.kind = kind


class RedirectLimitError(SafeRequestError):
    """The server redirected more often than WebGuard permits."""


@dataclass
class SafeResponse:
    """A minimal, safely captured HTTP response.

    Only response headers and an optional size-limited body are retained. The
    scanner modules never store cookie values or full page content in the
    database or reports.
    """

    url: str
    final_url: str
    status_code: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    truncated: bool = False
    redirects: list[dict] = field(default_factory=list)

    def header(self, name: str, default: str | None = None) -> str | None:
        """Return the first header matching ``name`` (case-insensitive)."""
        target = name.lower()
        for key, value in self.headers:
            if key.lower() == target:
                return value
        return default

    def get_all(self, name: str) -> list[str]:
        """Return every value for a header (case-insensitive)."""
        target = name.lower()
        return [value for key, value in self.headers if key.lower() == target]


# ---------------------------------------------------------------------------
# URL parsing and validation
# ---------------------------------------------------------------------------


def _looks_like_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _format_host(host: str) -> str:
    """Bracket IPv6 literals for use in a URL authority."""
    if ":" in host:
        return f"[{host}]"
    return host


def normalize_url(raw_url: str) -> str:
    """Validate and normalise a user-supplied URL without performing DNS.

    Rules:
      * HTTP and HTTPS only.
      * A missing scheme becomes ``https://``.
      * No embedded credentials, control characters, backslashes, or whitespace.
      * Ports are restricted to 80 and 443.
      * Hostnames must be valid DNS names or public IP literals; localhost and
        internal-only names are rejected.
      * Fragments are removed; empty paths become ``/``.

    Raises:
        URLValidationError: if the URL is not acceptable.
    """
    if not isinstance(raw_url, str):
        raise URLValidationError("Please enter a website URL as text.")

    text = raw_url.strip()
    if not text:
        raise URLValidationError("Please enter a website URL.")
    if len(text) > 2048:
        raise URLValidationError("The URL is too long (maximum 2048 characters).")

    if any(ch.isspace() for ch in text) or any(ord(ch) < 32 for ch in text):
        raise URLValidationError("The URL contains spaces or invalid control characters.")
    if "\\" in text:
        raise URLValidationError("The URL contains an invalid backslash character.")

    if not _SCHEME_RE.match(text):
        guessed = text.split(":", 1)[0].lower() if ":" in text else ""
        if guessed in _BAD_SCHEMES:
            raise URLValidationError("Only HTTP and HTTPS URLs are allowed.")
        if text.startswith("//"):
            text = "https:" + text
        else:
            text = "https://" + text

    try:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise URLValidationError("The URL is malformed.") from exc

    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError("Only HTTP and HTTPS URLs are allowed.")
    if not parts.netloc or not hostname:
        raise URLValidationError("The URL must include a valid hostname.")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise URLValidationError("URLs containing embedded credentials are not allowed.")
    if "%" in hostname:
        raise URLValidationError("IPv6 zone identifiers and encoded hostnames are not allowed.")
    if port is not None and port not in ALLOWED_PORTS:
        raise URLValidationError("Only ports 80 (HTTP) and 443 (HTTPS) are allowed.")

    host = hostname.rstrip(".").lower()
    if not host:
        raise URLValidationError("The URL must include a valid hostname.")

    ip = _looks_like_ip(host)
    if ip is not None:
        # A literal IP is validated immediately; no DNS is involved.
        _assert_public_ip(ip)
        ascii_host = str(ip)
    else:
        try:
            ascii_host = host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise URLValidationError("The hostname is not valid.") from exc
        _validate_hostname(ascii_host)

    default_port = 443 if scheme == "https" else 80
    authority = _format_host(ascii_host)
    if port is not None and port != default_port:
        authority = f"{authority}:{port}"

    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if not path.startswith("/"):
        path = "/" + path
    query = quote(parts.query, safe="=&?/:@!$'()*+,;%-._~")

    normalized = urlunsplit((scheme, authority, path, query, ""))
    if len(normalized) > 2048:
        raise URLValidationError("The URL is too long (maximum 2048 characters).")
    return normalized


def _validate_hostname(host: str) -> None:
    """Validate an ASCII DNS hostname and reject internal-only names."""
    if len(host) > 253:
        raise URLValidationError("The hostname is too long.")
    if host in _BLOCKED_HOSTNAMES or host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise URLValidationError("Localhost and internal hostnames are not allowed.")
    if "." not in host:
        raise URLValidationError("Please enter a full public domain name.")
    labels = host.split(".")
    if any(not _LABEL_RE.match(label) for label in labels):
        raise URLValidationError("The hostname contains invalid characters.")
    if labels[-1].isdigit():
        raise URLValidationError("The hostname is not a valid public domain name.")


def _assert_public_ip(address: str | ipaddress._BaseAddress) -> None:
    """Raise if an address is not a publicly routable unicast address."""
    try:
        ip = (
            address
            if isinstance(address, (ipaddress.IPv4Address, ipaddress.IPv6Address))
            else ipaddress.ip_address(str(address).split("%", 1)[0])
        )
    except ValueError as exc:
        raise BlockedDestinationError("The target address is not valid.") from exc

    # Treat IPv4-mapped IPv6 addresses as their underlying IPv4 address.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if any(ip in network for network in _BLOCKED_NETWORKS):
        raise BlockedDestinationError(
            "The target resolves to a private, internal, or restricted address."
        )
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or not ip.is_global
    ):
        raise BlockedDestinationError(
            "Only publicly routable website addresses can be scanned."
        )


def resolve_public_host(host: str, port: int = 443) -> list[str]:
    """Resolve ``host`` and return its addresses only if all are public.

    Every address returned by :func:`socket.getaddrinfo` is checked. Rejecting
    the complete result when any answer is non-public is a deliberate
    fail-closed choice against split-horizon and rebinding DNS tricks.
    """
    if port not in ALLOWED_PORTS:
        raise URLValidationError("Only ports 80 (HTTP) and 443 (HTTPS) are allowed.")

    clean_host = host.rstrip(".").lower()
    if not clean_host:
        raise URLValidationError("The URL must include a valid hostname.")

    literal = _looks_like_ip(clean_host)
    if literal is not None:
        _assert_public_ip(literal)
        return [str(literal)]

    if clean_host in _BLOCKED_HOSTNAMES or clean_host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise URLValidationError("Localhost and internal hostnames are not allowed.")

    try:
        results = socket.getaddrinfo(
            clean_host,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except (socket.gaierror, OSError) as exc:
        raise URLValidationError("The target hostname could not be resolved.") from exc

    addresses: list[str] = []
    for result in results:
        sockaddr = result[4]
        if not sockaddr:
            continue
        address = str(sockaddr[0]).split("%", 1)[0]
        if address not in addresses:
            addresses.append(address)

    if not addresses:
        raise URLValidationError("The target hostname did not resolve to any address.")

    # Validate *all* answers. One internal address blocks the whole request.
    parsed: list[ipaddress._BaseAddress] = []
    for address in addresses:
        try:
            parsed.append(ipaddress.ip_address(address))
        except ValueError as exc:
            raise BlockedDestinationError("The target resolved to an invalid address.") from exc
    for address in parsed:
        _assert_public_ip(address)

    return [str(address) for address in parsed]


def validate_public_url(raw_url: str) -> str:
    """Normalise a URL and verify that it resolves only to public addresses.

    This is the entry point used by the Flask application before a scan starts.
    The individual scanner modules call ``safe_request`` again, so DNS is
    re-checked for every request and every redirect.
    """
    normalized = normalize_url(raw_url)
    parts = urlsplit(normalized)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if not parts.hostname:
        raise URLValidationError("The URL must include a valid hostname.")
    resolve_public_host(parts.hostname, port)
    return normalized


def origin_for_scheme(url: str, scheme: str) -> str:
    """Return the origin (scheme + host + "/") for a normalised URL."""
    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError("Only HTTP and HTTPS URLs are allowed.")
    parts = urlsplit(url)
    if not parts.hostname:
        raise URLValidationError("The URL must include a valid hostname.")
    return urlunsplit((scheme, _format_host(parts.hostname), "/", "", ""))


def port_for_url(url: str) -> int:
    """Return the explicit or default port for a URL."""
    parts = urlsplit(url)
    return parts.port or (443 if parts.scheme == "https" else 80)


# ---------------------------------------------------------------------------
# Pinned connections and requests transport
# ---------------------------------------------------------------------------


def _create_pinned_socket(pinned_ip: str, port: int, timeout: float) -> socket.socket:
    """Open a TCP socket to an already-validated IP address."""
    return socket.create_connection((pinned_ip, port), timeout=timeout)


class _PinnedHTTPConnection(_Urllib3HTTPConnection):
    """urllib3 HTTP connection that connects to a pre-validated IP."""

    pinned_ip: str | None = None

    def _new_conn(self) -> socket.socket:
        if self.pinned_ip is None:
            # This should never happen through the safe adapter. Refuse rather
            # than silently performing a second DNS lookup.
            raise OSError("Refusing to connect without a validated IP address.")
        return _create_pinned_socket(self.pinned_ip, self.port, self.timeout)


class _PinnedHTTPSConnection(_Urllib3HTTPSConnection):
    """HTTPS connection pinned to an IP while keeping normal SNI/verification.

    urllib3's normal ``connect`` wraps the raw socket using ``self.host`` as
    ``server_hostname``. Only the raw TCP destination is replaced here.
    """

    pinned_ip: str | None = None

    def _new_conn(self) -> socket.socket:
        if self.pinned_ip is None:
            raise OSError("Refusing to connect without a validated IP address.")
        return _create_pinned_socket(self.pinned_ip, self.port, self.timeout)


class _PinnedHTTPConnectionPool(_Urllib3HTTPConnectionPool):
    def __init__(self, host: str, port: int | None = None, pinned_ip: str | None = None, **kwargs) -> None:
        self.pinned_ip = pinned_ip
        super().__init__(host, port=port, **kwargs)

    def _new_conn(self):
        connection = super()._new_conn()
        connection.pinned_ip = self.pinned_ip
        return connection


class _PinnedHTTPSConnectionPool(_Urllib3HTTPSConnectionPool):
    def __init__(self, host: str, port: int | None = None, pinned_ip: str | None = None, **kwargs) -> None:
        self.pinned_ip = pinned_ip
        super().__init__(host, port=port, **kwargs)

    def _new_conn(self):
        connection = super()._new_conn()
        connection.pinned_ip = self.pinned_ip
        return connection


class _PinnedPoolManager(_Urllib3PoolManager):
    """Pool manager that injects the validated IP into every new pool."""

    def __init__(self, pinned_ip: str, **kwargs) -> None:
        self.pinned_ip = pinned_ip
        super().__init__(**kwargs)
        self.pool_classes_by_scheme = {
            "http": _PinnedHTTPConnectionPool,
            "https": _PinnedHTTPSConnectionPool,
        }

    def _new_pool(self, scheme, host, port, request_context=None):
        if request_context is None:
            request_context = self.connection_pool_kw.copy()
        request_context["pinned_ip"] = self.pinned_ip
        return super()._new_pool(scheme, host, port, request_context)


class _PinnedHTTPAdapter(HTTPAdapter):
    """requests adapter that only opens sockets to one validated IP."""

    def __init__(self, pinned_ip: str, **kwargs) -> None:
        self.pinned_ip = pinned_ip
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        self.poolmanager = _PinnedPoolManager(
            self.pinned_ip,
            num_pools=connections,
            maxsize=maxsize,
            block=block,
            **pool_kwargs,
        )


def _create_pinned_session(pinned_ip: str) -> requests.Session:
    """Create a one-shot requests session with proxies and retries disabled."""
    session = requests.Session()
    session.trust_env = False  # never use HTTP_PROXY / HTTPS_PROXY
    session.proxies = {}
    adapter = _PinnedHTTPAdapter(pinned_ip, max_retries=0)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def _request_once(
    url: str,
    pinned_ip: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_response_size: int = DEFAULT_MAX_RESPONSE_SIZE,
    read_body: bool = True,
) -> SafeResponse:
    """Make exactly one HTTP request, without following redirects."""
    session = _create_pinned_session(pinned_ip)
    response = None
    try:
        response = session.get(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "*/*",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
            timeout=(timeout, timeout),
            allow_redirects=False,
            stream=True,
            verify=True,
        )
        status_code = response.status_code
        header_items = [(key, value) for key, value in response.raw.headers.items()]
        has_location = any(
            key.lower() == "location" for key, _ in header_items
        )
        body = b""
        truncated = False

        # Redirect bodies are not needed and can be large. Skip them.
        should_read_body = read_body and not (
            status_code in REDIRECT_STATUSES and has_location
        )
        if should_read_body:
            remaining = max(0, int(max_response_size))
            chunks: list[bytes] = []
            while remaining > 0:
                chunk = response.raw.read(min(65536, remaining), decode_content=False)
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            body = b"".join(chunks)
            if remaining == 0:
                extra = response.raw.read(1, decode_content=False)
                truncated = bool(extra)

        return SafeResponse(
            url=url,
            final_url=url,
            status_code=status_code,
            headers=header_items,
            body=body,
            truncated=truncated,
            redirects=[],
        )
    finally:
        if response is not None:
            response.close()
        session.cookies.clear()
        session.close()


def safe_request(
    raw_url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    max_response_size: int = DEFAULT_MAX_RESPONSE_SIZE,
    read_body: bool = True,
    follow_redirects: bool = True,
) -> SafeResponse:
    """Perform a GET request with SSRF-safe URL validation and redirects.

    The function:
      1. normalises and validates the URL,
      2. resolves every destination and rejects non-public addresses,
      3. connects to the exact validated IP (DNS rebinding protection),
      4. validates each redirect target before following it,
      5. enforces a maximum of ``max_redirects`` redirects,
      6. applies a 10 second socket timeout and a 5 MB response limit.

    Raises:
        URLValidationError: for malformed or blocked URLs/destinations.
        SafeRequestError: for connection, TLS, timeout, or HTTP errors.
    """
    current_url = normalize_url(raw_url)
    redirects: list[dict] = []
    max_redirects = max(0, int(max_redirects))

    while True:
        parts = urlsplit(current_url)
        host = parts.hostname
        if not host:
            raise URLValidationError("The URL must include a valid hostname.")
        port = parts.port or (443 if parts.scheme == "https" else 80)

        addresses = resolve_public_host(host, port)
        pinned_ip = addresses[0]

        try:
            response = _request_once(
                current_url,
                pinned_ip,
                timeout=timeout,
                max_response_size=max_response_size,
                read_body=read_body,
            )
        except URLValidationError:
            raise
        except requests.exceptions.SSLError as exc:
            raise SafeRequestError(
                "The server's TLS certificate could not be verified.", kind="tls"
            ) from exc
        except requests.exceptions.Timeout as exc:
            raise SafeRequestError("The request timed out.", kind="timeout") from exc
        except requests.exceptions.ConnectionError as exc:
            raise SafeRequestError("Could not connect to the target website.", kind="connection") from exc
        except requests.exceptions.RequestException as exc:
            raise SafeRequestError("The website returned an invalid HTTP response.", kind="http") from exc
        except OSError as exc:
            raise SafeRequestError("A network error occurred while contacting the website.", kind="connection") from exc

        response.redirects = list(redirects)
        response.final_url = current_url

        if not follow_redirects or response.status_code not in REDIRECT_STATUSES:
            return response

        location = response.header("Location")
        if not location:
            return response

        if len(redirects) >= max_redirects:
            raise RedirectLimitError(
                f"Too many redirects (maximum {max_redirects}).", kind="redirect"
            )

        next_url = normalize_url(urljoin(current_url, location.strip()))
        redirects.append(
            {
                "from": current_url,
                "status": response.status_code,
                "to": next_url,
            }
        )
        current_url = next_url
