"""DNS-pinning anti-SSRF async transport and redirect-safe HTTP client."""

from __future__ import annotations

import contextlib
import ssl
from collections.abc import AsyncIterable, AsyncIterator, Iterable, Iterator
from types import TracebackType
from urllib.parse import urljoin, urlsplit

import certifi
import httpcore
import httpx
from httpx._client import USE_CLIENT_DEFAULT, UseClientDefault
from httpx._types import AuthTypes

from septone.core.config import SafetyProfile, SeptoneSettings
from septone.core.safety import SafetyProfileGuard
from septone.security.ssrf import DnsResolver, TargetPolicyGuard, TargetPolicyViolation

_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_SENSITIVE_CROSS_ORIGIN_HEADERS: tuple[str, ...] = (
    "authorization",
    "cookie",
    "proxy-authorization",
)
_BODY_DROP_HEADERS: tuple[str, ...] = (
    "content-length",
    "content-type",
    "transfer-encoding",
)

SocketOption = (
    tuple[int, int, int]
    | tuple[int, int, bytes | bytearray]
    | tuple[int, int, None, int]
)


def build_ssl_context(verify: bool) -> ssl.SSLContext:
    """Build an SSLContext enforcing SNI and hostname verification when `verify=True`."""
    if verify:
        context = ssl.create_default_context(cafile=certifi.where())
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return context

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


@contextlib.contextmanager
def _map_httpcore_exceptions() -> Iterator[None]:
    exc_map: tuple[tuple[type[Exception], type[httpx.HTTPError]], ...] = (
        (httpcore.ConnectTimeout, httpx.ConnectTimeout),
        (httpcore.ReadTimeout, httpx.ReadTimeout),
        (httpcore.WriteTimeout, httpx.WriteTimeout),
        (httpcore.PoolTimeout, httpx.PoolTimeout),
        (httpcore.TimeoutException, httpx.TimeoutException),
        (httpcore.ConnectError, httpx.ConnectError),
        (httpcore.ReadError, httpx.ReadError),
        (httpcore.WriteError, httpx.WriteError),
        (httpcore.ProxyError, httpx.ProxyError),
        (httpcore.NetworkError, httpx.NetworkError),
        (httpcore.UnsupportedProtocol, httpx.UnsupportedProtocol),
        (httpcore.LocalProtocolError, httpx.LocalProtocolError),
        (httpcore.RemoteProtocolError, httpx.RemoteProtocolError),
        (httpcore.ProtocolError, httpx.ProtocolError),
    )
    try:
        yield
    except Exception as exc:
        for src_exc, dst_exc in exc_map:
            if isinstance(exc, src_exc):
                raise dst_exc(str(exc)) from exc
        raise


class PinnedAntiSSRFBackend(httpcore.AsyncNetworkBackend):
    """Network backend that resolves DNS once, validates all IPs, and pins the TCP target."""

    def __init__(
        self,
        policy_guard: TargetPolicyGuard,
        *,
        inner: httpcore.AsyncNetworkBackend | None = None,
        resolver: DnsResolver | None = None,
    ) -> None:
        self._policy_guard = policy_guard
        self._inner: httpcore.AsyncNetworkBackend = inner or httpcore.AnyIOBackend()
        self._resolver = resolver

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109
        local_address: str | None = None,
        socket_options: Iterable[SocketOption] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        pinned_ips = await self._policy_guard.resolve_and_validate(
            host,
            port,
            resolver=self._resolver,
        )
        return await self._inner.connect_tcp(
            host=str(pinned_ips[0]),
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,  # noqa: ASYNC109
        socket_options: Iterable[SocketOption] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise TargetPolicyViolation(
            "Unix domain socket connections are blocked by anti-SSRF policy."
        )

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _HttpcoreResponseStream(httpx.AsyncByteStream):
    """Adapts an httpcore AsyncIterable byte stream to httpx.AsyncByteStream."""

    def __init__(self, stream: AsyncIterable[bytes]) -> None:
        self._stream = stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        with _map_httpcore_exceptions():
            async for chunk in self._stream:
                yield chunk

    async def aclose(self) -> None:
        aclose = getattr(self._stream, "aclose", None)
        if callable(aclose):
            await aclose()


class AntiSSRFAsyncTransport(httpx.AsyncBaseTransport):
    """`httpx.AsyncBaseTransport` enforcing safety profile, URL policy, and DNS pinning."""

    def __init__(
        self,
        *,
        policy_guard: TargetPolicyGuard,
        safety_profile: SafetyProfile = SafetyProfile.SAFE_ACTIVE,
        verify_ssl: bool = True,
        http2: bool = True,
        limits: httpx.Limits | None = None,
        resolver: DnsResolver | None = None,
        network_backend: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        self.policy_guard = policy_guard
        self.safety_profile = safety_profile
        active_limits = limits or httpx.Limits(max_connections=100, max_keepalive_connections=20)
        backend = PinnedAntiSSRFBackend(
            policy_guard,
            inner=network_backend,
            resolver=resolver,
        )
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=build_ssl_context(verify_ssl),
            max_connections=active_limits.max_connections,
            max_keepalive_connections=active_limits.max_keepalive_connections,
            keepalive_expiry=active_limits.keepalive_expiry,
            http1=True,
            http2=http2,
            network_backend=backend,
        )

    async def __aenter__(self) -> AntiSSRFAsyncTransport:
        await self._pool.__aenter__()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None = None,
        exc_value: BaseException | None = None,
        traceback: TracebackType | None = None,
    ) -> None:
        with _map_httpcore_exceptions():
            await self._pool.__aexit__(exc_type, exc_value, traceback)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        SafetyProfileGuard.validate_request(request, self.safety_profile)
        self.policy_guard.validate_url(str(request.url))

        extensions = dict(request.extensions)
        if "sni_hostname" not in extensions and request.url.host:
            extensions["sni_hostname"] = request.url.host

        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=extensions,
        )

        with _map_httpcore_exceptions():
            resp = await self._pool.handle_async_request(req)

        stream = resp.stream
        assert isinstance(stream, AsyncIterable)  # noqa: S101
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_HttpcoreResponseStream(stream),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


class SeptoneAsyncClient(httpx.AsyncClient):
    """`httpx.AsyncClient` with safety-profile enforcement and manual redirect re-validation."""

    def __init__(
        self,
        *,
        policy_guard: TargetPolicyGuard,
        safety_profile: SafetyProfile = SafetyProfile.SAFE_ACTIVE,
        max_safe_redirects: int = 5,
        default_follow_redirects: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 15.0,
        verify: bool | ssl.SSLContext = True,
    ) -> None:
        active_transport = transport or AntiSSRFAsyncTransport(
            policy_guard=policy_guard,
            safety_profile=safety_profile,
            verify_ssl=bool(verify),
        )
        super().__init__(
            transport=active_transport,
            timeout=timeout,
            verify=verify,
            follow_redirects=False,
        )
        self.policy_guard = policy_guard
        self.safety_profile = safety_profile
        self.max_safe_redirects = max_safe_redirects
        self.default_follow_redirects = default_follow_redirects

    async def send(
        self,
        request: httpx.Request,
        *,
        stream: bool = False,
        auth: AuthTypes | UseClientDefault | None = USE_CLIENT_DEFAULT,
        follow_redirects: bool | UseClientDefault = USE_CLIENT_DEFAULT,
    ) -> httpx.Response:
        should_follow = (
            self.default_follow_redirects
            if isinstance(follow_redirects, UseClientDefault)
            else follow_redirects
        )

        current_request = request
        history: list[httpx.Response] = []

        while True:
            SafetyProfileGuard.validate_request(current_request, self.safety_profile)
            self.policy_guard.validate_url(str(current_request.url))

            response = await super().send(
                current_request,
                stream=stream,
                auth=auth,
                follow_redirects=False,
            )

            location = response.headers.get("location")
            if (
                not should_follow
                or response.status_code not in _REDIRECT_STATUS_CODES
                or not location
            ):
                if history:
                    response.history = history
                return response

            await response.aclose()
            history.append(response)
            if len(history) > self.max_safe_redirects:
                raise httpx.TooManyRedirects(
                    f"Exceeded maximum safe redirects ({self.max_safe_redirects}).",
                    request=current_request,
                )

            current_url = str(current_request.url)
            next_url = urljoin(current_url, location)
            self.policy_guard.validate_url(next_url)

            next_headers = current_request.headers.copy()
            next_headers.pop("host", None)

            cur_parts = urlsplit(current_url)
            next_parts = urlsplit(next_url)
            if (cur_parts.scheme.lower(), cur_parts.netloc.lower()) != (
                next_parts.scheme.lower(),
                next_parts.netloc.lower(),
            ):
                for header_name in _SENSITIVE_CROSS_ORIGIN_HEADERS:
                    next_headers.pop(header_name, None)

            method = current_request.method.upper()
            next_content: bytes | None = None
            if (response.status_code == 303 and method != "HEAD") or (
                response.status_code in {301, 302} and method == "POST"
            ):
                next_method = "GET"
                for header_name in _BODY_DROP_HEADERS:
                    next_headers.pop(header_name, None)
            else:
                next_method = method
                try:
                    raw_body = current_request.content
                except httpx.RequestNotRead:
                    raw_body = b""
                if raw_body:
                    next_content = raw_body

            current_request = self.build_request(
                method=next_method,
                url=next_url,
                headers=next_headers,
                content=next_content,
                extensions=dict(current_request.extensions),
            )


def build_async_client(
    settings: SeptoneSettings,
    *,
    resolver: DnsResolver | None = None,
    network_backend: httpcore.AsyncNetworkBackend | None = None,
    http2: bool = True,
    follow_redirects: bool = False,
) -> SeptoneAsyncClient:
    """Create a configured `SeptoneAsyncClient` from `SeptoneSettings`."""
    policy_guard = TargetPolicyGuard(
        deployment_mode=settings.deployment_mode,
        allowed_cidrs=settings.allowed_cidrs,
    )
    transport = AntiSSRFAsyncTransport(
        policy_guard=policy_guard,
        safety_profile=settings.safety_profile,
        verify_ssl=settings.verify_ssl,
        http2=http2,
        limits=httpx.Limits(
            max_connections=max(20, settings.max_concurrency * 2),
            max_keepalive_connections=settings.max_concurrency,
        ),
        resolver=resolver,
        network_backend=network_backend,
    )
    return SeptoneAsyncClient(
        policy_guard=policy_guard,
        safety_profile=settings.safety_profile,
        max_safe_redirects=settings.max_redirects,
        default_follow_redirects=follow_redirects,
        transport=transport,
        timeout=settings.request_timeout_seconds,
        verify=settings.verify_ssl,
    )
