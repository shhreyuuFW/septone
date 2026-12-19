"""Unit tests for DNS-pinned anti-SSRF transport, redirect policy, and safety guardrails."""

from __future__ import annotations

import ipaddress
import ssl
from collections.abc import Iterable, Sequence

import httpcore
import httpx
import pytest
import respx

from septone.core.config import DeploymentMode, SafetyProfile, SeptoneSettings
from septone.core.race_seam import RaceRequest, RaceResponse, RawH2RaceTransport
from septone.core.safety import SafetyProfileGuard, SafetyProfileViolation
from septone.core.transport import (
    AntiSSRFAsyncTransport,
    PinnedAntiSSRFBackend,
    SeptoneAsyncClient,
    SocketOption,
    build_async_client,
)
from septone.security.ssrf import (
    TargetPolicyGuard,
    TargetPolicyViolation,
    normalize_ip_literal,
)


@pytest.mark.parametrize(
    ("raw_host", "expected_canonical"),
    [
        ("2852039166", "169.254.169.254"),
        ("0xa9fea9fe", "169.254.169.254"),
        ("0251.0376.0251.0376", "169.254.169.254"),
        ("169.254.43518", "169.254.169.254"),
        ("2130706433", "127.0.0.1"),
        ("0x7f.0.0.1", "127.0.0.1"),
        ("0177.0.0.1", "127.0.0.1"),
        ("127.1", "127.0.0.1"),
        ("127。0。0。1", "127.0.0.1"),
        ("[::ffff:169.254.169.254]", "::ffff:169.254.169.254"),
    ],
)
def test_normalize_odd_and_mapped_ip_literals(raw_host: str, expected_canonical: str) -> None:
    parsed = normalize_ip_literal(raw_host)
    assert parsed == ipaddress.ip_address(expected_canonical)


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://2852039166/latest/meta-data/",
        "http://0xa9fea9fe/latest/meta-data/",
        "http://0251.0376.0251.0376/latest/meta-data/",
        "http://169.254.43518/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:a9fe:a9fe]/latest/meta-data/",
        "http://[64:ff9b::169.254.169.254]/latest/meta-data/",
        "http://[2002:a9fe:a9fe::1]/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
        "http://metadata.google.internal./computeMetadata/v1/",
        "http://0/admin",
        "file:///etc/passwd",
    ],
)
def test_always_blocked_imds_and_schemes_in_local_cli(blocked_url: str) -> None:
    guard = TargetPolicyGuard(deployment_mode=DeploymentMode.LOCAL_CLI)
    with pytest.raises(TargetPolicyViolation):
        guard.validate_url(blocked_url)


def test_local_cli_vs_team_platform_cidr_policy() -> None:
    local_guard = TargetPolicyGuard(deployment_mode=DeploymentMode.LOCAL_CLI)
    assert local_guard.validate_url("http://127.0.0.1:5002/openapi.json")
    assert local_guard.validate_url("http://172.18.0.2:8080/api")
    assert local_guard.validate_url("http://127。0。0。1:5002/")

    team_guard = TargetPolicyGuard(deployment_mode=DeploymentMode.TEAM_PLATFORM)
    for url in (
        "http://127.0.0.1:5002/",
        "http://127.1/",
        "http://0177.0.0.1/",
        "http://2130706433/",
        "http://10.0.0.5/",
        "http://[::1]/",
    ):
        with pytest.raises(TargetPolicyViolation):
            team_guard.validate_url(url)

    allowlisted_guard = TargetPolicyGuard(
        deployment_mode=DeploymentMode.TEAM_PLATFORM,
        allowed_cidrs=("10.10.0.0/24", "0.0.0.0/0"),
    )
    assert allowlisted_guard.validate_url("http://10.10.0.5/health")
    # Even 0.0.0.0/0 allowlist must NEVER permit cloud IMDS or link-local
    with pytest.raises(TargetPolicyViolation):
        allowlisted_guard.validate_url("http://169.254.169.254/latest/meta-data/")


class _FakeSslObject:
    def selected_alpn_protocol(self) -> str:
        return "http/1.1"


class _FakeAsyncNetworkStream(httpcore.AsyncNetworkStream):
    def __init__(self, response_bytes: bytes) -> None:
        self._chunks = [response_bytes]
        self.closed = False
        self.tls_calls: list[tuple[ssl.SSLContext, str | None]] = []

    async def read(
        self,
        max_bytes: int,
        timeout: float | None = None,  # noqa: ASYNC109
    ) -> bytes:
        if not self._chunks:
            return b""
        return self._chunks.pop(0)

    async def write(
        self,
        buffer: bytes,
        timeout: float | None = None,  # noqa: ASYNC109
    ) -> None:
        return None

    async def aclose(self) -> None:
        self.closed = True

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,  # noqa: ASYNC109
    ) -> httpcore.AsyncNetworkStream:
        self.tls_calls.append((ssl_context, server_hostname))
        return self

    def get_extra_info(self, info: str) -> object:
        if info == "ssl_object":
            return _FakeSslObject()
        return None


class _FakeAsyncNetworkBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, response_bytes: bytes) -> None:
        self.response_bytes = response_bytes
        self.tcp_calls: list[tuple[str, int]] = []
        self.streams: list[_FakeAsyncNetworkStream] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109
        local_address: str | None = None,
        socket_options: Iterable[SocketOption] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self.tcp_calls.append((host, port))
        stream = _FakeAsyncNetworkStream(self.response_bytes)
        self.streams.append(stream)
        return stream

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,  # noqa: ASYNC109
        socket_options: Iterable[SocketOption] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise AssertionError("Should be blocked before reaching inner backend")

    async def sleep(self, seconds: float) -> None:
        return None


async def test_dns_pinning_preserves_tls_sni_and_cert_checks() -> None:
    dns_calls: list[tuple[str, int]] = []

    async def fake_dns(host: str, port: int) -> list[str]:
        dns_calls.append((host, port))
        return ["93.184.216.34"]

    raw_http = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 11\r\n"
        b"\r\n"
        b'{"ok":true}'
    )
    fake_backend = _FakeAsyncNetworkBackend(raw_http)
    settings = SeptoneSettings(
        _env_file=None,
        deployment_mode=DeploymentMode.TEAM_PLATFORM,
        verify_ssl=True,
    )

    async with build_async_client(
        settings,
        resolver=fake_dns,
        network_backend=fake_backend,
        http2=False,
    ) as client:
        resp = await client.get("https://api.example.com/v1/status")

    assert resp.status_code == 200
    assert resp.json() == {"ok": True}
    assert dns_calls == [("api.example.com", 443)]
    # TCP connects to the pinned IP, never re-resolving hostname
    assert fake_backend.tcp_calls == [("93.184.216.34", 443)]
    # TLS SNI & hostname check use the original hostname
    ssl_ctx, sni = fake_backend.streams[0].tls_calls[0]
    assert sni == "api.example.com"
    assert ssl_ctx.check_hostname is True
    assert ssl_ctx.verify_mode == ssl.CERT_REQUIRED


async def test_dns_poisoning_multi_ip_and_unix_socket_blocked() -> None:
    async def poisoned_dns(host: str, port: int) -> list[str]:
        return ["93.184.216.34", "169.254.169.254"]

    guard = TargetPolicyGuard(deployment_mode=DeploymentMode.LOCAL_CLI)
    backend = PinnedAntiSSRFBackend(
        guard,
        inner=_FakeAsyncNetworkBackend(b""),
        resolver=poisoned_dns,
    )

    with pytest.raises(TargetPolicyViolation, match="IMDS"):
        await backend.connect_tcp("evil-rebind.example", 80)

    with pytest.raises(TargetPolicyViolation, match="Unix domain socket"):
        await backend.connect_unix_socket("/var/run/docker.sock")

    # Verify AntiSSRFAsyncTransport closes cleanly when unentered
    transport = AntiSSRFAsyncTransport(policy_guard=guard)
    await transport.aclose()


@pytest.mark.parametrize(
    "redirect_target",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://0xa9fea9fe/latest/meta-data/",
        "file:///etc/passwd",
    ],
)
async def test_redirect_hop_revalidation_blocks_ssrf(redirect_target: str) -> None:
    guard = TargetPolicyGuard(deployment_mode=DeploymentMode.LOCAL_CLI)
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://public.example/start").mock(
            return_value=httpx.Response(302, headers={"Location": redirect_target})
        )
        async with SeptoneAsyncClient(
            policy_guard=guard,
            default_follow_redirects=True,
        ) as client:
            with pytest.raises(TargetPolicyViolation):
                await client.get("https://public.example/start")


async def test_redirect_strips_sensitive_headers_cross_origin_and_enforces_max_hops() -> None:
    guard = TargetPolicyGuard(deployment_mode=DeploymentMode.LOCAL_CLI)
    seen_second_headers: dict[str, str] = {}

    def _capture_second(request: httpx.Request) -> httpx.Response:
        seen_second_headers.update({k.lower(): v for k, v in request.headers.items()})
        return httpx.Response(200, json={"done": True})

    with respx.mock(assert_all_called=True) as mock:
        mock.post("https://a.example/start").mock(
            return_value=httpx.Response(302, headers={"Location": "https://b.example/done"})
        )
        mock.get("https://b.example/done").mock(side_effect=_capture_second)

        async with SeptoneAsyncClient(
            policy_guard=guard,
            max_safe_redirects=3,
            default_follow_redirects=True,
        ) as client:
            resp = await client.post(
                "https://a.example/start",
                headers={
                    "Authorization": "Bearer secret-token",
                    "Cookie": "sid=abc",
                    "X-Trace": "keep-me",
                },
                json={"hello": "world"},
            )

    assert resp.status_code == 200
    assert "authorization" not in seen_second_headers
    assert "cookie" not in seen_second_headers
    assert seen_second_headers.get("x-trace") == "keep-me"

    with respx.mock() as mock:
        mock.get("https://loop.example/hop").mock(
            return_value=httpx.Response(302, headers={"Location": "/hop"})
        )
        async with SeptoneAsyncClient(
            policy_guard=guard,
            max_safe_redirects=2,
            default_follow_redirects=True,
        ) as client:
            with pytest.raises(httpx.TooManyRedirects):
                await client.get("https://loop.example/hop")


def test_safety_profile_guard_and_raw_h2_race_seam() -> None:
    # PASSIVE blocks mutating methods
    post_req = httpx.Request("POST", "https://api.example.com/items", json={"x": 1})
    with pytest.raises(SafetyProfileViolation):
        SafetyProfileGuard.validate_request(post_req, SafetyProfile.PASSIVE)

    # SAFE_ACTIVE blocks destructive SQL in query and body
    sqli_query_req = httpx.Request(
        "GET", "https://api.example.com/search?q=1%3B%20DROP%20TABLE%20users--"
    )
    with pytest.raises(SafetyProfileViolation):
        SafetyProfileGuard.validate_request(sqli_query_req, SafetyProfile.SAFE_ACTIVE)

    sqli_body_req = httpx.Request(
        "POST",
        "https://api.example.com/search",
        json={"q": "x'; TRUNCATE TABLE audit_logs;--"},
    )
    with pytest.raises(SafetyProfileViolation):
        SafetyProfileGuard.validate_request(sqli_body_req, SafetyProfile.SAFE_ACTIVE)

    # SAFE_ACTIVE blocks unowned DELETE unless explicitly marked
    delete_req = httpx.Request("DELETE", "https://api.example.com/items/1")
    with pytest.raises(SafetyProfileViolation):
        SafetyProfileGuard.validate_request(delete_req, SafetyProfile.SAFE_ACTIVE)

    owned_delete_req = httpx.Request(
        "DELETE",
        "https://api.example.com/items/1",
        extensions={"septone_allow_owned_delete": True},
    )
    SafetyProfileGuard.validate_request(owned_delete_req, SafetyProfile.SAFE_ACTIVE)
    SafetyProfileGuard.validate_request(delete_req, SafetyProfile.AGGRESSIVE)

    # RawH2RaceTransport seam enforces AGGRESSIVE profile
    class _DummyRaceTransport(RawH2RaceTransport):
        async def send_synchronized_burst(
            self, requests: Sequence[RaceRequest]
        ) -> list[RaceResponse]:
            self.enforce_aggressive_policy()
            return []

    guard = TargetPolicyGuard(deployment_mode=DeploymentMode.LOCAL_CLI)
    safe_race = _DummyRaceTransport(policy_guard=guard, safety_profile=SafetyProfile.SAFE_ACTIVE)
    with pytest.raises(SafetyProfileViolation):
        safe_race.enforce_aggressive_policy()

    agg_race = _DummyRaceTransport(policy_guard=guard, safety_profile=SafetyProfile.AGGRESSIVE)
    agg_race.enforce_aggressive_policy()
