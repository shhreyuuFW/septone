"""Anti-SSRF target policy guard, DNS-pinning helpers, and IP normalization."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import unicodedata
from collections.abc import Sequence
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Protocol
from urllib.parse import urlsplit

from septone.core.config import DeploymentMode

IPAddress = IPv4Address | IPv6Address
IPNetwork = IPv4Network | IPv6Network


class TargetPolicyViolation(PermissionError):
    """Raised when a target hostname, IP, or URL violates anti-SSRF policy."""


class DnsResolver(Protocol):
    """Async DNS resolver protocol returning IP address strings for a host/port."""

    async def __call__(self, host: str, port: int) -> list[str]:
        """Resolve `host` and `port` into candidate IP strings."""


async def default_dns_resolver(host: str, port: int) -> list[str]:
    """Resolve `host` via the active event loop's getaddrinfo."""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(
            host,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise TargetPolicyViolation(f"DNS resolution failed for host '{host}': {exc}") from exc

    seen: set[str] = set()
    ips: list[str] = []
    for _family, _type, _proto, _canonname, sockaddr in infos:
        raw_ip = str(sockaddr[0])
        if raw_ip not in seen:
            seen.add(raw_ip)
            ips.append(raw_ip)
    return ips


_ALWAYS_BLOCKED_IMDS_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("169.254.169.254/32"),  # AWS / GCP / Azure / DO / Oracle IMDS
    ipaddress.ip_network("169.254.170.2/32"),    # AWS ECS task metadata
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud IMDS
    ipaddress.ip_network("192.0.0.192/32"),      # Oracle Cloud legacy IMDS
    ipaddress.ip_network("fd00:ec2::254/128"),   # AWS IPv6 IMDS
)

_ALWAYS_BLOCKED_NONROUTABLE_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("169.254.0.0/16"),  # IPv4 link-local
    ipaddress.ip_network("fe80::/10"),       # IPv6 link-local
    ipaddress.ip_network("0.0.0.0/8"),       # Unspecified / "this network"
    ipaddress.ip_network("::/128"),          # IPv6 unspecified
)

_TEAM_RESTRICTED_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),     # IPv4 loopback
    ipaddress.ip_network("::1/128"),         # IPv6 loopback
    ipaddress.ip_network("10.0.0.0/8"),      # RFC1918
    ipaddress.ip_network("172.16.0.0/12"),   # RFC1918
    ipaddress.ip_network("192.168.0.0/16"),  # RFC1918
    ipaddress.ip_network("fc00::/7"),        # IPv6 ULA
    ipaddress.ip_network("100.64.0.0/10"),   # CGNAT
)

_ALWAYS_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "metadata.tencentyun.com",
    }
)

_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")


def _parse_inet_aton_part(part: str) -> int | None:
    """Parse a single decimal, octal (`0...`), or hex (`0x...`) IPv4 component."""
    if not part:
        return None
    lower = part.lower()
    if lower.startswith("0x"):
        hex_digits = lower[2:]
        if not hex_digits or not all(ch in "0123456789abcdef" for ch in hex_digits):
            return None
        return int(hex_digits, 16)
    if lower.startswith("0") and len(lower) > 1:
        if not all(ch in "01234567" for ch in lower):
            return None
        return int(lower, 8)
    if not lower.isdigit():
        return None
    return int(lower, 10)


def _parse_noncanonical_ipv4(candidate: str) -> IPv4Address | None:
    """Parse POSIX/BSD `inet_aton` non-canonical IPv4 forms (decimal/hex/octal/short)."""
    parts = candidate.split(".")
    if not (1 <= len(parts) <= 4):
        return None

    values: list[int] = []
    for part in parts:
        parsed = _parse_inet_aton_part(part)
        if parsed is None or parsed < 0:
            return None
        values.append(parsed)

    if len(values) == 1:
        val = values[0]
        if val > 0xFFFFFFFF:
            return None
        return IPv4Address(val)

    if len(values) == 2:
        a, b = values
        if a > 0xFF or b > 0xFFFFFF:
            return None
        return IPv4Address((a << 24) | b)

    if len(values) == 3:
        a, b, c = values
        if a > 0xFF or b > 0xFF or c > 0xFFFF:
            return None
        return IPv4Address((a << 24) | (b << 16) | c)

    a, b, c, d = values
    if a > 0xFF or b > 0xFF or c > 0xFF or d > 0xFF:
        return None
    return IPv4Address((a << 24) | (b << 16) | (c << 8) | d)


def normalize_ip_literal(raw_host: str) -> IPAddress | None:
    """Normalize canonical, Unicode-dot, bracketed, zone-ID, or odd IP literals."""
    normalized = unicodedata.normalize("NFKC", raw_host).replace("。", ".").strip().rstrip(".")
    if not normalized:
        return None

    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]

    if "%" in normalized:
        normalized = normalized.split("%", 1)[0]

    try:
        return ipaddress.ip_address(normalized)
    except ValueError:
        return _parse_noncanonical_ipv4(normalized)


def unwrap_ip_addresses(ip: IPAddress) -> tuple[IPAddress, ...]:
    """Return `ip` plus any embedded IPv4 addresses (v4-mapped, 6to4, Teredo, NAT64)."""
    unwrapped: list[IPAddress] = [ip]
    if isinstance(ip, IPv6Address):
        if ip.ipv4_mapped is not None:
            unwrapped.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            unwrapped.append(ip.sixtofour)
        if ip.teredo is not None:
            unwrapped.append(ip.teredo[0])
            unwrapped.append(ip.teredo[1])
        if ip in _NAT64_WELL_KNOWN:
            unwrapped.append(IPv4Address(int(ip) & 0xFFFFFFFF))
    return tuple(dict.fromkeys(unwrapped))


class TargetPolicyGuard:
    """Validates target URLs, hostnames, and resolved IP addresses against anti-SSRF rules."""

    def __init__(
        self,
        *,
        deployment_mode: DeploymentMode = DeploymentMode.LOCAL_CLI,
        allowed_cidrs: Sequence[str] = (),
    ) -> None:
        self.deployment_mode = deployment_mode
        self.allowed_cidrs: tuple[IPNetwork, ...] = tuple(
            ipaddress.ip_network(cidr, strict=False) for cidr in allowed_cidrs
        )

    def _is_explicitly_allowed(self, ip: IPAddress) -> bool:
        return any(
            ip.version == net.version and ip in net for net in self.allowed_cidrs
        )

    def _check_single_ip(self, ip: IPAddress, original: IPAddress) -> None:
        for net in _ALWAYS_BLOCKED_IMDS_NETWORKS:
            if ip.version == net.version and ip in net:
                raise TargetPolicyViolation(
                    f"Blocked cloud metadata/IMDS IP '{original}' (matched '{ip}' in {net})."
                )

        for net in _ALWAYS_BLOCKED_NONROUTABLE_NETWORKS:
            if ip.version == net.version and ip in net:
                raise TargetPolicyViolation(
                    f"Blocked non-routable IP '{original}' (matched '{ip}' in {net})."
                )

        if ip.is_multicast:
            raise TargetPolicyViolation(
                f"Blocked multicast IP '{original}' (matched '{ip}')."
            )

        if self.deployment_mode is DeploymentMode.TEAM_PLATFORM:
            for net in _TEAM_RESTRICTED_NETWORKS:
                if ip.version == net.version and ip in net:
                    if self._is_explicitly_allowed(ip) or self._is_explicitly_allowed(original):
                        return
                    raise TargetPolicyViolation(
                        f"Blocked internal/private IP '{original}' in team-platform mode "
                        f"(matched '{ip}' in {net})."
                    )

            if ip.is_reserved:
                if self._is_explicitly_allowed(ip) or self._is_explicitly_allowed(original):
                    return
                raise TargetPolicyViolation(
                    f"Blocked reserved IP '{original}' in team-platform mode (matched '{ip}')."
                )

    def validate_ip(self, raw_ip: str | IPAddress) -> IPAddress:
        """Validate a single IP string or address object (and all unwrapped forms)."""
        if isinstance(raw_ip, (IPv4Address, IPv6Address)):
            ip_obj: IPAddress = raw_ip
        else:
            parsed = normalize_ip_literal(raw_ip)
            if parsed is None:
                raise TargetPolicyViolation(f"Invalid IP literal: '{raw_ip}'.")
            ip_obj = parsed

        for candidate in unwrap_ip_addresses(ip_obj):
            self._check_single_ip(candidate, ip_obj)
        return ip_obj

    def validate_hostname(self, host: str) -> str:
        """Validate a target hostname or IP literal prior to DNS resolution."""
        cleaned = unicodedata.normalize("NFKC", host).replace("。", ".").strip().rstrip(".")
        if not cleaned:
            raise TargetPolicyViolation("Target hostname cannot be empty.")

        lower = cleaned.lower()
        if lower in _ALWAYS_BLOCKED_HOSTNAMES:
            raise TargetPolicyViolation(f"Blocked metadata hostname: '{host}'.")

        ip_literal = normalize_ip_literal(cleaned)
        if ip_literal is not None:
            self.validate_ip(ip_literal)

        return cleaned

    def validate_url(self, url: str) -> str:
        """Validate URL scheme (`http`/`https`) and host policy before dispatch."""
        try:
            parsed = urlsplit(url)
        except ValueError as exc:
            raise TargetPolicyViolation(f"Malformed URL '{url}': {exc}") from exc

        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise TargetPolicyViolation(
                f"Blocked unsupported URL scheme '{parsed.scheme}'; only http/https are allowed."
            )

        if not parsed.hostname:
            raise TargetPolicyViolation(f"URL '{url}' is missing a target hostname.")

        self.validate_hostname(parsed.hostname)
        return url

    async def resolve_and_validate(
        self,
        host: str,
        port: int,
        *,
        resolver: DnsResolver | None = None,
    ) -> list[IPAddress]:
        """Resolve `host` once and validate every returned IP address."""
        cleaned_host = self.validate_hostname(host)

        ip_literal = normalize_ip_literal(cleaned_host)
        if ip_literal is not None:
            return [self.validate_ip(ip_literal)]

        active_resolver = resolver or default_dns_resolver
        resolved = await active_resolver(cleaned_host, port)
        if not resolved:
            raise TargetPolicyViolation(f"DNS resolution returned no addresses for '{host}'.")

        validated: list[IPAddress] = []
        for raw_ip in resolved:
            validated.append(self.validate_ip(raw_ip))
        return validated
