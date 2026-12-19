"""Dedicated raw HTTP/2 socket seam for single-packet race condition testing (Phase 4)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict, Field

from septone.core.config import SafetyProfile
from septone.core.safety import SafetyProfileViolation
from septone.security.ssrf import DnsResolver, TargetPolicyGuard


class RaceRequest(BaseModel):
    """Normalized request descriptor for synchronized HTTP/2 burst execution."""

    model_config = ConfigDict(frozen=True)

    method: str = "POST"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: bytes = b""


class RaceResponse(BaseModel):
    """Captured response from a single frame-synchronized HTTP/2 stream."""

    model_config = ConfigDict(frozen=True)

    stream_id: int
    status_code: int
    headers: dict[str, str] = Field(default_factory=dict)
    body_preview: str = ""
    elapsed_ms: float = 0.0


class RawH2RaceTransport(ABC):
    """Abstract seam for raw `h2` + `ssl` single-packet race testing.

    Kept separate from `httpx.AsyncClient` because HTTP/2 single-packet attacks
    require holding final END_STREAM frames across streams and flushing them in
    one socket send.
    """

    def __init__(
        self,
        *,
        policy_guard: TargetPolicyGuard,
        safety_profile: SafetyProfile,
        resolver: DnsResolver | None = None,
    ) -> None:
        self.policy_guard = policy_guard
        self.safety_profile = safety_profile
        self.resolver = resolver

    def enforce_aggressive_policy(self) -> None:
        """Ensure synchronized race bursts only run under `aggressive` profile."""
        if self.safety_profile is not SafetyProfile.AGGRESSIVE:
            raise SafetyProfileViolation(
                "Single-packet HTTP/2 race bursts require safety profile 'aggressive'."
            )

    @abstractmethod
    async def send_synchronized_burst(
        self,
        requests: Sequence[RaceRequest],
    ) -> list[RaceResponse]:
        """Dispatch `requests` as a synchronized HTTP/2 stream burst."""
