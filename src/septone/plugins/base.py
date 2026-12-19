"""Base abstractions for Septone security check plugins."""

from __future__ import annotations

from abc import ABC, abstractmethod

import httpx

from septone.core.config import SafetyProfile
from septone.models.finding import Finding
from septone.models.operation import OperationNode, ProtocolType

SAFETY_PROFILE_RANK: dict[SafetyProfile, int] = {
    SafetyProfile.PASSIVE: 0,
    SafetyProfile.SAFE_ACTIVE: 1,
    SafetyProfile.AGGRESSIVE: 2,
}


class CheckPlugin(ABC):
    """Abstract base class for all Septone vulnerability check plugins."""

    rule_id: str
    name: str
    description: str
    min_safety_profile: SafetyProfile
    supported_protocols: frozenset[ProtocolType]

    @abstractmethod
    async def execute(
        self,
        operation: OperationNode,
        client: httpx.AsyncClient,
        safety_profile: SafetyProfile,
    ) -> list[Finding]:
        """Run this check against a single normalized operation."""
