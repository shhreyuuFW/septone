"""Canonical operation graph models shared across all protocol adapters."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Any
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, Field


class ProtocolType(StrEnum):
    """Supported API protocols normalized into the OperationGraph."""

    REST = "rest"
    GRAPHQL = "graphql"
    GRPC = "grpc"
    WEBSOCKET = "websocket"
    SSE = "sse"
    WEBHOOK = "webhook"
    SOAP = "soap"
    LLM_MCP = "llm_mcp"


class ParameterLocation(StrEnum):
    """Normalized location of an operation parameter."""

    PATH = "path"
    QUERY = "query"
    HEADER = "header"
    COOKIE = "cookie"
    BODY = "body"


class ParameterSpec(BaseModel):
    """Typed specification of an operation parameter."""

    model_config = ConfigDict(frozen=True)

    name: str
    location: ParameterLocation
    required: bool = False
    schema_type: str = "string"
    schema_format: str | None = None
    enum_values: tuple[Any, ...] = ()
    default: Any = None
    nullable: bool = False
    example: Any = None


_PATH_PARAM_RE = re.compile(r"\{([^}]+)\}")
_FORMAT_PATH_DEFAULTS: dict[str, str] = {
    "uuid": "00000000-0000-4000-8000-000000000001",
    "email": "user@example.test",
    "date": "2026-01-01",
    "date-time": "2026-01-01T00:00:00Z",
}


class OperationNode(BaseModel):
    """Single normalized API operation (endpoint, GraphQL field, RPC, etc.)."""

    model_config = ConfigDict(frozen=True)

    operation_id: str
    protocol: ProtocolType = ProtocolType.REST
    method: str
    path: str
    base_url: str
    summary: str = ""
    parameters: tuple[ParameterSpec, ...] = ()
    requires_auth: bool = False
    security_schemes: tuple[str, ...] = ()
    request_body_content_type: str | None = None
    request_body_schema: dict[str, Any] | None = None
    request_body_example: Any = None
    request_body_required: bool = False
    response_status_codes: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    deprecated: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)

    def resolved_path(self, seed_values: dict[str, str] | None = None) -> str:
        """Substitute `{param}` path templates with seed, example, default, enum, or format."""
        param_map = {
            param.name: param
            for param in self.parameters
            if param.location is ParameterLocation.PATH
        }

        def _replace(match: re.Match[str]) -> str:
            name = match.group(1)
            raw_val: str
            if seed_values and name in seed_values:
                raw_val = str(seed_values[name])
            else:
                spec = param_map.get(name)
                if spec is None:
                    raw_val = "septone-probe"
                elif spec.example is not None:
                    raw_val = str(spec.example)
                elif spec.default is not None:
                    raw_val = str(spec.default)
                elif spec.enum_values:
                    raw_val = str(spec.enum_values[0])
                elif spec.schema_format and spec.schema_format.lower() in _FORMAT_PATH_DEFAULTS:
                    raw_val = _FORMAT_PATH_DEFAULTS[spec.schema_format.lower()]
                else:
                    schema_type = spec.schema_type.lower()
                    if schema_type in {"integer", "number"}:
                        raw_val = "1"
                    elif schema_type == "boolean":
                        raw_val = "true"
                    else:
                        raw_val = "septone-probe"
            return quote(raw_val, safe="")

        return _PATH_PARAM_RE.sub(_replace, self.path)


class OperationGraph(BaseModel):
    """Normalized attack surface graph produced by discovery loaders and adapters."""

    target_name: str = ""
    base_url: str
    operations: list[OperationNode] = Field(default_factory=list)
    source: str = "openapi"
