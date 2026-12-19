"""Unit tests for the Septone OpenAPI loader and OperationNode path resolution."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
import yaml

from septone.discovery.openapi import (
    MAX_SPEC_BYTES,
    OpenAPILoadError,
    load_openapi_from_file,
    load_openapi_from_url,
    parse_openapi_spec,
)
from septone.models.operation import OperationNode, ParameterLocation, ParameterSpec


def _sample_openapi3_spec() -> dict[str, Any]:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Sample API", "version": "1.0.0"},
        "servers": [{"url": "https://api.example.test/v1"}],
        "security": [{"bearerAuth": []}],
        "components": {
            "parameters": {
                "UserIdParam": {
                    "name": "user_id",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "integer", "example": 42},
                }
            }
        },
        "paths": {
            "/users/{user_id}": {
                "get": {
                    "operationId": "getUser",
                    "parameters": [{"$ref": "#/components/parameters/UserIdParam"}],
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/public/health": {
                "get": {
                    "operationId": "healthCheck",
                    "security": [],
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/optional-auth": {
                "get": {
                    "operationId": "optionalAuth",
                    "security": [{}, {"bearerAuth": []}],
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }


def test_parse_openapi3_security_inheritance_and_refs() -> None:
    graph = parse_openapi_spec(_sample_openapi3_spec())
    assert graph.target_name == "Sample API"
    assert graph.base_url == "https://api.example.test/v1"
    assert len(graph.operations) == 3

    by_id = {op.operation_id: op for op in graph.operations}
    get_user = by_id["getUser"]
    assert get_user.requires_auth is True
    assert get_user.security_schemes == ("bearerAuth",)
    assert get_user.resolved_path() == "/users/42"
    assert get_user.resolved_path({"user_id": "99"}) == "/users/99"

    assert by_id["healthCheck"].requires_auth is False
    assert by_id["optionalAuth"].requires_auth is False
    assert by_id["optionalAuth"].security_schemes == ("bearerAuth",)


def test_swagger2_base_url_inference() -> None:
    swagger = {
        "swagger": "2.0",
        "info": {"title": "Legacy Swagger", "version": "2.0"},
        "schemes": ["http"],
        "host": "localhost:5002",
        "basePath": "/api",
        "paths": {
            "/items/{flag}/{slug}": {
                "get": {
                    "parameters": [
                        {"name": "flag", "in": "path", "type": "boolean"},
                        {"name": "slug", "in": "path", "type": "string"},
                    ],
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    graph = parse_openapi_spec(swagger)
    assert graph.base_url == "http://localhost:5002/api"
    assert graph.operations[0].resolved_path() == "/items/true/septone-probe"


def test_load_openapi_from_json_and_yaml_files(tmp_path: Path) -> None:
    spec = _sample_openapi3_spec()
    json_file = tmp_path / "openapi.json"
    yaml_file = tmp_path / "openapi.yaml"
    json_file.write_text(json.dumps(spec), encoding="utf-8")
    yaml_file.write_text(yaml.safe_dump(spec), encoding="utf-8")

    graph_json = load_openapi_from_file(json_file)
    graph_yaml = load_openapi_from_file(yaml_file)
    assert len(graph_json.operations) == 3
    assert len(graph_yaml.operations) == 3


async def test_load_openapi_from_url_with_fallback_origin() -> None:
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "No Servers Spec", "version": "1.0.0"},
        "paths": {"/ping": {"get": {"responses": {"200": {"description": "pong"}}}}},
    }
    with respx.mock(assert_all_called=True) as mock:
        mock.get("http://vampi.local:5002/openapi.json").mock(
            return_value=httpx.Response(200, json=spec)
        )
        async with httpx.AsyncClient() as client:
            graph = await load_openapi_from_url(
                "http://vampi.local:5002/openapi.json",
                client=client,
            )
    assert graph.base_url == "http://vampi.local:5002"
    assert len(graph.operations) == 1


def test_remote_ref_blocked_by_default() -> None:
    spec = {
        "openapi": "3.0.3",
        "servers": [{"url": "http://localhost:5002"}],
        "paths": {
            "/users": {
                "get": {
                    "parameters": [{"$ref": "https://evil.example/param.json"}],
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    with pytest.raises(OpenAPILoadError, match="Remote \\$ref resolution is disabled"):
        parse_openapi_spec(spec)


def test_oversized_spec_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    big_file = tmp_path / "huge.json"
    big_file.write_text("{}", encoding="utf-8")
    monkeypatch.setattr("septone.discovery.openapi.MAX_SPEC_BYTES", 1)
    assert MAX_SPEC_BYTES > 1
    with pytest.raises(OpenAPILoadError, match="maximum allowed size"):
        load_openapi_from_file(big_file, base_url="http://localhost:5002")


def test_operation_node_resolved_path_defaults() -> None:
    op = OperationNode(
        operation_id="op1",
        method="GET",
        path="/orgs/{org_id}/items/{item_id}",
        base_url="http://localhost:5002",
        parameters=(
            ParameterSpec(name="org_id", location=ParameterLocation.PATH, schema_type="integer"),
            ParameterSpec(name="item_id", location=ParameterLocation.PATH, schema_type="string"),
        ),
    )
    assert op.resolved_path() == "/orgs/1/items/septone-probe"
