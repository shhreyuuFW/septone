"""Unit tests for HAR 1.2 and Postman v2.1 importers and CLI integration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from septone.cli.main import app
from septone.discovery import (
    MAX_HAR_BYTES,
    HarLoadError,
    PostmanLoadError,
    load_har_from_file,
    load_postman_from_file,
    parse_har_log,
    parse_postman_collection,
)
from septone.models.operation import ParameterLocation


def _sample_har() -> dict[str, Any]:
    uuid_val = "550e8400-e29b-41d4-a716-446655440000"
    return {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://cdn.example.test/assets/app.js",
                        "headers": [],
                    },
                    "response": {"status": 200},
                },
                {
                    "request": {
                        "method": "GET",
                        "url": f"https://api.example.test/users/42/orders/{uuid_val}?api_key=secret123&page=2",
                        "headers": [
                            {"name": "Authorization", "value": "Bearer super-secret-jwt"},
                            {"name": "X-Tenant-Id", "value": "acme"},
                        ],
                        "queryString": [
                            {"name": "api_key", "value": "secret123"},
                            {"name": "page", "value": "2"},
                        ],
                    },
                    "response": {"status": 200},
                },
                {
                    "request": {
                        "method": "GET",
                        "url": f"https://api.example.test/users/99/orders/{uuid_val}?page=3",
                        "headers": [{"name": "Cookie", "value": "sid=abc"}],
                    },
                    "response": {"status": 200},
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.test/orders",
                        "headers": [{"name": "X-API-Key", "value": "raw-key"}],
                        "postData": {
                            "mimeType": "application/json; charset=utf-8",
                            "text": '{"item": "widget", "qty": 3, "password": "pw"}',
                        },
                    },
                    "response": {"status": 201},
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.test/login",
                        "headers": [],
                        "postData": {
                            "mimeType": "application/x-www-form-urlencoded",
                            "params": [
                                {"name": "username", "value": "alice"},
                                {"name": "password", "value": "s3cr3t"},
                            ],
                        },
                    },
                    "response": {"status": 200},
                },
            ],
        }
    }


def test_har_parsing_normalization_dedup_and_secret_redaction() -> None:
    graph = parse_har_log(_sample_har())
    assert graph.base_url == "https://api.example.test"
    assert len(graph.operations) == 3

    by_id = {op.operation_id: op for op in graph.operations}
    get_order = by_id["GET:/users/{id}/orders/{uuid}"]
    assert get_order.requires_auth is True
    assert get_order.security_schemes == ("bearerAuth", "cookieAuth")
    assert get_order.resolved_path() == (
        "/users/42/orders/550e8400-e29b-41d4-a716-446655440000"
    )
    assert get_order.response_status_codes == ("200",)

    q_params = {p.name: p for p in get_order.parameters if p.location is ParameterLocation.QUERY}
    assert q_params["api_key"].example is None
    assert q_params["page"].example == "2"

    h_params = {p.name: p for p in get_order.parameters if p.location is ParameterLocation.HEADER}
    assert "Authorization" not in h_params
    assert h_params["X-Tenant-Id"].example == "acme"

    create_order = by_id["POST:/orders"]
    assert create_order.security_schemes == ("apiKey",)
    assert create_order.request_body_content_type == "application/json"
    assert create_order.request_body_schema is not None
    body_params = {
        p.name: p for p in create_order.parameters if p.location is ParameterLocation.BODY
    }
    assert body_params["password"].example is None
    assert body_params["qty"].example == 3

    login = by_id["POST:/login"]
    assert login.requires_auth is False
    assert login.request_body_content_type == "application/x-www-form-urlencoded"
    assert login.request_body_example == {"username": "alice", "password": "***"}


def test_har_explicit_base_url_and_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    har = _sample_har()
    har["log"]["entries"].append(
        {
            "request": {
                "method": "GET",
                "url": "https://other.example.test/v2/health",
                "headers": [],
            },
            "response": {"status": 200},
        }
    )
    filtered = parse_har_log(har, base_url="https://other.example.test/v2")
    assert filtered.base_url == "https://other.example.test/v2"
    assert [op.path for op in filtered.operations] == ["/health"]

    with pytest.raises(HarLoadError, match="expected 'log.entries'"):
        parse_har_log({"log": {}})

    with pytest.raises(HarLoadError, match="no eligible HTTP"):
        parse_har_log({"log": {"entries": []}})

    with pytest.raises(HarLoadError, match="not found"):
        load_har_from_file(tmp_path / "missing.har")

    big_har = tmp_path / "huge.har"
    big_har.write_text("{}", encoding="utf-8")
    monkeypatch.setattr("septone.discovery.har.MAX_HAR_BYTES", 1)
    assert MAX_HAR_BYTES > 1
    with pytest.raises(HarLoadError, match="maximum allowed size"):
        load_har_from_file(big_har)


def test_postman_collection_folders_vars_auth_and_bodies() -> None:
    collection: dict[str, Any] = {
        "info": {
            "name": "Orders API",
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
        },
        "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "secret"}]},
        "variable": [
            {"key": "baseUrl", "value": "https://api.example.test"},
            {"key": "tenant", "value": "default-tenant"},
            {"key": "disabledVar", "value": "x", "disabled": True},
        ],
        "item": [
            {
                "name": "Public",
                "auth": {"type": "noauth"},
                "item": [
                    {
                        "name": "health",
                        "request": {
                            "method": "GET",
                            "url": "{{baseUrl}}/health",
                        },
                        "response": [{"code": 200}],
                    }
                ],
            },
            {
                "name": "Orders",
                "item": [
                    {
                        "name": "getOrder",
                        "request": {
                            "method": "GET",
                            "url": {
                                "raw": (
                                    "{{baseUrl}}/tenants/{{tenant}}"
                                    "/orders/:order_id?expand=items"
                                ),
                                "variable": [{"key": "order_id", "value": "ord-123"}],
                                "query": [
                                    {"key": "expand", "value": "items"},
                                    {"key": "ignored", "value": "1", "disabled": True},
                                    {"key": "token", "value": "leak-me"},
                                ],
                            },
                            "header": [
                                {"key": "X-Custom", "value": "val"},
                                {"key": "X-Disabled", "value": "no", "disabled": True},
                            ],
                        },
                        "response": [{"code": 200}],
                    },
                    {
                        "name": "createOrder",
                        "request": {
                            "method": "POST",
                            "url": "{{baseUrl}}/orders",
                            "body": {
                                "mode": "raw",
                                "options": {"raw": {"language": "json"}},
                                "raw": '{"tenant": "{{tenant}}", "amount": 42}',
                            },
                        },
                    },
                    {
                        "name": "submitForm",
                        "request": {
                            "method": "POST",
                            "url": "{{baseUrl}}/form",
                            "body": {
                                "mode": "urlencoded",
                                "urlencoded": [
                                    {"key": "field", "value": "hello"},
                                    {"key": "skip", "value": "no", "disabled": True},
                                ],
                            },
                        },
                    },
                    {
                        "name": "uploadFile",
                        "request": {
                            "method": "POST",
                            "url": "{{baseUrl}}/upload",
                            "body": {
                                "mode": "formdata",
                                "formdata": [{"key": "title", "value": "report"}],
                            },
                        },
                    },
                ],
            },
        ],
    }

    graph = parse_postman_collection(collection, variables={"tenant": "acme"})
    assert graph.target_name == "Orders API"
    assert graph.base_url == "https://api.example.test"
    by_id = {op.operation_id: op for op in graph.operations}

    health = by_id["health"]
    assert health.tags == ("Public",)
    assert health.requires_auth is False

    get_order = by_id["getOrder"]
    assert get_order.tags == ("Orders",)
    assert get_order.requires_auth is True
    assert get_order.security_schemes == ("bearerAuth",)
    assert get_order.path == "/tenants/acme/orders/{order_id}"
    assert get_order.resolved_path() == "/tenants/acme/orders/ord-123"
    q_map = {p.name: p for p in get_order.parameters if p.location is ParameterLocation.QUERY}
    assert set(q_map.keys()) == {"expand", "token"}
    assert q_map["token"].example is None

    create_order = by_id["createOrder"]
    assert create_order.request_body_content_type == "application/json"
    assert create_order.request_body_example == {"tenant": "acme", "amount": 42}

    assert by_id["submitForm"].request_body_content_type == "application/x-www-form-urlencoded"
    assert by_id["submitForm"].request_body_example == {"field": "hello"}
    assert by_id["uploadFile"].request_body_content_type == "multipart/form-data"
    assert by_id["uploadFile"].request_body_example == {"title": "report"}


def test_postman_errors(tmp_path: Path) -> None:
    with pytest.raises(PostmanLoadError, match="expected 'info' object"):
        parse_postman_collection({"info": {}})

    with pytest.raises(PostmanLoadError, match="Unable to determine target base URL"):
        parse_postman_collection(
            {
                "info": {"name": "NoOrigin"},
                "item": [{"name": "op", "request": {"method": "GET", "url": "/relative"}}],
            }
        )

    with pytest.raises(PostmanLoadError, match="not found"):
        load_postman_from_file(tmp_path / "missing.json")


def test_cli_scan_with_har_and_postman_and_invalid_input_combo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _mock_client(_settings: Any) -> httpx.AsyncClient:
        transport = httpx.MockTransport(
            lambda _req: httpx.Response(200, json={"status": "exposed"})
        )
        return httpx.AsyncClient(transport=transport)

    monkeypatch.setattr("septone.cli.main.build_async_client", _mock_client)
    runner = CliRunner()

    har_path = tmp_path / "capture.har"
    har_path.write_text(json.dumps(_sample_har()), encoding="utf-8")
    har_res = runner.invoke(
        app,
        ["scan", "--har", str(har_path), "--fail-on", "high"],
    )
    assert har_res.exit_code == 1
    assert "SPT-AUTH-001" in har_res.output

    postman_path = tmp_path / "collection.json"
    postman_path.write_text(
        json.dumps(
            {
                "info": {"name": "PM Test"},
                "auth": {"type": "bearer"},
                "item": [
                    {
                        "name": "secretEndpoint",
                        "request": {
                            "method": "GET",
                            "url": "https://api.example.test/secret",
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    pm_res = runner.invoke(app, ["scan", "--postman", str(postman_path)])
    assert pm_res.exit_code == 0
    assert "SPT-AUTH-001" in pm_res.output

    neither_res = runner.invoke(app, ["scan"])
    assert neither_res.exit_code == 2

    both_res = runner.invoke(
        app,
        ["scan", "--openapi", "spec.yaml", "--har", str(har_path)],
    )
    assert both_res.exit_code == 2
