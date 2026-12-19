"""Unit tests for the OpenAPI 2.0/3.0/3.1 compiler, safe $ref resolver, and offline linter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from typer.testing import CliRunner

from septone.cli.main import app
from septone.discovery import (
    OpenAPILoadError,
    lint_openapi_file,
    lint_openapi_spec,
    load_openapi_from_url,
    parse_openapi_spec,
    prefetch_remote_refs,
)
from septone.models.operation import OperationNode, ParameterLocation, ParameterSpec
from septone.security.ssrf import TargetPolicyGuard


def test_openapi31_types_examples_sibling_overrides_and_server_vars() -> None:
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {"title": "OAS 3.1 API", "version": "1.0.0"},
        "servers": [
            {
                "url": "https://{env}.api.example.test/{version}",
                "variables": {
                    "env": {"default": "staging"},
                    "version": {"default": "v2"},
                },
            }
        ],
        "components": {
            "schemas": {
                "EmailType": {"type": "string", "format": "email"},
                "CreateUserRequest": {
                    "type": "object",
                    "required": ["email", "age"],
                    "properties": {
                        "email": {
                            "$ref": "#/components/schemas/EmailType",
                            "example": "override@example.test",
                        },
                        "age": {"type": ["integer", "null"], "examples": [29, 30]},
                        "tags": {"type": "array", "items": {"type": "string"}},
                    },
                },
            }
        },
        "paths": {
            "/users/{user_id}": {
                "post": {
                    "operationId": "createUser",
                    "parameters": [
                        {
                            "name": "user_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": ["string", "null"], "format": "uuid"},
                        }
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/CreateUserRequest"}
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            }
        },
    }

    graph = parse_openapi_spec(spec)
    assert graph.base_url == "https://staging.api.example.test/v2"
    op = graph.operations[0]
    assert op.request_body_content_type == "application/json"
    assert op.request_body_required is True
    assert op.response_status_codes == ("201",)
    assert op.request_body_example == {
        "email": "override@example.test",
        "age": 29,
        "tags": ["string"],
    }

    path_param = next(p for p in op.parameters if p.name == "user_id")
    assert path_param.nullable is True
    assert path_param.schema_format == "uuid"
    assert op.resolved_path() == "/users/00000000-0000-4000-8000-000000000001"

    body_params = {p.name: p for p in op.parameters if p.location is ParameterLocation.BODY}
    assert body_params["age"].schema_type == "integer"
    assert body_params["age"].nullable is True
    assert body_params["email"].required is True


def test_recursive_schema_synthesizes_cleanly_while_cycles_and_bombs_reject() -> None:
    recursive_spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.example.test"}],
        "components": {
            "schemas": {
                "TreeNode": {
                    "type": "object",
                    "properties": {
                        "label": {"type": "string"},
                        "children": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/TreeNode"},
                        },
                    },
                }
            }
        },
        "paths": {
            "/tree": {
                "post": {
                    "operationId": "createTree",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/TreeNode"}
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    graph = parse_openapi_spec(recursive_spec)
    assert isinstance(graph.operations[0].request_body_example, dict)
    assert graph.operations[0].request_body_example["label"] == "string"

    direct_cycle_spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.example.test"}],
        "components": {
            "schemas": {
                "A": {"$ref": "#/components/schemas/B"},
                "B": {"$ref": "#/components/schemas/A"},
            }
        },
        "paths": {
            "/cycle": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/A"}
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    with pytest.raises(OpenAPILoadError, match="Circular \\$ref detected"):
        parse_openapi_spec(direct_cycle_spec)

    deep_schemas = {f"S{i}": {"$ref": f"#/components/schemas/S{i + 1}"} for i in range(6)}
    deep_schemas["S6"] = {"type": "string"}
    deep_spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.example.test"}],
        "components": {"schemas": deep_schemas},
        "paths": {
            "/deep": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/S0"}
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    with pytest.raises(OpenAPILoadError, match="Maximum \\$ref resolution depth"):
        parse_openapi_spec(deep_spec, max_ref_depth=3)

    dag_schemas: dict[str, Any] = {"Leaf": {"type": "string"}}
    for lvl in range(10):
        nxt = "Leaf" if lvl == 9 else f"L{lvl + 1}"
        dag_schemas[f"L{lvl}"] = {
            "type": "object",
            "properties": {
                "left": {"$ref": f"#/components/schemas/{nxt}"},
                "right": {"$ref": f"#/components/schemas/{nxt}"},
            },
        }
    dag_spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.example.test"}],
        "components": {"schemas": dag_schemas},
        "paths": {
            "/bomb": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/L0"}
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    with pytest.raises(OpenAPILoadError, match="maximum node budget"):
        parse_openapi_spec(dag_spec, max_schema_nodes=100)


@pytest.mark.parametrize(
    "unsafe_ref",
    [
        "file:///etc/passwd",
        "../secret.yaml#/components/schemas/Secret",
    ],
)
def test_unsafe_local_file_and_traversal_refs_always_rejected(unsafe_ref: str) -> None:
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.example.test"}],
        "paths": {
            "/items": {
                "get": {
                    "parameters": [{"$ref": unsafe_ref}],
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    with pytest.raises(OpenAPILoadError, match="Remote \\$ref resolution is disabled"):
        parse_openapi_spec(spec, allow_remote_refs=False)
    with pytest.raises(OpenAPILoadError, match="Unsupported or unsafe external \\$ref"):
        parse_openapi_spec(spec, allow_remote_refs=True)


@pytest.mark.parametrize(
    "imds_ref",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/schema.json",
    ],
)
async def test_prefetch_remote_refs_blocks_imds_urls(imds_ref: str) -> None:
    spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.example.test"}],
        "paths": {
            "/users": {
                "post": {
                    "requestBody": {
                        "content": {"application/json": {"schema": {"$ref": imds_ref}}}
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    guard = TargetPolicyGuard()
    async with httpx.AsyncClient() as client:
        with pytest.raises(OpenAPILoadError, match="Blocked remote \\$ref URL"):
            await prefetch_remote_refs(spec, client=client, target_guard=guard)


async def test_load_openapi_from_url_with_allowed_remote_ref() -> None:
    main_spec = {
        "openapi": "3.0.3",
        "servers": [{"url": "/v1"}],
        "paths": {
            "/users": {
                "post": {
                    "operationId": "createRemoteUser",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "$ref": "https://schemas.example.test/common.json#/components/schemas/User"
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            }
        },
    }
    external_schema = {
        "components": {
            "schemas": {
                "User": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "format": "uuid"},
                        "email": {"type": "string", "format": "email"},
                    },
                }
            }
        }
    }

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://api.example.test/openapi.json").mock(
            return_value=httpx.Response(200, json=main_spec)
        )
        mock.get("https://schemas.example.test/common.json").mock(
            return_value=httpx.Response(200, json=external_schema)
        )
        async with httpx.AsyncClient() as client:
            graph = await load_openapi_from_url(
                "https://api.example.test/openapi.json",
                client=client,
                allow_remote_refs=True,
            )

    assert graph.base_url == "https://api.example.test/v1"
    op = graph.operations[0]
    assert op.request_body_example == {
        "id": "00000000-0000-4000-8000-000000000001",
        "email": "user@example.test",
    }


def test_request_body_combinators_and_swagger2_body_form_synthesis() -> None:
    oas3_spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.example.test"}],
        "components": {
            "schemas": {
                "Base": {
                    "type": "object",
                    "properties": {"id": {"type": "string", "format": "uuid"}},
                },
                "ChoiceA": {"type": "object", "properties": {"role": {"enum": ["admin", "user"]}}},
                "ChoiceNull": {"type": "null"},
            }
        },
        "paths": {
            "/combined": {
                "post": {
                    "operationId": "combinedOp",
                    "requestBody": {
                        "content": {
                            "application/merge-patch+json": {
                                "schema": {
                                    "allOf": [
                                        {"$ref": "#/components/schemas/Base"},
                                        {
                                            "anyOf": [
                                                {"$ref": "#/components/schemas/ChoiceNull"},
                                                {"$ref": "#/components/schemas/ChoiceA"},
                                            ]
                                        },
                                    ],
                                    "properties": {
                                        "when": {"type": "string", "format": "date-time"}
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    graph = parse_openapi_spec(oas3_spec)
    op = graph.operations[0]
    assert op.request_body_content_type == "application/merge-patch+json"
    assert op.request_body_example == {
        "id": "00000000-0000-4000-8000-000000000001",
        "role": "admin",
        "when": "2026-01-01T00:00:00Z",
    }

    swagger2_spec: dict[str, Any] = {
        "swagger": "2.0",
        "host": "api.example.test",
        "schemes": ["https"],
        "paths": {
            "/widgets": {
                "post": {
                    "operationId": "createWidget",
                    "parameters": [
                        {
                            "name": "body",
                            "in": "body",
                            "required": True,
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string"},
                                    "qty": {"type": "integer"},
                                },
                            },
                        }
                    ],
                    "responses": {"201": {"description": "Created"}},
                }
            },
            "/form": {
                "post": {
                    "operationId": "submitForm",
                    "parameters": [
                        {"name": "username", "in": "formData", "required": True, "type": "string"}
                    ],
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }
    sw_graph = parse_openapi_spec(swagger2_spec)
    by_id = {o.operation_id: o for o in sw_graph.operations}
    assert by_id["createWidget"].request_body_content_type == "application/json"
    assert by_id["createWidget"].request_body_example == {"name": "string", "qty": 1}
    assert by_id["submitForm"].request_body_content_type == "application/x-www-form-urlencoded"
    assert by_id["submitForm"].request_body_example == {"username": "string"}


def test_path_parameter_priority_and_url_encoding() -> None:
    op = OperationNode(
        operation_id="priorityTest",
        method="GET",
        path="/a/{p_seed}/b/{p_ex}/c/{p_def}/d/{p_enum}/e/{p_fmt}/f/{p_typed}",
        base_url="https://api.example.test",
        parameters=(
            ParameterSpec(
                name="p_seed",
                location=ParameterLocation.PATH,
                example="ex",
                default="def",
            ),
            ParameterSpec(
                name="p_ex",
                location=ParameterLocation.PATH,
                example="from-example",
                default="from-default",
            ),
            ParameterSpec(
                name="p_def",
                location=ParameterLocation.PATH,
                default="from-default",
                enum_values=("from-enum",),
            ),
            ParameterSpec(
                name="p_enum",
                location=ParameterLocation.PATH,
                enum_values=("enum-first", "enum-second"),
                schema_format="uuid",
            ),
            ParameterSpec(
                name="p_fmt",
                location=ParameterLocation.PATH,
                schema_format="uuid",
            ),
            ParameterSpec(
                name="p_typed",
                location=ParameterLocation.PATH,
                schema_type="integer",
            ),
        ),
    )
    resolved = op.resolved_path({"p_seed": "a/b c"})
    assert resolved == (
        "/a/a%2Fb%20c/b/from-example/c/from-default/d/enum-first"
        "/e/00000000-0000-4000-8000-000000000001/f/1"
    )


def test_offline_linter_detects_all_spec_rules_and_passes_hardened_spec() -> None:
    flawed_spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Flawed Spec", "version": "1.0.0"},
        "servers": [{"url": "http://api.prod.example.com/v1"}],
        "components": {
            "securitySchemes": {
                "QueryKey": {"type": "apiKey", "in": "query", "name": "api_key"},
                "LegacyBasic": {"type": "http", "scheme": "basic"},
            }
        },
        "paths": {
            "/orders": {
                "get": {
                    "operationId": "listOrders",
                    "security": [{"LegacyBasic": []}],
                    "parameters": [
                        {
                            "name": "limit",
                            "in": "query",
                            "schema": {"type": "integer"},
                        },
                        {
                            "name": "access_token",
                            "in": "query",
                            "schema": {"type": "string"},
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "id": {"type": "integer"},
                                            "password_hash": {"type": "string"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                },
                "post": {
                    "operationId": "createOrder",
                    "deprecated": True,
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"amount": {"type": "number"}},
                                }
                            }
                        }
                    },
                    "responses": {"201": {"description": "Created"}},
                },
            }
        },
    }

    result = lint_openapi_spec(flawed_spec)
    rule_ids = {f.rule_id for f in result.findings}
    assert {
        "SPT-SPEC-001",
        "SPT-SPEC-002",
        "SPT-SPEC-003",
        "SPT-SPEC-004",
        "SPT-SPEC-005",
        "SPT-SPEC-006",
        "SPT-SPEC-007",
        "SPT-SPEC-008",
    }.issubset(rule_ids)
    assert all(f.cvss_score is not None for f in result.findings)

    missing_schemes_spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "paths": {"/health": {"get": {"responses": {"200": {"description": "OK"}}}}},
    }
    missing_res = lint_openapi_spec(missing_schemes_spec)
    assert any(f.rule_id == "SPT-SPEC-004" for f in missing_res.findings)

    hardened_spec: dict[str, Any] = {
        "openapi": "3.0.3",
        "info": {"title": "Hardened Spec", "version": "1.0.0"},
        "servers": [{"url": "https://api.example.com/v1"}],
        "components": {
            "securitySchemes": {
                "BearerAuth": {"type": "http", "scheme": "bearer"},
            }
        },
        "security": [{"BearerAuth": []}],
        "paths": {
            "/auth/login": {
                "post": {
                    "operationId": "login",
                    "security": [],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "properties": {"username": {"type": "string"}},
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "Token issued"}},
                }
            },
            "/orders": {
                "get": {
                    "operationId": "listOrders",
                    "parameters": [
                        {
                            "name": "limit",
                            "in": "query",
                            "schema": {"type": "integer", "maximum": 100},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"id": {"type": "string"}},
                                    }
                                }
                            },
                        }
                    },
                }
            },
        },
    }
    clean_res = lint_openapi_spec(hardened_spec)
    assert clean_res.findings == []


def test_spt_lint_cli_outputs_and_exit_codes(tmp_path: Path) -> None:
    runner = CliRunner()
    bad_spec_path = tmp_path / "bad.json"
    bad_spec_path.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "servers": [{"url": "http://api.example.com"}],
                "paths": {
                    "/items": {
                        "post": {"responses": {"201": {"description": "Created"}}}
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    sarif_path = tmp_path / "lint.sarif"
    json_path = tmp_path / "lint.json"
    fail_res = runner.invoke(
        app,
        [
            "lint",
            "--openapi",
            str(bad_spec_path),
            "--sarif",
            str(sarif_path),
            "--json-out",
            str(json_path),
            "--fail-on",
            "high",
        ],
    )
    assert fail_res.exit_code == 1
    assert sarif_path.is_file()
    assert json_path.is_file()

    clean_spec_path = tmp_path / "clean.json"
    clean_spec_path.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "servers": [{"url": "https://api.example.com"}],
                "components": {"securitySchemes": {"Bearer": {"type": "http", "scheme": "bearer"}}},
                "security": [{"Bearer": []}],
                "paths": {"/items": {"get": {"responses": {"200": {"description": "OK"}}}}},
            }
        ),
        encoding="utf-8",
    )
    pass_res = runner.invoke(
        app,
        ["lint", "--openapi", str(clean_spec_path), "--fail-on", "low"],
    )
    assert pass_res.exit_code == 0
    assert lint_openapi_file(clean_spec_path).findings == []

    missing_res = runner.invoke(app, ["lint", "--openapi", str(tmp_path / "missing.yaml")])
    assert missing_res.exit_code == 2
