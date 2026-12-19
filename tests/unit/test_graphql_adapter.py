"""Unit tests for the GraphQL AST & schema adapter and CLI integration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from graphql import get_introspection_query, graphql_sync, parse, validate
from typer.testing import CliRunner

from septone.cli.main import app
from septone.discovery import (
    MAX_GRAPHQL_SCHEMA_BYTES,
    GraphQLLoadError,
    build_nested_depth_query,
    compile_graphql_schema,
    load_graphql_from_introspection_file,
    load_graphql_from_sdl_file,
    load_graphql_from_url,
    load_graphql_schema_from_introspection,
    load_graphql_schema_from_sdl,
)
from septone.models.operation import ParameterLocation, ProtocolType

_COMPLEX_SDL = """
enum Role {
  ADMIN
  MEMBER
  GUEST
}

interface Node {
  id: ID!
}

input UserFilterInput {
  role: Role
  active: Boolean = true
  nested: UserFilterInput
}

input CreatePasteInput {
  title: String!
  content: String!
  tags: [String!]!
}

type User implements Node {
  id: ID!
  username: String!
  role: Role!
  pastes: [Paste!]!
  legacyToken: String @deprecated(reason: "Use JWT")
}

type Paste implements Node {
  id: ID!
  title: String!
  body: String!
  owner: User!
}

union SearchResult = User | Paste

type Query {
  user(id: ID!): User
  users(filter: UserFilterInput, limit: Int): [User!]!
  node(id: ID!): Node
  search(term: String!): [SearchResult!]!
  version: String!
  oldStatus: String @deprecated(reason: "Deprecated")
}

type Mutation {
  createPaste(input: CreatePasteInput!): Paste!
}

type Subscription {
  pasteCreated: Paste!
}
"""


def test_compile_complex_sdl_queries_validate_and_detect_cycles() -> None:
    schema = load_graphql_schema_from_sdl(_COMPLEX_SDL)
    graph = compile_graphql_schema(
        schema,
        endpoint_url="https://dvga.example.test/graphql",
        include_subscriptions=True,
    )
    assert graph.base_url == "https://dvga.example.test"
    by_id = {op.operation_id: op for op in graph.operations}
    assert "graphql:query:user" in by_id
    assert "graphql:mutation:createPaste" in by_id
    assert "graphql:subscription:pasteCreated" in by_id

    for op in graph.operations:
        assert op.protocol is ProtocolType.GRAPHQL
        assert op.method == "POST"
        assert op.path == "/graphql"
        assert isinstance(op.request_body_example, dict)
        query_str = op.request_body_example["query"]
        ast = parse(query_str)
        errors = validate(schema, ast)
        assert errors == [], f"Invalid GraphQL query for {op.operation_id}: {errors}\n{query_str}"

    user_op = by_id["graphql:query:user"]
    assert user_op.tags == ("query",)
    assert user_op.metadata["graphql_return_type"] == "User"
    assert user_op.metadata["graphql_return_kind"] == "object"
    assert set(user_op.metadata["graphql_scalar_fields"]) >= {"id", "username", "role"}
    assert user_op.metadata["graphql_non_scalar_fields"] == ["pastes"]
    assert user_op.metadata["graphql_has_recursive_cycle"] is True
    assert user_op.metadata["graphql_cycle_path"] == ["pastes", "owner"]

    user_params = {p.name: p for p in user_op.parameters}
    assert user_params["id"].location is ParameterLocation.BODY
    assert user_params["id"].required is True
    assert user_params["id"].nullable is False

    old_status = by_id["graphql:query:oldStatus"]
    assert old_status.deprecated is True
    assert old_status.metadata["graphql_return_kind"] == "scalar"

    create_paste = by_id["graphql:mutation:createPaste"]
    assert create_paste.tags == ("mutation",)
    assert isinstance(create_paste.request_body_example, dict)
    assert create_paste.request_body_example["variables"]["input"]["tags"] == ["septone-probe"]


def test_build_nested_depth_query_is_syntactically_and_semantically_valid() -> None:
    schema = load_graphql_schema_from_sdl(_COMPLEX_SDL)
    depth_query = build_nested_depth_query(schema, "user", depth=5)
    assert depth_query is not None
    assert depth_query.count("pastes") >= 2
    assert depth_query.count("owner") >= 2
    assert validate(schema, parse(depth_query)) == []

    assert build_nested_depth_query(schema, "version", depth=5) is None
    assert build_nested_depth_query(schema, "nonExistent", depth=3) is None


def test_introspection_roundtrip_matches_sdl_compilation(tmp_path: Path) -> None:
    schema = load_graphql_schema_from_sdl(_COMPLEX_SDL)
    intro_res = graphql_sync(schema, get_introspection_query(descriptions=True))
    assert intro_res.errors is None
    assert intro_res.data is not None

    payload = {"data": intro_res.data}
    client_schema = load_graphql_schema_from_introspection(payload)

    sdl_graph = compile_graphql_schema(schema, endpoint_url="https://api.example.test/graphql")
    intro_graph = compile_graphql_schema(
        client_schema,
        endpoint_url="https://api.example.test/graphql",
    )
    assert [op.operation_id for op in intro_graph.operations] == [
        op.operation_id for op in sdl_graph.operations
    ]

    intro_file = tmp_path / "introspection.json"
    intro_file.write_text(json.dumps(payload), encoding="utf-8")
    file_graph = load_graphql_from_introspection_file(
        intro_file,
        endpoint_url="https://api.example.test/graphql",
    )
    assert [op.operation_id for op in file_graph.operations] == [
        op.operation_id for op in sdl_graph.operations
    ]


async def test_load_graphql_from_url_mocked_and_disabled_introspection() -> None:
    schema = load_graphql_schema_from_sdl(_COMPLEX_SDL)
    intro_res = graphql_sync(schema, get_introspection_query(descriptions=True))
    assert intro_res.data is not None

    with respx.mock(assert_all_called=True) as mock:
        mock.post("https://dvga.example.test/graphql").mock(
            return_value=httpx.Response(200, json={"data": intro_res.data})
        )
        async with httpx.AsyncClient() as client:
            graph = await load_graphql_from_url(
                "https://dvga.example.test/graphql",
                client=client,
            )
    assert len(graph.operations) >= 6

    with respx.mock(assert_all_called=True) as mock:
        mock.post("https://locked.example.test/graphql").mock(
            return_value=httpx.Response(
                200,
                json={"errors": [{"message": "Introspection is disabled"}]},
            )
        )
        async with httpx.AsyncClient() as client:
            with pytest.raises(GraphQLLoadError, match="__schema"):
                await load_graphql_from_url(
                    "https://locked.example.test/graphql",
                    client=client,
                )


def test_graphql_error_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(GraphQLLoadError, match="cannot be empty"):
        load_graphql_schema_from_sdl("   ")

    with pytest.raises(GraphQLLoadError, match="Invalid GraphQL SDL"):
        load_graphql_schema_from_sdl("type Query { broken(")

    with pytest.raises(GraphQLLoadError, match="missing '__schema'"):
        load_graphql_schema_from_introspection({"data": {}})

    with pytest.raises(GraphQLLoadError, match="scheme and host"):
        compile_graphql_schema(
            load_graphql_schema_from_sdl("type Query { ping: String }"),
            endpoint_url="/graphql",
        )

    with pytest.raises(GraphQLLoadError, match="not found"):
        load_graphql_from_sdl_file(
            tmp_path / "missing.graphql",
            endpoint_url="https://api.example.test/graphql",
        )

    big_sdl = tmp_path / "huge.graphql"
    big_sdl.write_text("type Query { ping: String }", encoding="utf-8")
    monkeypatch.setattr("septone.discovery.graphql_adapter.MAX_GRAPHQL_SCHEMA_BYTES", 5)
    assert MAX_GRAPHQL_SCHEMA_BYTES > 5
    with pytest.raises(GraphQLLoadError, match="maximum allowed size"):
        load_graphql_from_sdl_file(big_sdl, endpoint_url="https://api.example.test/graphql")


def test_cli_scan_graphql_sdl_and_url(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    schema = load_graphql_schema_from_sdl("type Query { ping: String }")
    intro_data = graphql_sync(schema, get_introspection_query(descriptions=True)).data

    def _mock_client(_settings: Any) -> httpx.AsyncClient:
        def _handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"data": intro_data})

        return httpx.AsyncClient(transport=httpx.MockTransport(_handler))

    monkeypatch.setattr("septone.cli.main.build_async_client", _mock_client)
    runner = CliRunner()

    sdl_path = tmp_path / "schema.graphql"
    sdl_path.write_text("type Query { ping: String }", encoding="utf-8")

    missing_base = runner.invoke(app, ["scan", "--graphql-sdl", str(sdl_path)])
    assert missing_base.exit_code == 2

    sdl_res = runner.invoke(
        app,
        [
            "scan",
            "--graphql-sdl",
            str(sdl_path),
            "--base-url",
            "https://api.example.test/graphql",
        ],
    )
    assert sdl_res.exit_code == 0
    assert "Operations Scanned" in sdl_res.output

    url_res = runner.invoke(
        app,
        ["scan", "--graphql-url", "https://api.example.test/graphql"],
    )
    assert url_res.exit_code == 0
    assert "Operations Scanned" in url_res.output
