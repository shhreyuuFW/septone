"""Unit tests for the offline GraphQL schema security linter and AST query validator."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from graphql import get_introspection_query, graphql_sync
from typer.testing import CliRunner

from septone.cli.main import app
from septone.discovery import (
    GraphQLLoadError,
    GraphQLQueryPolicy,
    lint_graphql_introspection_file,
    lint_graphql_query_file,
    lint_graphql_schema,
    lint_graphql_sdl_file,
    load_graphql_schema_from_sdl,
    validate_graphql_payload,
    validate_graphql_query_ast,
)
from septone.reporting.sarif import export_sarif

_DVGA_FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "dvga_schema.graphql"


def test_dvga_schema_fixture_flags_all_static_misconfigurations(tmp_path: Path) -> None:
    sdl_result = lint_graphql_sdl_file(_DVGA_FIXTURE)
    rule_ids = {f.rule_id for f in sdl_result.findings}
    assert {"SPT-GQL-001", "SPT-GQL-002", "SPT-GQL-003", "SPT-GQL-004"}.issubset(rule_ids)
    assert "SPT-GQL-005" not in rule_ids

    # Check specific DVGA findings
    assert any(
        f.rule_id == "SPT-GQL-001"
        and "pastes" in f.evidence.summary
        and "owner" in f.evidence.summary
        for f in sdl_result.findings
    )
    sensitive_ops = {f.operation_id for f in sdl_result.findings if f.rule_id == "SPT-GQL-004"}
    assert "graphql:sensitive:UserObject.password" in sensitive_ops
    assert "graphql:sensitive:UserObject.secretKey" in sensitive_ops
    assert "graphql:sensitive:SystemInfo.systemDebug" in sensitive_ops

    # Check compliance & CVSS enrichment
    for finding in sdl_result.findings:
        assert finding.cvss_score is not None
        assert len(finding.control_references) >= 3

    # Introspection exposure flagged in production, suppressed in development
    schema = load_graphql_schema_from_sdl(_DVGA_FIXTURE.read_text(encoding="utf-8"))
    intro_res = graphql_sync(schema, get_introspection_query(descriptions=True))
    assert intro_res.data is not None
    intro_file = tmp_path / "dvga_introspection.json"
    intro_file.write_text(json.dumps({"data": intro_res.data}), encoding="utf-8")

    prod_res = lint_graphql_introspection_file(intro_file, environment="production")
    assert any(f.rule_id == "SPT-GQL-005" for f in prod_res.findings)

    dev_res = lint_graphql_introspection_file(intro_file, environment="development")
    assert not any(f.rule_id == "SPT-GQL-005" for f in dev_res.findings)

    # Verify SARIF export compatibility
    sarif = export_sarif(prod_res)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(prod_res.findings)


def test_hardened_graphql_schema_produces_zero_findings() -> None:
    hardened_sdl = """
type Item {
  id: ID!
  name: String!
}

type Query {
  items(first: Int = 20, after: String): [Item!]!
  item(id: ID!): Item
}
"""
    schema = load_graphql_schema_from_sdl(hardened_sdl)
    result = lint_graphql_schema(schema, environment="production")
    assert result.findings == []


def test_ast_query_validator_rules_and_batch_limits(tmp_path: Path) -> None:
    policy = GraphQLQueryPolicy(
        max_depth=3,
        max_aliases=2,
        max_directives=2,
        max_batch_size=2,
    )

    valid_query = "query Safe { paste(id: \"1\") { id title } }"
    assert validate_graphql_query_ast(valid_query, policy=policy) == []

    deep_query = "query TooDeep { a { b { c { d } } } }"
    deep_findings = validate_graphql_query_ast(deep_query, policy=policy)
    assert [f.rule_id for f in deep_findings] == ["SPT-GQL-VAL-001"]

    deep_frag_query = """
query DeepViaFrag {
  a {
    ...F1
  }
}
fragment F1 on A {
  b {
    c {
      d
    }
  }
}
"""
    frag_depth_findings = validate_graphql_query_ast(deep_frag_query, policy=policy)
    assert any(f.rule_id == "SPT-GQL-VAL-001" for f in frag_depth_findings)

    alias_query = """
query TooManyAliases {
  a1: paste(id: "1") { id }
  a2: paste(id: "2") { id }
  a3: paste(id: "3") { id }
}
"""
    alias_findings = validate_graphql_query_ast(alias_query, policy=policy)
    assert [f.rule_id for f in alias_findings] == ["SPT-GQL-VAL-002"]

    directive_query = """
query TooManyDirectives($flag: Boolean = true) {
  a @include(if: $flag)
  b @include(if: $flag)
  c @skip(if: $flag)
}
"""
    dir_findings = validate_graphql_query_ast(directive_query, policy=policy)
    assert [f.rule_id for f in dir_findings] == ["SPT-GQL-VAL-003"]

    circular_frag_query = """
query Circular {
  ...FragA
}
fragment FragA on Query {
  ...FragB
}
fragment FragB on Query {
  ...FragA
}
"""
    dvga_schema = load_graphql_schema_from_sdl(_DVGA_FIXTURE.read_text(encoding="utf-8"))
    circ_findings = validate_graphql_query_ast(
        circular_frag_query,
        policy=policy,
        schema=dvga_schema,
    )
    assert any(f.rule_id == "SPT-GQL-VAL-004" for f in circ_findings)

    batch_payload = [
        {"query": valid_query},
        {"query": valid_query},
        {"query": deep_query},
    ]
    batch_findings = validate_graphql_payload(batch_payload, policy=policy)
    batch_rules = {f.rule_id for f in batch_findings}
    assert {"SPT-GQL-VAL-005", "SPT-GQL-VAL-001"}.issubset(batch_rules)

    query_file = tmp_path / "batch.json"
    query_file.write_text(json.dumps(batch_payload), encoding="utf-8")
    file_res = lint_graphql_query_file(query_file, policy=policy)
    assert file_res.operations_scanned == 3
    assert {"SPT-GQL-VAL-005", "SPT-GQL-VAL-001"}.issubset(
        {f.rule_id for f in file_res.findings}
    )

    with pytest.raises(GraphQLLoadError, match="Invalid GraphQL query syntax"):
        validate_graphql_query_ast("query { broken(")


def test_cli_spt_lint_graphql_modes(tmp_path: Path) -> None:
    runner = CliRunner()
    sarif_out = tmp_path / "gql.sarif"
    json_out = tmp_path / "gql.json"

    sdl_res = runner.invoke(
        app,
        [
            "lint",
            "--graphql-sdl",
            str(_DVGA_FIXTURE),
            "--sarif",
            str(sarif_out),
            "--json-out",
            str(json_out),
            "--fail-on",
            "high",
        ],
    )
    assert sdl_res.exit_code == 1
    assert sarif_out.is_file()
    assert json_out.is_file()
    assert "SPT-GQL-001" in sdl_res.output

    # Introspection check varies by --env
    schema = load_graphql_schema_from_sdl(_DVGA_FIXTURE.read_text(encoding="utf-8"))
    intro_data = graphql_sync(schema, get_introspection_query(descriptions=True)).data
    intro_file = tmp_path / "intro.json"
    intro_file.write_text(json.dumps({"data": intro_data}), encoding="utf-8")

    prod_res = runner.invoke(
        app,
        ["lint", "--graphql-introspection", str(intro_file), "--env", "production"],
    )
    assert prod_res.exit_code == 0
    assert "SPT-GQL-005" in prod_res.output

    dev_res = runner.invoke(
        app,
        ["lint", "--graphql-introspection", str(intro_file), "--env", "development"],
    )
    assert dev_res.exit_code == 0
    assert "SPT-GQL-005" not in dev_res.output

    # Query batch policy check
    batch_file = tmp_path / "batch.json"
    batch_file.write_text(
        json.dumps([{"query": "{ a }"}, {"query": "{ b }"}, {"query": "{ c }"}]),
        encoding="utf-8",
    )
    query_res = runner.invoke(
        app,
        [
            "lint",
            "--graphql-query",
            str(batch_file),
            "--max-batch-size",
            "2",
            "--fail-on",
            "medium",
        ],
    )
    assert query_res.exit_code == 1
    assert "SPT-GQL-VAL-005" in query_res.output

    # Conflicting / missing options exit 2
    assert runner.invoke(app, ["lint"]).exit_code == 2
    assert (
        runner.invoke(
            app,
            ["lint", "--openapi", "a.yaml", "--graphql-sdl", str(_DVGA_FIXTURE)],
        ).exit_code
        == 2
    )
    assert (
        runner.invoke(
            app,
            [
                "lint",
                "--graphql-sdl",
                str(_DVGA_FIXTURE),
                "--graphql-introspection",
                str(intro_file),
            ],
        ).exit_code
        == 2
    )
