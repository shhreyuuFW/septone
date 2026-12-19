"""Offline static GraphQL schema security linter and defensive AST query validator."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from graphql import (
    DocumentNode,
    FieldNode,
    FragmentDefinitionNode,
    FragmentSpreadNode,
    GraphQLError,
    GraphQLInterfaceType,
    GraphQLObjectType,
    GraphQLSchema,
    InlineFragmentNode,
    OperationDefinitionNode,
    SelectionSetNode,
    get_named_type,
    is_interface_type,
    is_leaf_type,
    is_list_type,
    is_non_null_type,
    is_object_type,
    parse,
    validate,
)
from graphql.validation import NoFragmentCyclesRule
from pydantic import BaseModel, ConfigDict, Field

from septone.compliance import ControlReferenceMapper
from septone.core.config import SafetyProfile
from septone.discovery.graphql_adapter import (
    MAX_GRAPHQL_SCHEMA_BYTES,
    GraphQLLoadError,
    find_object_cycle_path,
    load_graphql_schema_from_introspection,
    load_graphql_schema_from_sdl,
)
from septone.models.finding import Confidence, Evidence, Finding, Severity
from septone.models.operation import ProtocolType
from septone.models.scan import ScanResult

_DEV_ENVIRONMENTS: frozenset[str] = frozenset({"dev", "development", "local", "test"})
_PAGINATION_ARG_NAMES: frozenset[str] = frozenset(
    {
        "limit",
        "first",
        "last",
        "pagesize",
        "perpage",
        "take",
        "maxresults",
        "count",
        "size",
        "offset",
        "after",
        "before",
        "cursor",
        "page",
    }
)
_SENSITIVE_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "password",
        "passwordhash",
        "hashedpassword",
        "secret",
        "secretkey",
        "privatekey",
        "apikey",
        "accesstoken",
        "refreshtoken",
        "ssn",
        "aadhaar",
        "creditcard",
        "cardnumber",
        "cvv",
        "systemdebug",
        "debuginfo",
        "internalconfig",
    }
)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")


class GraphQLQueryPolicy(BaseModel):
    """Defensive server-side AST validation limits for GraphQL query documents."""

    model_config = ConfigDict(frozen=True)

    max_depth: int = Field(default=6, ge=1)
    max_aliases: int = Field(default=5, ge=0)
    max_directives: int = Field(default=5, ge=0)
    max_batch_size: int = Field(default=5, ge=1)
    reject_circular_fragments: bool = True


def _normalize_identifier(name: str) -> str:
    return _NON_ALNUM_RE.sub("", name.lower())


def _gql_fingerprint(rule_id: str, endpoint: str, operation_id: str) -> str:
    raw = f"{rule_id}|graphql|POST|{endpoint}|{operation_id}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _parse_origin_and_path(base_url: str | None) -> tuple[str, str]:
    raw = (base_url or "https://offline.graphql.local/graphql").strip()
    split = urlsplit(raw)
    if split.scheme.lower() in {"http", "https"} and split.netloc:
        origin = f"{split.scheme.lower()}://{split.netloc}"
        path = split.path or "/graphql"
        return origin, path
    return "https://offline.graphql.local", "/graphql"


def _unwrap_non_null(gql_type: Any) -> Any:
    current = gql_type
    while is_non_null_type(current):
        current = current.of_type
    return current


def _has_pagination_arg(field: Any) -> bool:
    for arg_name in field.args:
        if _normalize_identifier(str(arg_name)) in _PAGINATION_ARG_NAMES:
            return True
    return False


def _root_type_names(schema: GraphQLSchema) -> set[str]:
    names: set[str] = set()
    for root in (schema.query_type, schema.mutation_type, schema.subscription_type):
        if root is not None:
            names.add(root.name)
    return names


def lint_graphql_schema(
    schema: GraphQLSchema,
    *,
    base_url: str = "https://offline.graphql.local/graphql",
    from_introspection: bool = False,
    environment: str = "production",
    source: str = "graphql",
) -> ScanResult:
    """Run offline static security checks against a compiled GraphQLSchema AST."""
    started_at = datetime.now(UTC)
    origin, endpoint_path = _parse_origin_and_path(base_url)
    mapper = ControlReferenceMapper()
    raw_findings: list[Finding] = []

    root_names = _root_type_names(schema)
    root_op_count = 0
    for root in (schema.query_type, schema.mutation_type, schema.subscription_type):
        if root is not None:
            root_op_count += sum(1 for fname in root.fields if not fname.startswith("__"))

    # SPT-GQL-005: Introspection exposed in non-development environment
    is_non_dev = environment.strip().lower() not in _DEV_ENVIRONMENTS
    has_custom_introspection_field = False
    if schema.query_type is not None:
        for fname in schema.query_type.fields:
            if fname.lower() in {"introspection", "__schema"}:
                has_custom_introspection_field = True
                break

    if is_non_dev and (from_introspection or has_custom_introspection_field):
        reason = (
            "Schema loaded via active introspection response"
            if from_introspection
            else "Root Query declares explicit introspection field"
        )
        raw_findings.append(
            Finding(
                rule_id="SPT-GQL-005",
                title=f"GraphQL introspection exposed in '{environment}' environment",
                description=(
                    f"{reason} for a non-development environment ('{environment}'), allowing "
                    "clients to enumerate all types, mutations, and internal fields."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                operation_id="graphql:schema:introspection",
                endpoint=endpoint_path,
                method="POST",
                protocol=ProtocolType.GRAPHQL,
                fingerprint=_gql_fingerprint(
                    "SPT-GQL-005", endpoint_path, "graphql:schema:introspection"
                ),
                evidence=Evidence(
                    summary=(
                        f"{reason} while environment='{environment}'."
                    ),
                    details={
                        "environment": environment,
                        "from_introspection": from_introspection,
                        "source": source,
                    },
                ),
                remediation=(
                    "Disable GraphQL introspection in staging/production builds or restrict "
                    "schema access to authenticated internal tooling."
                ),
                cwe_id="CWE-200",
            )
        )

    seen_cycles: set[frozenset[str]] = set()
    user_composite_types: list[GraphQLObjectType | GraphQLInterfaceType] = []
    for type_name, gql_type in sorted(schema.type_map.items()):
        if type_name.startswith("__"):
            continue
        if is_object_type(gql_type) or is_interface_type(gql_type):
            if type_name not in root_names:
                user_composite_types.append(gql_type)

    # SPT-GQL-001: Unbounded recursive type cycles
    for composite in user_composite_types:
        cycle_path = find_object_cycle_path(schema, composite)
        if not cycle_path:
            continue
        cycle_key = frozenset(cycle_path)
        if cycle_key in seen_cycles:
            continue
        seen_cycles.add(cycle_key)
        cycle_desc = " -> ".join(cycle_path)
        raw_findings.append(
            Finding(
                rule_id="SPT-GQL-001",
                title=f"Unbounded recursive GraphQL type cycle from {composite.name}",
                description=(
                    f"GraphQL type '{composite.name}' participates in a recursive object cycle "
                    f"({cycle_desc}) without depth limits enforced at the schema contract level."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                operation_id=f"graphql:cycle:{composite.name}",
                endpoint=endpoint_path,
                method="POST",
                protocol=ProtocolType.GRAPHQL,
                fingerprint=_gql_fingerprint(
                    "SPT-GQL-001", endpoint_path, f"graphql:cycle:{composite.name}"
                ),
                evidence=Evidence(
                    summary=f"Recursive cycle detected on {composite.name}: {cycle_desc}",
                    details={"type": composite.name, "cycle_path": cycle_path},
                ),
                remediation=(
                    "Enforce server-side query depth limits and query complexity/cost analysis "
                    "before execution."
                ),
                cwe_id="CWE-770",
            )
        )

    # Inspect root types and user-defined composite types for SPT-GQL-002 / 003 / 004
    types_to_inspect: list[tuple[str, GraphQLObjectType | GraphQLInterfaceType, bool]] = []
    if schema.query_type is not None:
        types_to_inspect.append(("Query", schema.query_type, True))
    if schema.mutation_type is not None:
        types_to_inspect.append(("Mutation", schema.mutation_type, False))
    for composite in user_composite_types:
        types_to_inspect.append((composite.name, composite, False))

    for type_label, gql_type, is_root_query in types_to_inspect:
        for field_name, field in gql_type.fields.items():
            if field_name.startswith("__"):
                continue

            coord = f"{type_label}.{field_name}"
            unwrapped = _unwrap_non_null(field.type)
            if is_list_type(unwrapped):
                item_named = get_named_type(unwrapped.of_type)
                requires_pagination = is_root_query or not is_leaf_type(item_named)
                if requires_pagination and not _has_pagination_arg(field):
                    raw_findings.append(
                        Finding(
                            rule_id="SPT-GQL-002",
                            title=f"List field '{coord}' missing pagination or size cap arguments",
                            description=(
                                f"Field '{coord}' returns an unbounded list "
                                f"({field.type}) without declaring pagination or limit arguments."
                            ),
                            severity=Severity.MEDIUM,
                            confidence=Confidence.CONFIRMED,
                            operation_id=f"graphql:pagination:{coord}",
                            endpoint=endpoint_path,
                            method="POST",
                            protocol=ProtocolType.GRAPHQL,
                            fingerprint=_gql_fingerprint(
                                "SPT-GQL-002", endpoint_path, f"graphql:pagination:{coord}"
                            ),
                            evidence=Evidence(
                                summary=f"Unbounded list field {coord}: {field.type}",
                                details={"field": coord, "return_type": str(field.type)},
                            ),
                            remediation=(
                                "Require Relay connection arguments (`first`/`after`) or bounded "
                                "`limit` arguments with server-side maximum caps."
                            ),
                            cwe_id="CWE-400",
                        )
                    )

            if field.deprecation_reason is not None:
                raw_findings.append(
                    Finding(
                        rule_id="SPT-GQL-003",
                        title=f"Deprecated GraphQL field still exposed: {coord}",
                        description=(
                            f"Field '{coord}' is marked @deprecated "
                            f"({field.deprecation_reason!r}) yet remains active in the schema."
                        ),
                        severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        operation_id=f"graphql:deprecated:{coord}",
                        endpoint=endpoint_path,
                        method="POST",
                        protocol=ProtocolType.GRAPHQL,
                        fingerprint=_gql_fingerprint(
                            "SPT-GQL-003", endpoint_path, f"graphql:deprecated:{coord}"
                        ),
                        evidence=Evidence(
                            summary=f"Deprecated field {coord}: {field.deprecation_reason}",
                            details={"field": coord, "reason": field.deprecation_reason},
                        ),
                        remediation=(
                            "Remove deprecated fields on a tracked sunset schedule to prevent "
                            "legacy/shadow API exposure."
                        ),
                        cwe_id="CWE-1059",
                    )
                )

            if _normalize_identifier(field_name) in _SENSITIVE_FIELD_NAMES:
                raw_findings.append(
                    Finding(
                        rule_id="SPT-GQL-004",
                        title=f"Sensitive field exposed in GraphQL schema: {coord}",
                        description=(
                            f"Output field '{coord}' matches a sensitive credential, secret, "
                            "debug, or high-risk PII naming pattern."
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        operation_id=f"graphql:sensitive:{coord}",
                        endpoint=endpoint_path,
                        method="POST",
                        protocol=ProtocolType.GRAPHQL,
                        fingerprint=_gql_fingerprint(
                            "SPT-GQL-004", endpoint_path, f"graphql:sensitive:{coord}"
                        ),
                        evidence=Evidence(
                            summary=f"Sensitive output field name detected: {coord}",
                            details={"field": coord, "return_type": str(field.type)},
                        ),
                        remediation=(
                            "Remove sensitive attributes from public GraphQL output types or "
                            "enforce strict field-level authorization and redaction."
                        ),
                        cwe_id="CWE-200",
                    )
                )

    findings_by_fp: dict[str, Finding] = {}
    for finding in raw_findings:
        enriched = mapper.enrich_finding(finding)
        findings_by_fp.setdefault(enriched.fingerprint, enriched)

    return ScanResult(
        target_base_url=origin,
        safety_profile=SafetyProfile.PASSIVE,
        started_at=started_at,
        completed_at=datetime.now(UTC),
        operations_scanned=root_op_count,
        findings=list(findings_by_fp.values()),
    )


def _collect_fragment_spreads(selection_set: SelectionSetNode | None) -> list[str]:
    if selection_set is None:
        return []
    spreads: list[str] = []
    for sel in selection_set.selections:
        if isinstance(sel, FragmentSpreadNode):
            spreads.append(sel.name.value)
        elif isinstance(sel, FieldNode):
            spreads.extend(_collect_fragment_spreads(sel.selection_set))
        elif isinstance(sel, InlineFragmentNode):
            spreads.extend(_collect_fragment_spreads(sel.selection_set))
    return spreads


def _detect_circular_fragments(fragments: dict[str, FragmentDefinitionNode]) -> list[list[str]]:
    cycles: list[list[str]] = []
    seen_cycle_keys: set[frozenset[str]] = set()
    graph = {
        name: _collect_fragment_spreads(frag.selection_set) for name, frag in fragments.items()
    }

    def _dfs(node: str, trail: list[str]) -> None:
        for nxt in graph.get(node, ()):
            if nxt in trail:
                idx = trail.index(nxt)
                cycle = [*trail[idx:], nxt]
                key = frozenset(cycle[:-1])
                if key not in seen_cycle_keys:
                    seen_cycle_keys.add(key)
                    cycles.append(cycle)
                continue
            if nxt in graph:
                _dfs(nxt, [*trail, nxt])

    for frag_name in fragments:
        _dfs(frag_name, [frag_name])
    return cycles


def _measure_selection_depth(
    selection_set: SelectionSetNode | None,
    fragments: dict[str, FragmentDefinitionNode],
    visited_frags: frozenset[str],
) -> int:
    if selection_set is None:
        return 0

    max_depth = 0
    for sel in selection_set.selections:
        if isinstance(sel, FieldNode):
            if sel.name.value == "__typename":
                continue
            child_depth = _measure_selection_depth(sel.selection_set, fragments, visited_frags)
            max_depth = max(max_depth, 1 + child_depth)
        elif isinstance(sel, InlineFragmentNode):
            inline_depth = _measure_selection_depth(sel.selection_set, fragments, visited_frags)
            max_depth = max(max_depth, inline_depth)
        elif isinstance(sel, FragmentSpreadNode):
            frag_name = sel.name.value
            if frag_name in visited_frags:
                continue
            frag = fragments.get(frag_name)
            if frag is not None:
                frag_depth = _measure_selection_depth(
                    frag.selection_set,
                    fragments,
                    visited_frags | {frag_name},
                )
                max_depth = max(max_depth, frag_depth)
    return max_depth


def _count_aliases(
    selection_set: SelectionSetNode | None,
    fragments: dict[str, FragmentDefinitionNode],
    visited_frags: frozenset[str],
) -> int:
    if selection_set is None:
        return 0

    total = 0
    for sel in selection_set.selections:
        if isinstance(sel, FieldNode):
            if sel.alias is not None:
                total += 1
            total += _count_aliases(sel.selection_set, fragments, visited_frags)
        elif isinstance(sel, InlineFragmentNode):
            total += _count_aliases(sel.selection_set, fragments, visited_frags)
        elif isinstance(sel, FragmentSpreadNode):
            frag_name = sel.name.value
            if frag_name in visited_frags:
                continue
            frag = fragments.get(frag_name)
            if frag is not None:
                total += _count_aliases(
                    frag.selection_set,
                    fragments,
                    visited_frags | {frag_name},
                )
    return total


def _count_directives_in_selection(selection_set: SelectionSetNode | None) -> int:
    if selection_set is None:
        return 0

    total = 0
    for sel in selection_set.selections:
        if sel.directives:
            total += len(sel.directives)
        if isinstance(sel, (FieldNode, InlineFragmentNode)):
            total += _count_directives_in_selection(sel.selection_set)
    return total


def _count_directives_in_document(doc: DocumentNode) -> int:
    total = 0
    for defn in doc.definitions:
        if isinstance(defn, OperationDefinitionNode):
            if defn.directives:
                total += len(defn.directives)
            for var_def in defn.variable_definitions or ():
                if var_def.directives:
                    total += len(var_def.directives)
            total += _count_directives_in_selection(defn.selection_set)
        elif isinstance(defn, FragmentDefinitionNode):
            if defn.directives:
                total += len(defn.directives)
            total += _count_directives_in_selection(defn.selection_set)
    return total


def validate_graphql_query_ast(
    query_text: str,
    *,
    policy: GraphQLQueryPolicy | None = None,
    schema: GraphQLSchema | None = None,
    endpoint: str = "/graphql",
) -> list[Finding]:
    """Defensively validate a GraphQL query document against AST safety policies."""
    active_policy = policy or GraphQLQueryPolicy()
    try:
        doc = parse(query_text)
    except GraphQLError as exc:
        raise GraphQLLoadError(f"Invalid GraphQL query syntax: {exc}") from exc

    fragments: dict[str, FragmentDefinitionNode] = {
        defn.name.value: defn
        for defn in doc.definitions
        if isinstance(defn, FragmentDefinitionNode)
    }
    operations = [
        defn for defn in doc.definitions if isinstance(defn, OperationDefinitionNode)
    ]

    mapper = ControlReferenceMapper()
    raw_findings: list[Finding] = []

    if active_policy.reject_circular_fragments:
        cycles = _detect_circular_fragments(fragments)
        schema_cycle_errors: list[str] = []
        if schema is not None:
            schema_cycle_errors = [
                err.message for err in validate(schema, doc, rules=[NoFragmentCyclesRule])
            ]
        if cycles or schema_cycle_errors:
            cycle_text = ", ".join(" -> ".join(c) for c in cycles) or "; ".join(schema_cycle_errors)
            raw_findings.append(
                Finding(
                    rule_id="SPT-GQL-VAL-004",
                    title="Circular GraphQL fragment definition rejected",
                    description=(
                        "GraphQL query document contains a circular fragment spread "
                        f"({cycle_text}), violating NoFragmentCycles validation."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    operation_id="graphql:validate:circular-fragment",
                    endpoint=endpoint,
                    method="POST",
                    protocol=ProtocolType.GRAPHQL,
                    fingerprint=_gql_fingerprint(
                        "SPT-GQL-VAL-004", endpoint, "graphql:validate:circular-fragment"
                    ),
                    evidence=Evidence(
                        summary=f"Circular fragment cycle detected: {cycle_text}",
                        details={"cycles": cycles, "schema_errors": schema_cycle_errors},
                    ),
                    remediation=(
                        "Enforce `NoFragmentCyclesRule` during server-side query validation."
                    ),
                    cwe_id="CWE-674",
                )
            )

    for idx, op in enumerate(operations):
        op_label = op.name.value if op.name is not None else f"anonymous_{idx}"
        measured_depth = _measure_selection_depth(op.selection_set, fragments, frozenset())
        if measured_depth > active_policy.max_depth:
            raw_findings.append(
                Finding(
                    rule_id="SPT-GQL-VAL-001",
                    title=(
                        f"GraphQL query '{op_label}' exceeds max depth "
                        f"({measured_depth} > {active_policy.max_depth})"
                    ),
                    description=(
                        f"Operation '{op_label}' has a selection depth of {measured_depth}, "
                        f"exceeding the defensive limit of {active_policy.max_depth}."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    operation_id=f"graphql:validate:depth:{op_label}",
                    endpoint=endpoint,
                    method="POST",
                    protocol=ProtocolType.GRAPHQL,
                    fingerprint=_gql_fingerprint(
                        "SPT-GQL-VAL-001", endpoint, f"graphql:validate:depth:{op_label}"
                    ),
                    evidence=Evidence(
                        summary=(
                            f"Measured query depth {measured_depth} exceeds policy max_depth "
                            f"{active_policy.max_depth}."
                        ),
                        details={
                            "operation": op_label,
                            "measured_depth": measured_depth,
                            "max_depth": active_policy.max_depth,
                        },
                    ),
                    remediation="Reject queries exceeding maximum configured AST selection depth.",
                    cwe_id="CWE-770",
                )
            )

        alias_count = _count_aliases(op.selection_set, fragments, frozenset())
        if alias_count > active_policy.max_aliases:
            raw_findings.append(
                Finding(
                    rule_id="SPT-GQL-VAL-002",
                    title=(
                        f"GraphQL query '{op_label}' exceeds max alias count "
                        f"({alias_count} > {active_policy.max_aliases})"
                    ),
                    description=(
                        f"Operation '{op_label}' defines {alias_count} field aliases, "
                        f"exceeding the defensive limit of {active_policy.max_aliases}."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    operation_id=f"graphql:validate:aliases:{op_label}",
                    endpoint=endpoint,
                    method="POST",
                    protocol=ProtocolType.GRAPHQL,
                    fingerprint=_gql_fingerprint(
                        "SPT-GQL-VAL-002", endpoint, f"graphql:validate:aliases:{op_label}"
                    ),
                    evidence=Evidence(
                        summary=(
                            f"Measured alias count {alias_count} exceeds policy max_aliases "
                            f"{active_policy.max_aliases}."
                        ),
                        details={
                            "operation": op_label,
                            "alias_count": alias_count,
                            "max_aliases": active_policy.max_aliases,
                        },
                    ),
                    remediation="Cap allowed field aliases per operation in GraphQL validation.",
                    cwe_id="CWE-400",
                )
            )

    directive_count = _count_directives_in_document(doc)
    if directive_count > active_policy.max_directives:
        raw_findings.append(
            Finding(
                rule_id="SPT-GQL-VAL-003",
                title=(
                    f"GraphQL document exceeds max directive count "
                    f"({directive_count} > {active_policy.max_directives})"
                ),
                description=(
                    f"Document declares {directive_count} directives, exceeding the defensive "
                    f"limit of {active_policy.max_directives}."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                operation_id="graphql:validate:directives",
                endpoint=endpoint,
                method="POST",
                protocol=ProtocolType.GRAPHQL,
                fingerprint=_gql_fingerprint(
                    "SPT-GQL-VAL-003", endpoint, "graphql:validate:directives"
                ),
                evidence=Evidence(
                    summary=(
                        f"Measured directive count {directive_count} exceeds policy "
                        f"max_directives {active_policy.max_directives}."
                    ),
                    details={
                        "directive_count": directive_count,
                        "max_directives": active_policy.max_directives,
                    },
                ),
                remediation="Enforce a strict maximum directive count per GraphQL document.",
                cwe_id="CWE-400",
            )
        )

    findings_by_fp: dict[str, Finding] = {}
    for finding in raw_findings:
        enriched = mapper.enrich_finding(finding)
        findings_by_fp.setdefault(enriched.fingerprint, enriched)
    return list(findings_by_fp.values())


def validate_graphql_payload(
    payload: dict[str, Any] | list[Any],
    *,
    policy: GraphQLQueryPolicy | None = None,
    schema: GraphQLSchema | None = None,
    endpoint: str = "/graphql",
) -> list[Finding]:
    """Validate a single JSON GraphQL request object or batched request array."""
    active_policy = policy or GraphQLQueryPolicy()
    mapper = ControlReferenceMapper()
    findings_by_fp: dict[str, Finding] = {}

    if isinstance(payload, list):
        if len(payload) > active_policy.max_batch_size:
            batch_finding = mapper.enrich_finding(
                Finding(
                    rule_id="SPT-GQL-VAL-005",
                    title=(
                        f"GraphQL batch request exceeds max size "
                        f"({len(payload)} > {active_policy.max_batch_size})"
                    ),
                    description=(
                        f"Batched GraphQL payload contains {len(payload)} operations, exceeding "
                        f"the defensive limit of {active_policy.max_batch_size}."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    operation_id="graphql:validate:batch-size",
                    endpoint=endpoint,
                    method="POST",
                    protocol=ProtocolType.GRAPHQL,
                    fingerprint=_gql_fingerprint(
                        "SPT-GQL-VAL-005", endpoint, "graphql:validate:batch-size"
                    ),
                    evidence=Evidence(
                        summary=(
                            f"Batch array length {len(payload)} exceeds policy max_batch_size "
                            f"{active_policy.max_batch_size}."
                        ),
                        details={
                            "batch_size": len(payload),
                            "max_batch_size": active_policy.max_batch_size,
                        },
                    ),
                    remediation="Disable query batching or cap array batch size at the gateway.",
                    cwe_id="CWE-770",
                )
            )
            findings_by_fp.setdefault(batch_finding.fingerprint, batch_finding)
        items: list[Any] = payload
    elif isinstance(payload, dict):
        items = [payload]
    else:
        raise GraphQLLoadError("GraphQL JSON payload must be an object or array of objects.")

    for item in items:
        if isinstance(item, dict) and isinstance(item.get("query"), str):
            for finding in validate_graphql_query_ast(
                item["query"],
                policy=active_policy,
                schema=schema,
                endpoint=endpoint,
            ):
                findings_by_fp.setdefault(finding.fingerprint, finding)

    return list(findings_by_fp.values())


def _read_bounded_utf8(path: Path) -> str:
    if not path.is_file():
        raise GraphQLLoadError(f"GraphQL file not found: {path}")
    if path.stat().st_size > MAX_GRAPHQL_SCHEMA_BYTES:
        raise GraphQLLoadError(
            f"GraphQL file {path} exceeds maximum allowed size "
            f"({MAX_GRAPHQL_SCHEMA_BYTES} bytes)."
        )
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise GraphQLLoadError(f"Failed to read GraphQL file {path}: {exc}") from exc


def lint_graphql_sdl_file(
    path: Path,
    *,
    base_url: str | None = None,
    environment: str = "production",
) -> ScanResult:
    """Load an offline `.graphql`/`.gql` SDL file and lint it for security misconfigurations."""
    sdl_text = _read_bounded_utf8(path)
    schema = load_graphql_schema_from_sdl(sdl_text)
    return lint_graphql_schema(
        schema,
        base_url=base_url or "https://offline.graphql.local/graphql",
        from_introspection=False,
        environment=environment,
        source=str(path),
    )


def lint_graphql_introspection_file(
    path: Path,
    *,
    base_url: str | None = None,
    environment: str = "production",
) -> ScanResult:
    """Load a saved GraphQL introspection JSON file and lint it for security misconfigurations."""
    raw_text = _read_bounded_utf8(path)
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise GraphQLLoadError(f"Invalid JSON in introspection file {path}: {exc}") from exc
    schema = load_graphql_schema_from_introspection(payload)
    return lint_graphql_schema(
        schema,
        base_url=base_url or "https://offline.graphql.local/graphql",
        from_introspection=True,
        environment=environment,
        source=str(path),
    )


def lint_graphql_query_file(
    path: Path,
    *,
    policy: GraphQLQueryPolicy | None = None,
    schema: GraphQLSchema | None = None,
    base_url: str = "https://offline.graphql.local/graphql",
) -> ScanResult:
    """Validate a `.graphql` query file or `.json` single/batch GraphQL payload offline."""
    started_at = datetime.now(UTC)
    origin, endpoint_path = _parse_origin_and_path(base_url)
    text = _read_bounded_utf8(path)

    stripped = text.lstrip()
    if path.suffix.lower() == ".json" or stripped.startswith(("{", "[")):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise GraphQLLoadError(f"Invalid JSON in GraphQL query file {path}: {exc}") from exc
        findings = validate_graphql_payload(
            payload,
            policy=policy,
            schema=schema,
            endpoint=endpoint_path,
        )
        ops_count = len(payload) if isinstance(payload, list) else 1
    else:
        findings = validate_graphql_query_ast(
            text,
            policy=policy,
            schema=schema,
            endpoint=endpoint_path,
        )
        ops_count = 1

    return ScanResult(
        target_base_url=origin,
        safety_profile=SafetyProfile.PASSIVE,
        started_at=started_at,
        completed_at=datetime.now(UTC),
        operations_scanned=ops_count,
        findings=findings,
    )
