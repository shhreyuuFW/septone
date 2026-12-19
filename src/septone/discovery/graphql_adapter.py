"""GraphQL SDL & introspection AST adapter producing a normalized OperationGraph."""

from __future__ import annotations

import json
from collections import deque
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

import httpx
from graphql import (
    GraphQLError,
    GraphQLField,
    GraphQLInputType,
    GraphQLInterfaceType,
    GraphQLNamedType,
    GraphQLObjectType,
    GraphQLOutputType,
    GraphQLSchema,
    IntrospectionQuery,
    Undefined,
    build_client_schema,
    build_schema,
    get_introspection_query,
    get_named_type,
    is_enum_type,
    is_input_object_type,
    is_interface_type,
    is_leaf_type,
    is_list_type,
    is_non_null_type,
    is_object_type,
    is_scalar_type,
    is_union_type,
    parse,
)

from septone.models.operation import (
    OperationGraph,
    OperationNode,
    ParameterLocation,
    ParameterSpec,
    ProtocolType,
)

MAX_GRAPHQL_SCHEMA_BYTES = 10 * 1024 * 1024  # 10 MiB
DEFAULT_MAX_SELECTION_DEPTH = 3


class GraphQLLoadError(ValueError):
    """Raised when a GraphQL SDL or introspection payload cannot be loaded safely."""


def _unwrap_non_null(gql_type: Any) -> Any:
    return gql_type.of_type if is_non_null_type(gql_type) else gql_type


def _has_required_args(field: GraphQLField) -> bool:
    return any(
        is_non_null_type(arg.type) and arg.default_value is Undefined
        for arg in field.args.values()
    )


def classify_return_kind(named_type: GraphQLNamedType) -> str:
    """Classify a named GraphQL output type into scalar, enum, object, interface, or union."""
    if is_scalar_type(named_type):
        return "scalar"
    if is_enum_type(named_type):
        return "enum"
    if is_object_type(named_type):
        return "object"
    if is_interface_type(named_type):
        return "interface"
    if is_union_type(named_type):
        return "union"
    return "scalar"


def split_object_fields(
    gql_type: GraphQLObjectType | GraphQLInterfaceType,
) -> tuple[list[str], list[str]]:
    """Separate scalar/enum leaf fields from composite object/interface/union fields."""
    leaf_fields: list[str] = []
    composite_fields: list[str] = []
    for name, field in gql_type.fields.items():
        if name.startswith("__"):
            continue
        named_ret = get_named_type(field.type)
        if is_leaf_type(named_ret):
            leaf_fields.append(name)
        else:
            composite_fields.append(name)
    return leaf_fields, composite_fields


def _find_cycle_prefix_and_loop(
    schema: GraphQLSchema,
    start_type: GraphQLNamedType,
    *,
    max_depth: int = 8,
) -> tuple[list[str], list[str]]:
    """Return `(prefix_edges, repeating_cycle_edges)` for a composite return type."""
    if not (is_object_type(start_type) or is_interface_type(start_type)):
        return [], []

    queue: deque[tuple[GraphQLNamedType, list[str], list[str]]] = deque(
        [(start_type, [start_type.name], [])]
    )
    visited_states: set[tuple[str, int]] = {(start_type.name, 0)}

    while queue:
        cur_type, type_trail, edge_trail = queue.popleft()
        if len(edge_trail) >= max_depth:
            continue

        candidate_types: list[GraphQLObjectType | GraphQLInterfaceType] = []
        if is_object_type(cur_type) or is_interface_type(cur_type):
            candidate_types.append(cur_type)
        elif is_union_type(cur_type):
            candidate_types.extend(schema.get_possible_types(cur_type)[:2])

        for composite in candidate_types:
            for field_name, field in composite.fields.items():
                if field_name.startswith("__") or _has_required_args(field):
                    continue
                next_named = get_named_type(field.type)
                if is_leaf_type(next_named):
                    continue

                next_edges = [*edge_trail, field_name]
                if next_named.name in type_trail:
                    loop_start = type_trail.index(next_named.name)
                    return next_edges[:loop_start], next_edges[loop_start:]

                state = (next_named.name, len(next_edges))
                if state not in visited_states and (
                    is_object_type(next_named) or is_interface_type(next_named)
                ):
                    visited_states.add(state)
                    queue.append((next_named, [*type_trail, next_named.name], next_edges))

    return [], []


def find_object_cycle_path(
    schema: GraphQLSchema,
    start_type: GraphQLNamedType,
    *,
    max_depth: int = 8,
) -> list[str]:
    """Find shortest valid non-scalar traversal path forming a recursive type cycle."""
    prefix, loop = _find_cycle_prefix_and_loop(schema, start_type, max_depth=max_depth)
    return [*prefix, *loop]


def synthesize_graphql_input_value(
    input_type: GraphQLInputType,
    *,
    max_depth: int = 5,
    _seen: frozenset[str] = frozenset(),
    _depth: int = 0,
) -> Any:
    """Synthesize a valid representative JSON variable value for a GraphQLInputType."""
    unwrapped = _unwrap_non_null(input_type)
    if _depth > max_depth:
        return {}

    if is_list_type(unwrapped):
        elem = synthesize_graphql_input_value(
            unwrapped.of_type,
            max_depth=max_depth,
            _seen=_seen,
            _depth=_depth + 1,
        )
        return [elem]

    if is_enum_type(unwrapped):
        return next(iter(unwrapped.values.keys()), "ENUM_VALUE")

    if is_scalar_type(unwrapped):
        scalar_name = unwrapped.name
        if scalar_name == "Int":
            return 1
        if scalar_name == "Float":
            return 1.0
        if scalar_name == "Boolean":
            return True
        if scalar_name == "ID":
            return "1"
        return "septone-probe"

    if is_input_object_type(unwrapped):
        if unwrapped.name in _seen:
            return {}
        next_seen = _seen | {unwrapped.name}
        result: dict[str, Any] = {}
        for field_name, input_field in unwrapped.fields.items():
            is_req = is_non_null_type(input_field.type) and input_field.default_value is Undefined
            field_named = get_named_type(input_field.type)
            if is_req or is_leaf_type(field_named):
                result[field_name] = synthesize_graphql_input_value(
                    input_field.type,
                    max_depth=max_depth,
                    _seen=next_seen,
                    _depth=_depth + 1,
                )
        return result

    return "septone-probe"


def _select_leaf_fields_for_object(
    gql_type: GraphQLObjectType | GraphQLInterfaceType,
    *,
    exclude: frozenset[str] = frozenset(),
) -> list[str]:
    selected: list[str] = []
    for field_name, field in gql_type.fields.items():
        if field_name.startswith("__") or field_name in exclude or _has_required_args(field):
            continue
        if is_leaf_type(get_named_type(field.type)):
            selected.append(field_name)
    return selected


def build_selection_set(
    schema: GraphQLSchema,
    return_type: GraphQLOutputType,
    *,
    max_depth: int = DEFAULT_MAX_SELECTION_DEPTH,
    _seen_types: frozenset[str] = frozenset(),
    _depth: int = 0,
) -> str:
    """Build a syntactically & semantically valid GraphQL selection set for `return_type`."""
    named = get_named_type(return_type)
    if is_leaf_type(named):
        return ""

    if is_object_type(named):
        next_seen = _seen_types | {named.name}
        parts = _select_leaf_fields_for_object(named)
        if _depth < max_depth:
            for field_name, field in named.fields.items():
                if field_name.startswith("__") or _has_required_args(field):
                    continue
                sub_named = get_named_type(field.type)
                if is_leaf_type(sub_named) or sub_named.name in next_seen:
                    continue
                sub_sel = build_selection_set(
                    schema,
                    field.type,
                    max_depth=max_depth,
                    _seen_types=next_seen,
                    _depth=_depth + 1,
                )
                if sub_sel:
                    parts.append(f"{field_name} {sub_sel}")
        if not parts:
            parts.append("__typename")
        return "{ " + " ".join(parts) + " }"

    if is_interface_type(named):
        iface_leafs = _select_leaf_fields_for_object(named)
        parts = [*iface_leafs, "__typename"]
        if _depth < max_depth:
            iface_set = frozenset(iface_leafs)
            for impl_type in schema.get_possible_types(named)[:3]:
                extra_leafs = _select_leaf_fields_for_object(impl_type, exclude=iface_set)
                if extra_leafs:
                    parts.append(f"... on {impl_type.name} {{ {' '.join(extra_leafs)} }}")
        return "{ " + " ".join(parts) + " }"

    if is_union_type(named):
        parts = ["__typename"]
        if _depth < max_depth:
            for member in schema.get_possible_types(named):
                member_sel = build_selection_set(
                    schema,
                    member,
                    max_depth=max_depth,
                    _seen_types=_seen_types | {named.name},
                    _depth=_depth + 1,
                )
                if member_sel:
                    parts.append(f"... on {member.name} {member_sel}")
        return "{ " + " ".join(parts) + " }"

    return "{ __typename }"


def build_operation_document(
    schema: GraphQLSchema,
    op_type: str,
    field_name: str,
    field: GraphQLField,
    *,
    max_depth: int = DEFAULT_MAX_SELECTION_DEPTH,
) -> tuple[str, dict[str, Any], str]:
    """Generate a validated GraphQL query/mutation/subscription document and variables."""
    op_name = f"Spt_{op_type}_{field_name}"
    var_defs: list[str] = []
    arg_bindings: list[str] = []
    variables: dict[str, Any] = {}

    for arg_name, arg in field.args.items():
        var_defs.append(f"${arg_name}: {arg.type}")
        arg_bindings.append(f"{arg_name}: ${arg_name}")
        variables[arg_name] = synthesize_graphql_input_value(arg.type)

    var_decl = f"({', '.join(var_defs)})" if var_defs else ""
    arg_call = f"({', '.join(arg_bindings)})" if arg_bindings else ""
    selection = build_selection_set(schema, field.type, max_depth=max_depth)
    sel_part = f" {selection}" if selection else ""

    query_str = f"{op_type} {op_name}{var_decl} {{ {field_name}{arg_call}{sel_part} }}"
    parse(query_str)
    return query_str, variables, op_name


def build_nested_depth_query(
    schema: GraphQLSchema,
    root_field_name: str,
    depth: int,
) -> str | None:
    """Build a valid cyclic nested GraphQL query of `depth` composite levels for DoS checks."""
    if depth < 1 or schema.query_type is None:
        return None
    root_field = schema.query_type.fields.get(root_field_name)
    if root_field is None:
        return None

    start_named = get_named_type(root_field.type)
    prefix, loop = _find_cycle_prefix_and_loop(schema, start_named)
    if not loop:
        return None

    edges: list[str] = []
    for edge in prefix:
        if len(edges) >= depth:
            break
        edges.append(edge)
    idx = 0
    while len(edges) < depth:
        edges.append(loop[idx % len(loop)])
        idx += 1

    # Walk down the edges to find the innermost composite type for leaf termination
    cur_type: GraphQLNamedType = start_named
    for edge in edges:
        if not (is_object_type(cur_type) or is_interface_type(cur_type)):
            return None
        sub_field = cur_type.fields.get(edge)
        if sub_field is None:
            return None
        cur_type = get_named_type(sub_field.type)

    inner_sel = build_selection_set(schema, cast(GraphQLOutputType, cur_type), max_depth=0)
    if not inner_sel:
        inner_sel = "{ __typename }"

    wrapped = inner_sel
    for edge in reversed(edges):
        wrapped = f"{{ {edge} {wrapped} }}"

    var_defs = [f"${arg_name}: {arg.type}" for arg_name, arg in root_field.args.items()]
    arg_bindings = [f"{arg_name}: ${arg_name}" for arg_name in root_field.args]
    var_decl = f"({', '.join(var_defs)})" if var_defs else ""
    arg_call = f"({', '.join(arg_bindings)})" if arg_bindings else ""

    query_str = (
        f"query SptDepth_{root_field_name}{var_decl} {{ {root_field_name}{arg_call} {wrapped} }}"
    )
    parse(query_str)
    return query_str


def load_graphql_schema_from_sdl(sdl_text: str) -> GraphQLSchema:
    """Compile a GraphQL SDL text string into a GraphQLSchema with size guard."""
    raw_bytes = sdl_text.encode("utf-8")
    if len(raw_bytes) > MAX_GRAPHQL_SCHEMA_BYTES:
        raise GraphQLLoadError(
            f"GraphQL SDL exceeds maximum allowed size ({MAX_GRAPHQL_SCHEMA_BYTES} bytes)."
        )
    if not sdl_text.strip():
        raise GraphQLLoadError("GraphQL SDL input cannot be empty.")

    try:
        return build_schema(sdl_text)
    except (GraphQLError, TypeError, ValueError) as exc:
        raise GraphQLLoadError(f"Invalid GraphQL SDL schema: {exc}") from exc


def load_graphql_schema_from_introspection(payload: dict[str, Any]) -> GraphQLSchema:
    """Build a GraphQLSchema from an introspection JSON response payload."""
    if not isinstance(payload, dict):
        raise GraphQLLoadError("Introspection payload must be a JSON object.")

    data_node = payload.get("data")
    if isinstance(data_node, dict) and "__schema" in data_node:
        schema_root = data_node
    elif "__schema" in payload:
        schema_root = payload
    else:
        raise GraphQLLoadError(
            "Introspection response missing '__schema' (introspection may be disabled)."
        )

    if not isinstance(schema_root.get("__schema"), dict):
        raise GraphQLLoadError("Invalid introspection '__schema' structure.")

    try:
        return build_client_schema(cast(IntrospectionQuery, schema_root))
    except (GraphQLError, KeyError, TypeError, ValueError) as exc:
        raise GraphQLLoadError(f"Failed to build GraphQL schema from introspection: {exc}") from exc


async def fetch_graphql_introspection(
    endpoint_url: str,
    *,
    client: httpx.AsyncClient,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Execute a standard GraphQL introspection query against an HTTP(S) endpoint."""
    cleaned_url = endpoint_url.strip()
    if not cleaned_url.lower().startswith(("http://", "https://")):
        raise GraphQLLoadError(
            f"GraphQL endpoint URL must use http:// or https://: {endpoint_url!r}"
        )

    req_headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)

    try:
        response = await client.post(
            cleaned_url,
            json={"query": get_introspection_query(descriptions=True)},
            headers=req_headers,
        )
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise GraphQLLoadError(
            f"Failed to fetch GraphQL introspection from {cleaned_url}: {exc}"
        ) from exc

    if len(response.content) > MAX_GRAPHQL_SCHEMA_BYTES:
        raise GraphQLLoadError(
            "GraphQL introspection exceeds maximum allowed size "
            f"({MAX_GRAPHQL_SCHEMA_BYTES} bytes)."
        )

    try:
        payload = response.json()
    except ValueError as exc:
        raise GraphQLLoadError(
            f"GraphQL introspection returned invalid JSON from {cleaned_url}: {exc}"
        ) from exc

    if not isinstance(payload, dict) or not isinstance(
        (payload.get("data") or {}).get("__schema"), dict
    ):
        raise GraphQLLoadError(
            f"GraphQL endpoint {cleaned_url} did not return a valid '__schema' object."
        )
    return payload


def _arg_schema_details(arg_type: GraphQLInputType) -> tuple[str, tuple[Any, ...], bool]:
    nullable = not is_non_null_type(arg_type)
    unwrapped = _unwrap_non_null(arg_type)
    if is_list_type(unwrapped):
        return "array", (), nullable
    if is_enum_type(unwrapped):
        return "string", tuple(unwrapped.values.keys()), nullable
    if is_input_object_type(unwrapped):
        return "object", (), nullable
    if is_scalar_type(unwrapped):
        scalar_map = {
            "Int": "integer",
            "Float": "number",
            "Boolean": "boolean",
            "ID": "string",
            "String": "string",
        }
        return scalar_map.get(unwrapped.name, "string"), (), nullable
    return "string", (), nullable


def compile_graphql_schema(
    schema: GraphQLSchema,
    *,
    endpoint_url: str,
    source: str = "graphql",
    include_subscriptions: bool = False,
    max_selection_depth: int = DEFAULT_MAX_SELECTION_DEPTH,
) -> OperationGraph:
    """Compile a GraphQLSchema AST into a canonical OperationGraph."""
    cleaned_url = endpoint_url.strip()
    split = urlsplit(cleaned_url)
    if split.scheme.lower() not in {"http", "https"} or not split.netloc:
        raise GraphQLLoadError(
            f"GraphQL endpoint URL must include scheme and host: {endpoint_url!r}"
        )

    origin = f"{split.scheme.lower()}://{split.netloc}"
    endpoint_path = split.path or "/graphql"

    root_specs: list[tuple[str, GraphQLObjectType | None]] = [
        ("query", schema.query_type),
        ("mutation", schema.mutation_type),
    ]
    if include_subscriptions:
        root_specs.append(("subscription", schema.subscription_type))

    operations: list[OperationNode] = []
    for op_type, root_obj in root_specs:
        if root_obj is None:
            continue
        for field_name, field in root_obj.fields.items():
            if field_name.startswith("__"):
                continue

            query_str, variables, op_name = build_operation_document(
                schema,
                op_type,
                field_name,
                field,
                max_depth=max_selection_depth,
            )

            params: list[ParameterSpec] = []
            for arg_name, arg in field.args.items():
                s_type, enum_vals, nullable = _arg_schema_details(arg.type)
                default_val = None if arg.default_value is Undefined else arg.default_value
                params.append(
                    ParameterSpec(
                        name=arg_name,
                        location=ParameterLocation.BODY,
                        required=is_non_null_type(arg.type) and arg.default_value is Undefined,
                        schema_type=s_type,
                        enum_values=enum_vals,
                        default=default_val,
                        nullable=nullable,
                        example=variables.get(arg_name),
                    )
                )

            named_ret = get_named_type(field.type)
            ret_kind = classify_return_kind(named_ret)
            if is_object_type(named_ret) or is_interface_type(named_ret):
                scalar_fields, non_scalar_fields = split_object_fields(named_ret)
            else:
                scalar_fields, non_scalar_fields = [], []

            cycle_path = find_object_cycle_path(schema, named_ret)

            operations.append(
                OperationNode(
                    operation_id=f"graphql:{op_type}:{field_name}",
                    protocol=ProtocolType.GRAPHQL,
                    method="POST",
                    path=endpoint_path,
                    base_url=origin,
                    summary=field.description or "",
                    parameters=tuple(params),
                    request_body_content_type="application/json",
                    request_body_example={
                        "query": query_str,
                        "variables": variables,
                        "operationName": op_name,
                    },
                    request_body_required=True,
                    tags=(op_type,),
                    deprecated=field.deprecation_reason is not None,
                    metadata={
                        "graphql_operation_type": op_type,
                        "graphql_field_name": field_name,
                        "graphql_return_type": named_ret.name,
                        "graphql_return_kind": ret_kind,
                        "graphql_has_recursive_cycle": bool(cycle_path),
                        "graphql_cycle_path": cycle_path,
                        "graphql_scalar_fields": scalar_fields,
                        "graphql_non_scalar_fields": non_scalar_fields,
                    },
                )
            )

    return OperationGraph(
        target_name="GraphQL API",
        base_url=origin,
        operations=operations,
        source=source,
    )


def load_graphql_from_sdl_file(
    path: Path,
    *,
    endpoint_url: str,
    include_subscriptions: bool = False,
) -> OperationGraph:
    """Load an offline `.graphql`/`.gql` SDL schema file into an OperationGraph."""
    if not path.is_file():
        raise GraphQLLoadError(f"GraphQL SDL file not found: {path}")
    if path.stat().st_size > MAX_GRAPHQL_SCHEMA_BYTES:
        raise GraphQLLoadError(
            f"GraphQL SDL file {path} exceeds maximum allowed size "
            f"({MAX_GRAPHQL_SCHEMA_BYTES} bytes)."
        )

    try:
        sdl_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise GraphQLLoadError(f"Failed to read GraphQL SDL file {path}: {exc}") from exc

    schema = load_graphql_schema_from_sdl(sdl_text)
    return compile_graphql_schema(
        schema,
        endpoint_url=endpoint_url,
        source=str(path),
        include_subscriptions=include_subscriptions,
    )


def load_graphql_from_introspection_file(
    path: Path,
    *,
    endpoint_url: str,
    include_subscriptions: bool = False,
) -> OperationGraph:
    """Load a saved GraphQL JSON introspection file into an OperationGraph."""
    if not path.is_file():
        raise GraphQLLoadError(f"GraphQL introspection file not found: {path}")
    if path.stat().st_size > MAX_GRAPHQL_SCHEMA_BYTES:
        raise GraphQLLoadError(
            f"GraphQL introspection file {path} exceeds maximum allowed size "
            f"({MAX_GRAPHQL_SCHEMA_BYTES} bytes)."
        )

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GraphQLLoadError(f"Failed to parse GraphQL introspection file {path}: {exc}") from exc

    schema = load_graphql_schema_from_introspection(payload)
    return compile_graphql_schema(
        schema,
        endpoint_url=endpoint_url,
        source=str(path),
        include_subscriptions=include_subscriptions,
    )


async def load_graphql_from_url(
    endpoint_url: str,
    *,
    client: httpx.AsyncClient,
    headers: dict[str, str] | None = None,
    include_subscriptions: bool = False,
) -> OperationGraph:
    """Introspect a live GraphQL HTTP(S) endpoint and compile it into an OperationGraph."""
    payload = await fetch_graphql_introspection(endpoint_url, client=client, headers=headers)
    schema = load_graphql_schema_from_introspection(payload)
    return compile_graphql_schema(
        schema,
        endpoint_url=endpoint_url,
        source=endpoint_url,
        include_subscriptions=include_subscriptions,
    )
