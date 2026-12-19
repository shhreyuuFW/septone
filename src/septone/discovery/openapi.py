"""Safe OpenAPI 2.0/3.0/3.1 specification compiler producing an OperationGraph."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import yaml

from septone.discovery.schema import (
    DEFAULT_MAX_REF_DEPTH,
    DEFAULT_MAX_SCHEMA_NODES,
    SafeRefResolver,
    extract_primary_type,
    prefetch_remote_refs,
    synthesize_schema_example,
)
from septone.discovery.schema import (
    OpenAPILoadError as OpenAPILoadError,
)
from septone.models.operation import (
    OperationGraph,
    OperationNode,
    ParameterLocation,
    ParameterSpec,
    ProtocolType,
)
from septone.security.ssrf import TargetPolicyGuard

MAX_SPEC_BYTES = 10 * 1024 * 1024  # 10 MiB
HTTP_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)
_SERVER_VAR_RE = re.compile(r"\{([^}]+)\}")
_PREFERRED_MEDIA_TYPES: tuple[str, ...] = (
    "application/json",
    "application/x-www-form-urlencoded",
    "multipart/form-data",
)


def _substitute_server_variables(raw_url: str, server_obj: dict[str, Any]) -> str:
    variables = server_obj.get("variables")
    if not isinstance(variables, dict):
        return raw_url

    def _replace(match: re.Match[str]) -> str:
        var_name = match.group(1)
        var_spec = variables.get(var_name)
        if isinstance(var_spec, dict) and "default" in var_spec:
            return str(var_spec["default"])
        return match.group(0)

    return _SERVER_VAR_RE.sub(_replace, raw_url)


def _infer_base_url(spec: dict[str, Any], explicit_base_url: str | None) -> str:
    """Resolve target base URL from explicit override, OpenAPI 3.x servers, or Swagger 2.0."""
    if explicit_base_url:
        cleaned = explicit_base_url.strip().rstrip("/")
        if cleaned:
            return cleaned

    servers = spec.get("servers")
    if isinstance(servers, list) and servers:
        first_server = servers[0]
        if isinstance(first_server, dict):
            raw_url = str(first_server.get("url", "")).strip()
            resolved_url = _substitute_server_variables(raw_url, first_server)
            if resolved_url.startswith(("http://", "https://")):
                return resolved_url.rstrip("/")

    host = spec.get("host")
    if isinstance(host, str) and host.strip():
        schemes = spec.get("schemes")
        scheme = "https"
        if isinstance(schemes, list) and schemes:
            scheme = str(schemes[0]).strip().lower() or "https"
        base_path = str(spec.get("basePath", "")).strip()
        if base_path and not base_path.startswith("/"):
            base_path = f"/{base_path}"
        return f"{scheme}://{host.strip()}{base_path}".rstrip("/")

    raise OpenAPILoadError(
        "Unable to determine target base URL from OpenAPI spec; pass --base-url explicitly."
    )


def _extract_security(
    operation: dict[str, Any],
    spec: dict[str, Any],
) -> tuple[bool, tuple[str, ...]]:
    """Determine auth requirement and scheme names respecting `security: []` and `{}`."""
    raw_security = operation["security"] if "security" in operation else spec.get("security")
    if not isinstance(raw_security, list) or len(raw_security) == 0:
        return False, ()

    schemes: set[str] = set()
    allows_anonymous = False
    for entry in raw_security:
        if isinstance(entry, dict):
            if len(entry) == 0:
                allows_anonymous = True
            else:
                schemes.update(str(k) for k in entry)

    if allows_anonymous:
        return False, tuple(sorted(schemes))
    if not schemes:
        return False, ()
    return True, tuple(sorted(schemes))


def _first_media_or_param_example(obj: dict[str, Any]) -> Any:
    if "example" in obj and obj["example"] is not None:
        return obj["example"]
    examples = obj.get("examples")
    if isinstance(examples, list) and examples:
        return examples[0]
    if isinstance(examples, dict) and examples:
        first_entry = next(iter(examples.values()))
        if isinstance(first_entry, dict) and "value" in first_entry:
            return first_entry["value"]
        return first_entry
    return None


def _extract_schema_fields(
    schema: dict[str, Any],
    resolver: SafeRefResolver,
    *,
    active_doc: dict[str, Any] | None = None,
    base_doc_url: str = "",
) -> tuple[str, str | None, tuple[Any, ...], Any, bool, Any]:
    resolved_schema = schema
    if isinstance(schema.get("$ref"), str):
        resolved_ref, _, _ = resolver.resolve_ref(
            schema["$ref"],
            active_doc=active_doc,
            base_doc_url=base_doc_url,
        )
        siblings = {k: v for k, v in schema.items() if k != "$ref"}
        resolved_schema = {**resolved_ref, **siblings}

    schema_type, nullable = extract_primary_type(resolved_schema)
    raw_format = resolved_schema.get("format")
    schema_format = str(raw_format) if raw_format is not None else None
    raw_enum = resolved_schema.get("enum")
    enum_values = tuple(raw_enum) if isinstance(raw_enum, list) else ()
    default = resolved_schema.get("default")
    example = _first_media_or_param_example(resolved_schema)
    return schema_type, schema_format, enum_values, default, nullable, example


def _parse_parameters(
    raw_params: list[Any],
    resolver: SafeRefResolver,
) -> tuple[list[ParameterSpec], dict[str, Any] | None]:
    """Parse OpenAPI parameter definitions into ParameterSpecs and optional Swagger2 body."""
    parsed_params: list[ParameterSpec] = []
    swagger_body_param: dict[str, Any] | None = None
    location_map = {
        "path": ParameterLocation.PATH,
        "query": ParameterLocation.QUERY,
        "header": ParameterLocation.HEADER,
        "cookie": ParameterLocation.COOKIE,
        "body": ParameterLocation.BODY,
        "formdata": ParameterLocation.BODY,
    }

    for item in raw_params:
        if not isinstance(item, dict):
            continue
        param_obj = item
        active_doc = resolver.root_spec
        active_url = ""
        if isinstance(param_obj.get("$ref"), str):
            param_obj, active_doc, active_url = resolver.resolve_ref(param_obj["$ref"])
        resolver.check_nested_refs(param_obj, base_doc_url=active_url)

        name = str(param_obj.get("name", "")).strip()
        raw_in = str(param_obj.get("in", "")).strip().lower()
        location = location_map.get(raw_in)
        if not name or location is None:
            continue

        if raw_in == "body":
            swagger_body_param = param_obj
            continue

        schema = param_obj.get("schema")
        example = _first_media_or_param_example(param_obj)
        schema_type = "string"
        schema_format: str | None = None
        enum_values: tuple[Any, ...] = ()
        default: Any = param_obj.get("default")
        nullable = bool(param_obj.get("nullable", False))

        if isinstance(schema, dict):
            (
                schema_type,
                schema_format,
                enum_values,
                schema_default,
                nullable,
                schema_example,
            ) = _extract_schema_fields(
                schema,
                resolver,
                active_doc=active_doc,
                base_doc_url=active_url,
            )
            if default is None:
                default = schema_default
            if example is None:
                example = schema_example
        elif "type" in param_obj:
            schema_type, nullable = extract_primary_type(param_obj)
            raw_fmt = param_obj.get("format")
            schema_format = str(raw_fmt) if raw_fmt is not None else None
            raw_enum = param_obj.get("enum")
            if isinstance(raw_enum, list):
                enum_values = tuple(raw_enum)

        parsed_params.append(
            ParameterSpec(
                name=name,
                location=location,
                required=bool(param_obj.get("required", False)),
                schema_type=schema_type,
                schema_format=schema_format,
                enum_values=enum_values,
                default=default,
                nullable=nullable,
                example=example,
            )
        )
    return parsed_params, swagger_body_param


def _select_media_type(content: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
    lowered = {str(k).lower(): (str(k), v) for k, v in content.items() if isinstance(v, dict)}
    for preferred in _PREFERRED_MEDIA_TYPES:
        if preferred in lowered:
            return lowered[preferred]
    for lower_key, pair in lowered.items():
        if lower_key.endswith("+json"):
            return pair
    if lowered:
        return next(iter(lowered.values()))
    return None, None


def _collect_object_properties(
    schema: dict[str, Any],
    *,
    required_out: set[str],
    props_out: dict[str, dict[str, Any]],
) -> None:
    all_of = schema.get("allOf")
    if isinstance(all_of, list):
        for branch in all_of:
            if isinstance(branch, dict):
                _collect_object_properties(branch, required_out=required_out, props_out=props_out)
    raw_req = schema.get("required")
    if isinstance(raw_req, list):
        required_out.update(str(item) for item in raw_req)
    props = schema.get("properties")
    if isinstance(props, dict):
        for prop_name, prop_schema in props.items():
            if isinstance(prop_schema, dict):
                props_out[str(prop_name)] = prop_schema


def _parse_request_body(
    operation: dict[str, Any],
    spec: dict[str, Any],
    resolver: SafeRefResolver,
    *,
    swagger_body_param: dict[str, Any] | None,
    existing_params: list[ParameterSpec],
) -> tuple[str | None, dict[str, Any] | None, Any, bool, list[ParameterSpec]]:
    """Extract OAS 3.x requestBody or Swagger 2.0 body/formData schemas and examples."""
    raw_rb = operation.get("requestBody")
    if isinstance(raw_rb, dict):
        rb_obj = raw_rb
        active_doc = resolver.root_spec
        active_url = ""
        if isinstance(rb_obj.get("$ref"), str):
            rb_obj, active_doc, active_url = resolver.resolve_ref(rb_obj["$ref"])
        resolver.check_nested_refs(rb_obj, base_doc_url=active_url)

        required = bool(rb_obj.get("required", False))
        content = rb_obj.get("content")
        if not isinstance(content, dict) or not content:
            return None, None, None, required, []

        content_type, media_obj = _select_media_type(content)
        if media_obj is None:
            return content_type, None, None, required, []

        raw_schema = media_obj.get("schema")
        resolved_schema: dict[str, Any] | None = None
        if isinstance(raw_schema, dict):
            resolved_schema = resolver.dereference_schema(
                raw_schema,
                active_doc=active_doc,
                base_doc_url=active_url,
            )

        example = _first_media_or_param_example(media_obj)
        if example is None and resolved_schema is not None:
            example = synthesize_schema_example(resolved_schema, resolver)

        body_params: list[ParameterSpec] = []
        if resolved_schema is not None:
            req_fields: set[str] = set()
            prop_map: dict[str, dict[str, Any]] = {}
            _collect_object_properties(resolved_schema, required_out=req_fields, props_out=prop_map)
            for prop_name, prop_schema in prop_map.items():
                p_type, p_fmt, p_enum, p_def, p_null, p_ex = _extract_schema_fields(
                    prop_schema,
                    resolver,
                    active_doc=active_doc,
                    base_doc_url=active_url,
                )
                body_params.append(
                    ParameterSpec(
                        name=prop_name,
                        location=ParameterLocation.BODY,
                        required=prop_name in req_fields,
                        schema_type=p_type,
                        schema_format=p_fmt,
                        enum_values=p_enum,
                        default=p_def,
                        nullable=p_null,
                        example=p_ex,
                    )
                )

        return content_type, resolved_schema, example, required, body_params

    if swagger_body_param is not None:
        consumes = operation.get("consumes") or spec.get("consumes")
        content_type = "application/json"
        if isinstance(consumes, list) and consumes:
            content_type = str(consumes[0])
        required = bool(swagger_body_param.get("required", False))
        raw_schema = swagger_body_param.get("schema")
        resolved_schema = (
            resolver.dereference_schema(raw_schema) if isinstance(raw_schema, dict) else None
        )
        example = _first_media_or_param_example(swagger_body_param)
        if example is None and resolved_schema is not None:
            example = synthesize_schema_example(resolved_schema, resolver)

        body_params = []
        if resolved_schema is not None:
            req_fields = set()
            prop_map = {}
            _collect_object_properties(resolved_schema, required_out=req_fields, props_out=prop_map)
            for prop_name, prop_schema in prop_map.items():
                p_type, p_fmt, p_enum, p_def, p_null, p_ex = _extract_schema_fields(
                    prop_schema, resolver
                )
                body_params.append(
                    ParameterSpec(
                        name=prop_name,
                        location=ParameterLocation.BODY,
                        required=prop_name in req_fields,
                        schema_type=p_type,
                        schema_format=p_fmt,
                        enum_values=p_enum,
                        default=p_def,
                        nullable=p_null,
                        example=p_ex,
                    )
                )
        return content_type, resolved_schema, example, required, body_params

    form_params = [p for p in existing_params if p.location is ParameterLocation.BODY]
    if form_params:
        consumes = operation.get("consumes") or spec.get("consumes")
        content_type = "application/x-www-form-urlencoded"
        if isinstance(consumes, list) and consumes:
            content_type = str(consumes[0])
        form_example = {
            p.name: (
                p.example
                if p.example is not None
                else (p.default if p.default is not None else "string")
            )
            for p in form_params
        }
        return content_type, None, form_example, any(p.required for p in form_params), []

    return None, None, None, False, []


def parse_openapi_spec(
    spec: dict[str, Any],
    *,
    base_url: str | None = None,
    allow_remote_refs: bool = False,
    source: str = "openapi",
    external_docs: dict[str, dict[str, Any]] | None = None,
    max_ref_depth: int = DEFAULT_MAX_REF_DEPTH,
    max_schema_nodes: int = DEFAULT_MAX_SCHEMA_NODES,
) -> OperationGraph:
    """Parse an OpenAPI 2.0/3.0/3.1 mapping into a canonical OperationGraph."""
    if not isinstance(spec, dict) or "paths" not in spec or not isinstance(spec["paths"], dict):
        raise OpenAPILoadError("Invalid OpenAPI specification: missing 'paths' mapping.")

    resolved_base = _infer_base_url(spec, base_url)
    info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
    target_name = str(info.get("title", "")) if info else ""

    resolver = SafeRefResolver(
        spec,
        allow_remote_refs=allow_remote_refs,
        external_docs=external_docs,
        max_depth=max_ref_depth,
        max_nodes=max_schema_nodes,
    )

    operations: list[OperationNode] = []
    for raw_path, raw_path_item in spec["paths"].items():
        if not isinstance(raw_path_item, dict):
            continue
        path_item = raw_path_item
        if isinstance(path_item.get("$ref"), str):
            path_item, _, _ = resolver.resolve_ref(path_item["$ref"])

        path_level_params = path_item.get("parameters")
        base_params: list[ParameterSpec] = []
        base_body_param: dict[str, Any] | None = None
        if isinstance(path_level_params, list):
            base_params, base_body_param = _parse_parameters(path_level_params, resolver)

        for method_key, operation in path_item.items():
            method = str(method_key).upper()
            if method not in HTTP_METHODS or not isinstance(operation, dict):
                continue

            resolver.check_nested_refs(operation)
            op_params_raw = operation.get("parameters")
            op_params: list[ParameterSpec] = []
            op_body_param: dict[str, Any] | None = None
            if isinstance(op_params_raw, list):
                op_params, op_body_param = _parse_parameters(op_params_raw, resolver)

            merged: dict[tuple[str, ParameterLocation], ParameterSpec] = {
                (p.name, p.location): p for p in base_params
            }
            for p in op_params:
                merged[(p.name, p.location)] = p

            swagger_body = op_body_param or base_body_param
            rb_ct, rb_schema, rb_example, rb_required, rb_params = _parse_request_body(
                operation,
                spec,
                resolver,
                swagger_body_param=swagger_body,
                existing_params=list(merged.values()),
            )
            for p in rb_params:
                merged.setdefault((p.name, p.location), p)

            requires_auth, security_schemes = _extract_security(operation, spec)
            norm_path = str(raw_path)
            if not norm_path.startswith("/"):
                norm_path = f"/{norm_path}"

            op_id = str(operation.get("operationId") or f"{method}:{norm_path}")
            summary = str(operation.get("summary") or operation.get("description") or "")
            raw_tags = operation.get("tags")
            tags = tuple(str(t) for t in raw_tags) if isinstance(raw_tags, list) else ()

            responses = operation.get("responses")
            status_codes = (
                tuple(str(code) for code in responses)
                if isinstance(responses, dict)
                else ()
            )

            operations.append(
                OperationNode(
                    operation_id=op_id,
                    protocol=ProtocolType.REST,
                    method=method,
                    path=norm_path,
                    base_url=resolved_base,
                    summary=summary,
                    parameters=tuple(merged.values()),
                    requires_auth=requires_auth,
                    security_schemes=security_schemes,
                    request_body_content_type=rb_ct,
                    request_body_schema=rb_schema,
                    request_body_example=rb_example,
                    request_body_required=rb_required,
                    response_status_codes=status_codes,
                    tags=tags,
                    deprecated=bool(operation.get("deprecated", False)),
                )
            )

    return OperationGraph(
        target_name=target_name,
        base_url=resolved_base,
        operations=operations,
        source=source,
    )


def _decode_spec_bytes(raw_bytes: bytes, hint: str) -> dict[str, Any]:
    """Decode JSON or YAML OpenAPI payload bytes into a dict."""
    if len(raw_bytes) > MAX_SPEC_BYTES:
        raise OpenAPILoadError(
            f"OpenAPI specification exceeds maximum allowed size ({MAX_SPEC_BYTES} bytes)."
        )
    text = raw_bytes.decode("utf-8")
    lower_hint = hint.lower()
    if lower_hint.endswith((".yaml", ".yml")):
        loaded = yaml.safe_load(text)
    else:
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError:
            loaded = yaml.safe_load(text)

    if not isinstance(loaded, dict):
        raise OpenAPILoadError("OpenAPI specification root must be a JSON/YAML object.")
    return loaded


def load_openapi_from_file(
    path: Path,
    *,
    base_url: str | None = None,
    allow_remote_refs: bool = False,
) -> OperationGraph:
    """Load and parse a local OpenAPI JSON or YAML file."""
    if not path.is_file():
        raise OpenAPILoadError(f"OpenAPI file not found: {path}")
    file_size = path.stat().st_size
    if file_size > MAX_SPEC_BYTES:
        raise OpenAPILoadError(
            f"OpenAPI file {path} exceeds maximum allowed size ({MAX_SPEC_BYTES} bytes)."
        )

    raw_bytes = path.read_bytes()
    spec = _decode_spec_bytes(raw_bytes, path.name)
    return parse_openapi_spec(
        spec,
        base_url=base_url,
        allow_remote_refs=allow_remote_refs,
        source=str(path),
    )


async def load_openapi_from_url(
    spec_url: str,
    *,
    client: httpx.AsyncClient,
    base_url: str | None = None,
    allow_remote_refs: bool = False,
    target_guard: TargetPolicyGuard | None = None,
) -> OperationGraph:
    """Fetch and parse an OpenAPI JSON or YAML specification from an HTTP(S) URL."""
    try:
        response = await client.get(spec_url)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise OpenAPILoadError(f"Failed to fetch OpenAPI spec from {spec_url}: {exc}") from exc

    content_type = response.headers.get("content-type", "")
    hint = ".yaml" if "yaml" in content_type.lower() else spec_url
    spec = _decode_spec_bytes(response.content, hint)

    origin = ""
    parsed = urlsplit(spec_url)
    if parsed.scheme and parsed.netloc:
        origin = f"{parsed.scheme}://{parsed.netloc}"

    effective_base = base_url
    if not effective_base:
        servers = spec.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            raw_srv = _substitute_server_variables(
                str(servers[0].get("url", "")).strip(), servers[0]
            )
            if raw_srv.startswith("/") and origin:
                effective_base = f"{origin}{raw_srv}".rstrip("/")
        if not effective_base:
            try:
                _infer_base_url(spec, None)
            except OpenAPILoadError:
                effective_base = origin or None

    external_docs: dict[str, dict[str, Any]] | None = None
    if allow_remote_refs:
        guard = target_guard or TargetPolicyGuard()
        external_docs = await prefetch_remote_refs(
            spec,
            client=client,
            target_guard=guard,
            base_url=spec_url,
        )

    return parse_openapi_spec(
        spec,
        base_url=effective_base,
        allow_remote_refs=allow_remote_refs,
        source=spec_url,
        external_docs=external_docs,
    )
