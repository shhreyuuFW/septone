"""Safe OpenAPI $ref resolution, SSRF-guarded remote ref fetching, and schema synthesis."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
import yaml

from septone.security.ssrf import TargetPolicyGuard, TargetPolicyViolation

DEFAULT_MAX_REF_DEPTH = 32
DEFAULT_MAX_SCHEMA_NODES = 2000
DEFAULT_MAX_REMOTE_REF_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_MAX_REMOTE_REFS = 16

_FORMAT_EXAMPLES: dict[str, str] = {
    "email": "user@example.test",
    "idn-email": "user@example.test",
    "uuid": "00000000-0000-4000-8000-000000000001",
    "uri": "https://example.test/resource",
    "url": "https://example.test/resource",
    "iri": "https://example.test/resource",
    "date": "2026-01-01",
    "date-time": "2026-01-01T00:00:00Z",
    "time": "12:00:00Z",
    "ipv4": "198.51.100.1",
    "ipv6": "2001:db8::1",
    "hostname": "api.example.test",
    "idn-hostname": "api.example.test",
    "password": "ExamplePass123!",
    "byte": "Z3JheWJveA==",
}


class OpenAPILoadError(ValueError):
    """Raised when an OpenAPI specification cannot be loaded or safely parsed."""


def extract_primary_type(schema: dict[str, Any]) -> tuple[str, bool]:
    """Extract primary JSON Schema type and nullability for OpenAPI 3.0 and 3.1."""
    nullable = bool(schema.get("nullable", False))
    raw_type = schema.get("type")

    if isinstance(raw_type, list):
        str_types = [str(item) for item in raw_type]
        if "null" in str_types:
            nullable = True
        non_null = [t for t in str_types if t != "null"]
        primary = non_null[0] if non_null else "null"
        return primary, nullable

    if isinstance(raw_type, str) and raw_type:
        return raw_type, nullable

    if "properties" in schema or "additionalProperties" in schema:
        return "object", nullable
    if "items" in schema or "prefixItems" in schema:
        return "array", nullable
    return "string", nullable


def _decode_external_doc(raw_bytes: bytes, hint: str) -> dict[str, Any]:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OpenAPILoadError(f"Remote $ref document is not valid UTF-8: {exc}") from exc

    lower_hint = hint.lower()
    try:
        if lower_hint.endswith((".yaml", ".yml")):
            loaded = yaml.safe_load(text)
        else:
            try:
                loaded = json.loads(text)
            except json.JSONDecodeError:
                loaded = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise OpenAPILoadError(f"Failed to parse remote $ref YAML/JSON: {exc}") from exc

    if not isinstance(loaded, dict):
        raise OpenAPILoadError("Remote $ref document root must be a JSON/YAML object.")
    return loaded


def _resolve_external_doc_url(raw_doc_part: str, parent_doc_url: str) -> str:
    lower = raw_doc_part.lower()
    if lower.startswith("file:"):
        raise OpenAPILoadError(f"Unsupported or unsafe external $ref: {raw_doc_part}")
    if lower.startswith(("http://", "https://")):
        return raw_doc_part
    if parent_doc_url.lower().startswith(("http://", "https://")):
        joined = urljoin(parent_doc_url, raw_doc_part)
        parsed = urlsplit(joined)
        if parsed.scheme.lower() in {"http", "https"}:
            return joined
    raise OpenAPILoadError(f"Unsupported or unsafe external $ref: {raw_doc_part}")


def _collect_external_refs(node: Any) -> list[str]:
    refs: list[str] = []
    if isinstance(node, dict):
        ref_val = node.get("$ref")
        if isinstance(ref_val, str) and ref_val != "#" and not ref_val.startswith("#/"):
            refs.append(ref_val)
        for val in node.values():
            refs.extend(_collect_external_refs(val))
    elif isinstance(node, list):
        for item in node:
            refs.extend(_collect_external_refs(item))
    return refs


async def prefetch_remote_refs(
    spec: dict[str, Any],
    *,
    client: httpx.AsyncClient,
    target_guard: TargetPolicyGuard,
    base_url: str | None = None,
    max_remote_refs: int = DEFAULT_MAX_REMOTE_REFS,
    max_bytes: int = DEFAULT_MAX_REMOTE_REF_BYTES,
) -> dict[str, dict[str, Any]]:
    """Pre-fetch external HTTP(S) `$ref` documents after enforcing TargetPolicyGuard."""
    fetched: dict[str, dict[str, Any]] = {}
    queue: list[tuple[dict[str, Any], str]] = [(spec, base_url or "")]

    while queue:
        current_doc, parent_url = queue.pop(0)
        for raw_ref in _collect_external_refs(current_doc):
            raw_doc_part, _, _ = raw_ref.partition("#")
            if not raw_doc_part:
                continue

            doc_url = _resolve_external_doc_url(raw_doc_part, parent_url)
            if doc_url in fetched:
                continue

            if len(fetched) >= max_remote_refs:
                raise OpenAPILoadError(
                    f"Exceeded maximum remote $ref document count ({max_remote_refs})."
                )

            try:
                target_guard.validate_url(doc_url)
            except TargetPolicyViolation as exc:
                raise OpenAPILoadError(f"Blocked remote $ref URL '{doc_url}': {exc}") from exc

            try:
                response = await client.get(doc_url)
                response.raise_for_status()
            except httpx.HTTPError as exc:
                raise OpenAPILoadError(
                    f"Failed to fetch remote $ref document '{doc_url}': {exc}"
                ) from exc

            if len(response.content) > max_bytes:
                raise OpenAPILoadError(
                    f"Remote $ref '{doc_url}' exceeds maximum allowed size ({max_bytes} bytes)."
                )

            content_type = response.headers.get("content-type", "")
            hint = ".yaml" if "yaml" in content_type.lower() else doc_url
            parsed_doc = _decode_external_doc(response.content, hint)
            fetched[doc_url] = parsed_doc
            queue.append((parsed_doc, doc_url))

    return fetched


class SafeRefResolver:
    """Cycle-safe and budget-bounded JSON pointer and OpenAPI `$ref` resolver."""

    def __init__(
        self,
        root_spec: dict[str, Any],
        *,
        allow_remote_refs: bool = False,
        external_docs: dict[str, dict[str, Any]] | None = None,
        max_depth: int = DEFAULT_MAX_REF_DEPTH,
        max_nodes: int = DEFAULT_MAX_SCHEMA_NODES,
    ) -> None:
        self.root_spec = root_spec
        self.allow_remote_refs = allow_remote_refs
        self._external_docs: dict[str, dict[str, Any]] = dict(external_docs or {})
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self._node_count = 0

    def _consume_node_budget(self) -> None:
        self._node_count += 1
        if self._node_count > self.max_nodes:
            raise OpenAPILoadError(
                f"Schema exceeds maximum node budget ({self.max_nodes}); aborting expansion."
            )

    def resolve_pointer(self, pointer: str, doc: dict[str, Any]) -> Any:
        """Resolve an RFC 6901 JSON pointer (`#/...` or `#`) against `doc`."""
        if pointer in {"", "#"}:
            return doc

        if pointer.startswith("#/"):
            raw_parts = pointer[2:].split("/")
        elif pointer.startswith("/"):
            raw_parts = pointer[1:].split("/")
        else:
            raise OpenAPILoadError(f"Invalid JSON pointer: {pointer!r}")

        current: Any = doc
        for raw_part in raw_parts:
            part = raw_part.replace("~1", "/").replace("~0", "~")
            if isinstance(current, dict):
                if part not in current:
                    raise OpenAPILoadError(f"Unresolvable JSON pointer: {pointer}")
                current = current[part]
            elif isinstance(current, list):
                try:
                    idx = int(part)
                except ValueError as exc:
                    raise OpenAPILoadError(
                        f"Invalid list index in JSON pointer: {pointer}"
                    ) from exc
                if idx < 0 or idx >= len(current):
                    raise OpenAPILoadError(f"List index out of range in JSON pointer: {pointer}")
                current = current[idx]
            else:
                raise OpenAPILoadError(f"Unresolvable JSON pointer: {pointer}")
        return current

    def canonical_ref_key(self, ref: str, base_doc_url: str = "") -> str:
        """Build a stable cycle-detection key for a `$ref` string."""
        if ref == "#" or ref.startswith("#/"):
            return f"{base_doc_url}{ref}" if base_doc_url else ref
        doc_part, _, frag = ref.partition("#")
        if self.allow_remote_refs:
            resolved_url = _resolve_external_doc_url(doc_part, base_doc_url)
            return f"{resolved_url}#{frag}" if frag else resolved_url
        return ref

    def resolve_ref(
        self,
        ref: str,
        *,
        active_doc: dict[str, Any] | None = None,
        base_doc_url: str = "",
        seen: frozenset[str] = frozenset(),
        depth: int = 0,
    ) -> tuple[dict[str, Any], dict[str, Any], str]:
        """Resolve a `$ref` string, returning `(target_dict, owning_doc, owning_doc_url)`."""
        self._consume_node_budget()
        if depth > self.max_depth:
            raise OpenAPILoadError(
                f"Maximum $ref resolution depth ({self.max_depth}) exceeded for '{ref}'."
            )

        if ref == "#" or ref.startswith("#/"):
            cycle_key = f"{base_doc_url}{ref}" if base_doc_url else ref
            if cycle_key in seen:
                raise OpenAPILoadError(f"Circular $ref detected: {ref}")
            target_doc = active_doc if active_doc is not None else self.root_spec
            target_url = base_doc_url
            resolved = self.resolve_pointer(ref, target_doc)
        else:
            if not self.allow_remote_refs:
                raise OpenAPILoadError("Remote $ref resolution is disabled by default")

            doc_part, _, fragment = ref.partition("#")
            target_url = _resolve_external_doc_url(doc_part, base_doc_url)
            cycle_key = f"{target_url}#{fragment}" if fragment else target_url
            if cycle_key in seen:
                raise OpenAPILoadError(f"Circular $ref detected: {ref}")

            if target_url not in self._external_docs:
                raise OpenAPILoadError(
                    f"Unsupported or unfetched external $ref: {ref}"
                )
            target_doc = self._external_docs[target_url]
            pointer = f"#{fragment}" if fragment else "#"
            resolved = self.resolve_pointer(pointer, target_doc)

        if not isinstance(resolved, dict):
            raise OpenAPILoadError(f"Resolved $ref is not an object: {ref}")

        nested_ref = resolved.get("$ref")
        if isinstance(nested_ref, str):
            inner_obj, inner_doc, inner_url = self.resolve_ref(
                nested_ref,
                active_doc=target_doc,
                base_doc_url=target_url,
                seen=seen | {cycle_key},
                depth=depth + 1,
            )
            merged = dict(inner_obj)
            for k, v in resolved.items():
                if k != "$ref":
                    merged[k] = v
            return merged, inner_doc, inner_url

        return dict(resolved), target_doc, target_url

    def check_nested_refs(
        self,
        obj: Any,
        *,
        base_doc_url: str = "",
    ) -> None:
        """Validate nested `$ref` targets within an operation/parameter subtree."""
        if isinstance(obj, dict):
            ref_val = obj.get("$ref")
            if isinstance(ref_val, str) and ref_val != "#" and not ref_val.startswith("#/"):
                if not self.allow_remote_refs:
                    raise OpenAPILoadError("Remote $ref resolution is disabled by default")
                doc_part, _, _ = ref_val.partition("#")
                _resolve_external_doc_url(doc_part, base_doc_url)
            for val in obj.values():
                self.check_nested_refs(val, base_doc_url=base_doc_url)
        elif isinstance(obj, list):
            for item in obj:
                self.check_nested_refs(item, base_doc_url=base_doc_url)

    def dereference_schema(
        self,
        schema: dict[str, Any],
        *,
        active_doc: dict[str, Any] | None = None,
        base_doc_url: str = "",
        max_depth: int | None = None,
        _active_refs: frozenset[str] = frozenset(),
        _depth: int = 0,
    ) -> dict[str, Any]:
        """Recursively resolve `$ref` pointers inside a schema with cycle and node guards."""
        self._consume_node_budget()
        depth_limit = self.max_depth if max_depth is None else max_depth
        if _depth > depth_limit:
            raise OpenAPILoadError(
                f"Maximum schema nesting depth ({depth_limit}) exceeded."
            )

        current_doc = active_doc if active_doc is not None else self.root_spec
        current_url = base_doc_url
        working = dict(schema)
        next_active = _active_refs

        ref_val = working.get("$ref")
        if isinstance(ref_val, str):
            key = self.canonical_ref_key(ref_val, current_url)
            if key in _active_refs:
                return {"type": "object"}
            resolved, target_doc, target_url = self.resolve_ref(
                ref_val,
                active_doc=current_doc,
                base_doc_url=current_url,
            )
            siblings = {k: v for k, v in working.items() if k != "$ref"}
            working = {**resolved, **siblings}
            current_doc = target_doc
            current_url = target_url
            next_active = _active_refs | {key}

        props = working.get("properties")
        if isinstance(props, dict):
            new_props: dict[str, Any] = {}
            for prop_name, prop_schema in props.items():
                if isinstance(prop_schema, dict):
                    new_props[str(prop_name)] = self.dereference_schema(
                        prop_schema,
                        active_doc=current_doc,
                        base_doc_url=current_url,
                        max_depth=depth_limit,
                        _active_refs=next_active,
                        _depth=_depth + 1,
                    )
                else:
                    new_props[str(prop_name)] = prop_schema
            working["properties"] = new_props

        items = working.get("items")
        if isinstance(items, dict):
            working["items"] = self.dereference_schema(
                items,
                active_doc=current_doc,
                base_doc_url=current_url,
                max_depth=depth_limit,
                _active_refs=next_active,
                _depth=_depth + 1,
            )

        for key_name in ("allOf", "oneOf", "anyOf", "prefixItems"):
            branch_list = working.get(key_name)
            if isinstance(branch_list, list):
                new_branches: list[Any] = []
                for item in branch_list:
                    if isinstance(item, dict):
                        new_branches.append(
                            self.dereference_schema(
                                item,
                                active_doc=current_doc,
                                base_doc_url=current_url,
                                max_depth=depth_limit,
                                _active_refs=next_active,
                                _depth=_depth + 1,
                            )
                        )
                    else:
                        new_branches.append(item)
                working[key_name] = new_branches

        addl = working.get("additionalProperties")
        if isinstance(addl, dict):
            working["additionalProperties"] = self.dereference_schema(
                addl,
                active_doc=current_doc,
                base_doc_url=current_url,
                max_depth=depth_limit,
                _active_refs=next_active,
                _depth=_depth + 1,
            )

        return working


def _coerce_string_length(value: str, schema: dict[str, Any]) -> str:
    min_len = schema.get("minLength")
    max_len = schema.get("maxLength")
    result = value
    if isinstance(min_len, int) and min_len > len(result):
        result = result + ("a" * (min_len - len(result)))
    if isinstance(max_len, int) and max_len >= 0 and len(result) > max_len:
        result = result[:max_len]
    return result


def synthesize_schema_example(
    schema: dict[str, Any],
    resolver: SafeRefResolver,
    *,
    max_depth: int = 8,
    _active_refs: frozenset[str] = frozenset(),
    _depth: int = 0,
) -> Any:
    """Synthesize a deterministic representative payload matching a JSON Schema."""
    resolver._consume_node_budget()
    if _depth > max_depth:
        return {}

    working = schema
    next_active = _active_refs

    if isinstance(schema.get("$ref"), str):
        ref_str = schema["$ref"]
        if "example" in schema:
            return schema["example"]
        if isinstance(schema.get("examples"), list) and schema["examples"]:
            return schema["examples"][0]
        if "const" in schema:
            return schema["const"]
        if "default" in schema:
            return schema["default"]

        if ref_str in _active_refs:
            return {}
        resolved, _, _ = resolver.resolve_ref(ref_str)
        siblings = {k: v for k, v in schema.items() if k != "$ref"}
        working = {**resolved, **siblings}
        next_active = _active_refs | {ref_str}

    if "example" in working:
        return working["example"]
    if isinstance(working.get("examples"), list) and working["examples"]:
        return working["examples"][0]
    if "const" in working:
        return working["const"]
    if "default" in working:
        return working["default"]
    enum_vals = working.get("enum")
    if isinstance(enum_vals, list) and enum_vals:
        return enum_vals[0]

    all_of = working.get("allOf")
    if isinstance(all_of, list) and all_of:
        merged_dict: dict[str, Any] = {}
        all_dicts = True
        last_val: Any = {}
        for branch in all_of:
            if not isinstance(branch, dict):
                continue
            val = synthesize_schema_example(
                branch,
                resolver,
                max_depth=max_depth,
                _active_refs=next_active,
                _depth=_depth + 1,
            )
            last_val = val
            if isinstance(val, dict):
                merged_dict.update(val)
            else:
                all_dicts = False
        if all_dicts:
            props = working.get("properties")
            if isinstance(props, dict):
                for prop_name, prop_schema in props.items():
                    if isinstance(prop_schema, dict):
                        merged_dict[str(prop_name)] = synthesize_schema_example(
                            prop_schema,
                            resolver,
                            max_depth=max_depth,
                            _active_refs=next_active,
                            _depth=_depth + 1,
                        )
            return merged_dict
        return last_val

    for comb_key in ("oneOf", "anyOf"):
        branches = working.get(comb_key)
        if isinstance(branches, list) and branches:
            chosen: dict[str, Any] | None = None
            for branch in branches:
                if not isinstance(branch, dict):
                    continue
                branch_type, _ = extract_primary_type(branch)
                if branch_type != "null":
                    chosen = branch
                    break
            if chosen is None and isinstance(branches[0], dict):
                chosen = branches[0]
            if chosen is not None:
                return synthesize_schema_example(
                    chosen,
                    resolver,
                    max_depth=max_depth,
                    _active_refs=next_active,
                    _depth=_depth + 1,
                )

    primary_type, _ = extract_primary_type(working)
    if primary_type == "object":
        props = working.get("properties")
        if not isinstance(props, dict):
            return {}
        result: dict[str, Any] = {}
        for prop_name, prop_schema in props.items():
            if isinstance(prop_schema, dict):
                result[str(prop_name)] = synthesize_schema_example(
                    prop_schema,
                    resolver,
                    max_depth=max_depth,
                    _active_refs=next_active,
                    _depth=_depth + 1,
                )
        return result

    if primary_type == "array":
        prefix_items = working.get("prefixItems")
        if isinstance(prefix_items, list) and prefix_items:
            return [
                synthesize_schema_example(
                    item,
                    resolver,
                    max_depth=max_depth,
                    _active_refs=next_active,
                    _depth=_depth + 1,
                )
                for item in prefix_items
                if isinstance(item, dict)
            ]
        items = working.get("items")
        if isinstance(items, dict):
            return [
                synthesize_schema_example(
                    items,
                    resolver,
                    max_depth=max_depth,
                    _active_refs=next_active,
                    _depth=_depth + 1,
                )
            ]
        return []

    if primary_type == "integer":
        minimum = working.get("minimum")
        excl_min = working.get("exclusiveMinimum")
        if isinstance(excl_min, int | float):
            return int(excl_min) + 1
        if isinstance(minimum, int | float):
            return max(1, int(minimum)) if minimum <= 1 else int(minimum)
        return 1

    if primary_type == "number":
        minimum = working.get("minimum")
        excl_min = working.get("exclusiveMinimum")
        if isinstance(excl_min, int | float):
            return float(excl_min) + 1.0
        if isinstance(minimum, int | float):
            return float(minimum)
        return 1.0

    if primary_type == "boolean":
        return True

    if primary_type == "null":
        return None

    schema_format = str(working.get("format", "")).strip().lower()
    if schema_format in _FORMAT_EXAMPLES:
        return _coerce_string_length(_FORMAT_EXAMPLES[schema_format], working)
    return _coerce_string_length("string", working)
