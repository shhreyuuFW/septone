"""Postman Collection v2.1 importer producing a normalized OperationGraph."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from septone.discovery.har import (
    _CREDENTIAL_PARAM_NAMES,
    _infer_basic_schema,
    _is_ignored_header,
)
from septone.models.operation import (
    OperationGraph,
    OperationNode,
    ParameterLocation,
    ParameterSpec,
    ProtocolType,
)

MAX_POSTMAN_BYTES = 10 * 1024 * 1024  # 10 MiB
_VAR_RE = re.compile(r"\{\{\s*([^{}\s]+)\s*\}\}")
_ALLOWED_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)


class PostmanLoadError(ValueError):
    """Raised when a Postman v2.1 collection cannot be parsed or lacks a base URL."""


def _interpolate(text: str, variables: dict[str, str]) -> str:
    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        return variables.get(key, match.group(0))

    return _VAR_RE.sub(_replace, text)


def _resolve_auth(
    auth_obj: Any,
    parent_requires_auth: bool,
    parent_schemes: tuple[str, ...],
) -> tuple[bool, tuple[str, ...]]:
    if not isinstance(auth_obj, dict):
        return parent_requires_auth, parent_schemes

    auth_type = str(auth_obj.get("type", "")).strip().lower()
    if not auth_type:
        return parent_requires_auth, parent_schemes
    if auth_type == "noauth":
        return False, ()
    mapping = {
        "bearer": "bearerAuth",
        "basic": "basicAuth",
        "apikey": "apiKey",
        "oauth2": "oauth2",
    }
    return True, (mapping.get(auth_type, auth_type),)


def _normalize_postman_path(
    raw_path: str,
    path_var_examples: dict[str, str],
) -> tuple[str, list[ParameterSpec]]:
    cleaned = raw_path or "/"
    if not cleaned.startswith("/"):
        cleaned = f"/{cleaned}"

    segments = cleaned.split("/")
    normalized: list[str] = []
    params: list[ParameterSpec] = []
    seen_names: set[str] = set()

    for seg in segments:
        if seg.startswith(":") and len(seg) > 1:
            param_name = seg[1:]
            normalized.append(f"{{{param_name}}}")
            if param_name not in seen_names:
                seen_names.add(param_name)
                params.append(
                    ParameterSpec(
                        name=param_name,
                        location=ParameterLocation.PATH,
                        required=True,
                        schema_type="string",
                        example=path_var_examples.get(param_name),
                    )
                )
        elif seg.startswith("{") and seg.endswith("}") and len(seg) > 2:
            param_name = seg[1:-1]
            normalized.append(seg)
            if param_name not in seen_names:
                seen_names.add(param_name)
                params.append(
                    ParameterSpec(
                        name=param_name,
                        location=ParameterLocation.PATH,
                        required=True,
                        schema_type="string",
                        example=path_var_examples.get(param_name),
                    )
                )
        else:
            normalized.append(seg)

    norm_path = "/".join(normalized)
    if not norm_path.startswith("/"):
        norm_path = f"/{norm_path}"
    return norm_path, params


def _parse_postman_url(
    raw_url: Any,
    variables: dict[str, str],
) -> tuple[str | None, str, list[ParameterSpec]]:
    path_var_examples: dict[str, str] = {}
    query_params: list[ParameterSpec] = []
    inferred_origin: str | None = None
    raw_path = "/"

    if isinstance(raw_url, str):
        interpolated = _interpolate(raw_url.strip(), variables)
        split = urlsplit(interpolated)
        if split.scheme.lower() in {"http", "https"} and split.netloc:
            inferred_origin = f"{split.scheme.lower()}://{split.netloc}"
            raw_path = split.path or "/"
        else:
            raw_path = split.path or interpolated.split("?", maxsplit=1)[0] or "/"
        if split.query:
            for q_name, q_val in parse_qsl(split.query, keep_blank_values=True):
                is_secret = q_name.lower() in _CREDENTIAL_PARAM_NAMES
                query_params.append(
                    ParameterSpec(
                        name=q_name,
                        location=ParameterLocation.QUERY,
                        schema_type="string",
                        example=None if is_secret else q_val,
                    )
                )
    elif isinstance(raw_url, dict):
        var_list = raw_url.get("variable")
        if isinstance(var_list, list):
            for var_item in var_list:
                if not isinstance(var_item, dict):
                    continue
                v_key = str(var_item.get("key", "")).strip()
                v_val = var_item.get("value")
                if v_key and v_val is not None:
                    path_var_examples[v_key] = _interpolate(str(v_val), variables)

        raw_str = raw_url.get("raw")
        if isinstance(raw_str, str) and raw_str.strip():
            interpolated = _interpolate(raw_str.strip(), variables)
            split = urlsplit(interpolated)
            if split.scheme.lower() in {"http", "https"} and split.netloc:
                inferred_origin = f"{split.scheme.lower()}://{split.netloc}"
            raw_path = str(split.path or "/")
        else:
            protocol = _interpolate(str(raw_url.get("protocol", "")).strip(), variables).lower()
            host_raw = raw_url.get("host")
            if isinstance(host_raw, list):
                host_str = ".".join(
                    _interpolate(str(part), variables) for part in host_raw if part
                )
            elif isinstance(host_raw, str):
                host_str = _interpolate(host_raw.strip(), variables)
            else:
                host_str = ""
            port = _interpolate(str(raw_url.get("port", "")).strip(), variables)
            if protocol in {"http", "https"} and host_str:
                netloc = f"{host_str}:{port}" if port else host_str
                inferred_origin = f"{protocol}://{netloc}"

            path_raw = raw_url.get("path")
            if isinstance(path_raw, list):
                raw_path = "/" + "/".join(
                    _interpolate(str(seg), variables).lstrip("/") for seg in path_raw
                )
            elif isinstance(path_raw, str):
                raw_path = _interpolate(path_raw, variables)

        raw_query = raw_url.get("query")
        if isinstance(raw_query, list):
            for q_item in raw_query:
                if not isinstance(q_item, dict) or q_item.get("disabled"):
                    continue
                q_name = _interpolate(str(q_item.get("key", "")).strip(), variables)
                if not q_name:
                    continue
                raw_q_val = q_item.get("value")
                interp_val = (
                    _interpolate(str(raw_q_val), variables) if raw_q_val is not None else None
                )
                is_secret = q_name.lower() in _CREDENTIAL_PARAM_NAMES
                query_params.append(
                    ParameterSpec(
                        name=q_name,
                        location=ParameterLocation.QUERY,
                        schema_type="string",
                        example=None if is_secret else interp_val,
                    )
                )

    norm_path, path_params = _normalize_postman_path(raw_path, path_var_examples)
    return inferred_origin, norm_path, [*path_params, *query_params]


def _extract_postman_body(
    body_obj: Any,
    variables: dict[str, str],
) -> tuple[str | None, dict[str, Any] | None, Any, list[ParameterSpec]]:
    if not isinstance(body_obj, dict):
        return None, None, None, []

    mode = str(body_obj.get("mode", "")).strip().lower()
    if mode == "raw":
        raw_text = body_obj.get("raw")
        if not isinstance(raw_text, str) or not raw_text.strip():
            return None, None, None, []
        interpolated = _interpolate(raw_text, variables)
        options = body_obj.get("options")
        raw_lang = ""
        if isinstance(options, dict) and isinstance(options.get("raw"), dict):
            raw_lang = str(options["raw"].get("language", "")).strip().lower()

        if raw_lang == "json" or interpolated.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(interpolated)
            except json.JSONDecodeError:
                parsed = None
            if parsed is not None:
                schema = _infer_basic_schema(parsed)
                body_params: list[ParameterSpec] = []
                if isinstance(parsed, dict):
                    for key, val in parsed.items():
                        key_str = str(key)
                        is_secret = key_str.lower() in _CREDENTIAL_PARAM_NAMES
                        inferred = _infer_basic_schema(val)
                        body_params.append(
                            ParameterSpec(
                                name=key_str,
                                location=ParameterLocation.BODY,
                                schema_type=str(inferred.get("type", "string")),
                                example=None if is_secret else val,
                            )
                        )
                return "application/json", schema, parsed, body_params
        return "text/plain", {"type": "string"}, interpolated, []

    if mode in {"urlencoded", "formdata"}:
        entries = body_obj.get(mode)
        if not isinstance(entries, list):
            return None, None, None, []
        form_example: dict[str, str] = {}
        form_params: list[ParameterSpec] = []
        for item in entries:
            if not isinstance(item, dict) or item.get("disabled"):
                continue
            key = _interpolate(str(item.get("key", "")).strip(), variables)
            if not key:
                continue
            val = _interpolate(str(item.get("value", "")), variables)
            is_secret = key.lower() in _CREDENTIAL_PARAM_NAMES
            form_example[key] = "***" if is_secret else val
            form_params.append(
                ParameterSpec(
                    name=key,
                    location=ParameterLocation.BODY,
                    schema_type="string",
                    example=None if is_secret else val,
                )
            )
        ct = (
            "application/x-www-form-urlencoded"
            if mode == "urlencoded"
            else "multipart/form-data"
        )
        if form_params:
            return ct, _infer_basic_schema(form_example), form_example, form_params
        return ct, None, None, []

    return None, None, None, []


def parse_postman_collection(
    collection: dict[str, Any],
    *,
    base_url: str | None = None,
    variables: dict[str, str] | None = None,
    source: str = "postman",
) -> OperationGraph:
    """Parse a Postman Collection v2.1 dictionary into an OperationGraph."""
    if (
        not isinstance(collection, dict)
        or not isinstance(collection.get("info"), dict)
        or not isinstance(collection.get("item"), list)
    ):
        raise PostmanLoadError(
            "Invalid Postman v2.1 collection: expected 'info' object and 'item' list."
        )

    var_map: dict[str, str] = {}
    raw_vars = collection.get("variable")
    if isinstance(raw_vars, list):
        for var_item in raw_vars:
            if not isinstance(var_item, dict) or var_item.get("disabled"):
                continue
            key = str(var_item.get("key", "")).strip()
            val = var_item.get("value")
            if key and val is not None:
                var_map[key] = str(val)
    if variables:
        var_map.update(variables)

    root_requires_auth, root_schemes = _resolve_auth(
        collection.get("auth"),
        False,
        (),
    )

    draft_nodes: list[tuple[str | None, OperationNode]] = []
    inferred_origins: list[str] = []

    def _walk_items(
        items: list[Any],
        folder_tags: tuple[str, ...],
        parent_auth: bool,
        parent_schemes: tuple[str, ...],
    ) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            item_name = str(item.get("name", "")).strip()
            sub_items = item.get("item")
            if isinstance(sub_items, list):
                f_auth, f_schemes = _resolve_auth(
                    item.get("auth"),
                    parent_auth,
                    parent_schemes,
                )
                next_tags = (*folder_tags, item_name) if item_name else folder_tags
                _walk_items(sub_items, next_tags, f_auth, f_schemes)
                continue

            req = item.get("request")
            if not isinstance(req, dict):
                continue

            method = str(req.get("method", "GET")).strip().upper()
            if method not in _ALLOWED_METHODS:
                continue

            req_auth, req_schemes = _resolve_auth(
                req.get("auth"),
                parent_auth,
                parent_schemes,
            )
            scheme_set = set(req_schemes)

            origin, norm_path, url_params = _parse_postman_url(req.get("url"), var_map)
            if origin:
                inferred_origins.append(origin)

            merged_params: dict[tuple[str, ParameterLocation], ParameterSpec] = {
                (p.name, p.location): p for p in url_params
            }

            raw_headers = req.get("header")
            if isinstance(raw_headers, list):
                for hdr in raw_headers:
                    if not isinstance(hdr, dict) or hdr.get("disabled"):
                        continue
                    h_key = _interpolate(str(hdr.get("key", "")).strip(), var_map)
                    h_val = _interpolate(str(hdr.get("value", "")).strip(), var_map)
                    lower_h = h_key.lower()
                    if lower_h == "authorization" and h_val:
                        req_auth = True
                        if h_val.lower().startswith("bearer "):
                            scheme_set.add("bearerAuth")
                        elif h_val.lower().startswith("basic "):
                            scheme_set.add("basicAuth")
                        else:
                            scheme_set.add("authorizationHeader")
                    elif lower_h in {"x-api-key", "api-key"} and h_val:
                        req_auth = True
                        scheme_set.add("apiKey")

                    if _is_ignored_header(h_key):
                        continue
                    is_secret = lower_h in {"x-api-key", "api-key"}
                    merged_params.setdefault(
                        (h_key, ParameterLocation.HEADER),
                        ParameterSpec(
                            name=h_key,
                            location=ParameterLocation.HEADER,
                            schema_type="string",
                            example=None if is_secret else h_val,
                        ),
                    )

            rb_ct, rb_schema, rb_example, rb_params = _extract_postman_body(
                req.get("body"),
                var_map,
            )
            for bp in rb_params:
                merged_params.setdefault((bp.name, bp.location), bp)

            status_codes: list[str] = []
            raw_responses = item.get("response")
            if isinstance(raw_responses, list):
                for resp in raw_responses:
                    if isinstance(resp, dict) and isinstance(resp.get("code"), int):
                        code_str = str(resp["code"])
                        if code_str not in status_codes:
                            status_codes.append(code_str)

            op_id = item_name or f"{method}:{norm_path}"
            node = OperationNode(
                operation_id=op_id,
                protocol=ProtocolType.REST,
                method=method,
                path=norm_path,
                base_url="https://placeholder.invalid",
                summary=str(req.get("description") or ""),
                parameters=tuple(merged_params.values()),
                requires_auth=req_auth or bool(scheme_set),
                security_schemes=tuple(sorted(scheme_set)),
                request_body_content_type=rb_ct,
                request_body_schema=rb_schema,
                request_body_example=rb_example,
                request_body_required=rb_example is not None,
                response_status_codes=tuple(status_codes),
                tags=folder_tags,
            )
            draft_nodes.append((origin, node))

    _walk_items(collection["item"], (), root_requires_auth, root_schemes)

    resolved_base: str | None = base_url.strip().rstrip("/") if base_url else None
    if not resolved_base and inferred_origins:
        resolved_base = inferred_origins[0].rstrip("/")
    if not resolved_base:
        for candidate_key in ("baseUrl", "base_url"):
            candidate = var_map.get(candidate_key, "").strip().rstrip("/")
            if candidate.startswith(("http://", "https://")):
                resolved_base = candidate
                break

    if not resolved_base:
        raise PostmanLoadError(
            "Unable to determine target base URL from Postman collection; pass --base-url."
        )

    base_path_prefix = urlsplit(resolved_base).path.rstrip("/")
    operations: list[OperationNode] = []
    for _origin, node in draft_nodes:
        adjusted_path = node.path
        if base_path_prefix and adjusted_path.startswith(base_path_prefix):
            stripped = adjusted_path[len(base_path_prefix) :]
            adjusted_path = stripped if stripped.startswith("/") else f"/{stripped}"
        operations.append(
            node.model_copy(
                update={
                    "base_url": resolved_base,
                    "path": adjusted_path,
                }
            )
        )

    info = collection["info"]
    target_name = str(info.get("name", ""))
    return OperationGraph(
        target_name=target_name,
        base_url=resolved_base,
        operations=operations,
        source=source,
    )


def load_postman_from_file(
    path: Path,
    *,
    base_url: str | None = None,
    variables: dict[str, str] | None = None,
) -> OperationGraph:
    """Load and parse a local Postman Collection v2.1 JSON file."""
    if not path.is_file():
        raise PostmanLoadError(f"Postman collection file not found: {path}")
    file_size = path.stat().st_size
    if file_size > MAX_POSTMAN_BYTES:
        raise PostmanLoadError(
            f"Postman file {path} exceeds maximum allowed size ({MAX_POSTMAN_BYTES} bytes)."
        )

    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PostmanLoadError(f"Failed to parse Postman collection {path}: {exc}") from exc

    if not isinstance(loaded, dict):
        raise PostmanLoadError("Postman collection root must be a JSON object.")

    return parse_postman_collection(
        loaded,
        base_url=base_url,
        variables=variables,
        source=str(path),
    )
