"""HAR 1.2 (HTTP Archive) importer producing a normalized OperationGraph."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from septone.models.operation import (
    OperationGraph,
    OperationNode,
    ParameterLocation,
    ParameterSpec,
    ProtocolType,
)

MAX_HAR_BYTES = 25 * 1024 * 1024  # 25 MiB

_ALLOWED_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)
_STATIC_ASSET_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".js",
        ".css",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".webp",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".map",
        ".mp4",
        ".mp3",
    }
)
_IGNORED_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "connection",
        "content-length",
        "content-type",
        "user-agent",
        "accept",
        "accept-encoding",
        "accept-language",
        "origin",
        "referer",
        "cache-control",
        "pragma",
        "cookie",
        "authorization",
        "dnt",
        "upgrade-insecure-requests",
    }
)
_CREDENTIAL_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "token",
        "access_token",
        "secret",
        "password",
        "jwt",
        "auth_token",
    }
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_INT_RE = re.compile(r"^\d+$")


class HarLoadError(ValueError):
    """Raised when a HAR 1.2 archive cannot be parsed or contains no HTTP API entries."""


def _is_ignored_header(name: str) -> bool:
    lower = name.strip().lower()
    return (
        not lower
        or lower in _IGNORED_HEADERS
        or lower.startswith("sec-")
        or lower.startswith(":")
    )


def _normalize_har_path(raw_path: str) -> tuple[str, list[ParameterSpec]]:
    cleaned = raw_path or "/"
    if not cleaned.startswith("/"):
        cleaned = f"/{cleaned}"

    segments = cleaned.split("/")
    normalized_segments: list[str] = []
    path_params: list[ParameterSpec] = []
    uuid_count = 0
    int_count = 0

    for seg in segments:
        if _UUID_RE.match(seg):
            uuid_count += 1
            param_name = "uuid" if uuid_count == 1 else f"uuid_{uuid_count}"
            normalized_segments.append(f"{{{param_name}}}")
            path_params.append(
                ParameterSpec(
                    name=param_name,
                    location=ParameterLocation.PATH,
                    required=True,
                    schema_type="string",
                    schema_format="uuid",
                    example=seg,
                )
            )
        elif _INT_RE.match(seg):
            int_count += 1
            param_name = "id" if int_count == 1 else f"id_{int_count}"
            normalized_segments.append(f"{{{param_name}}}")
            path_params.append(
                ParameterSpec(
                    name=param_name,
                    location=ParameterLocation.PATH,
                    required=True,
                    schema_type="integer",
                    example=seg,
                )
            )
        else:
            normalized_segments.append(seg)

    norm_path = "/".join(normalized_segments)
    if not norm_path.startswith("/"):
        norm_path = f"/{norm_path}"
    return norm_path, path_params


def _infer_basic_schema(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "integer"}
    if isinstance(value, float):
        return {"type": "number"}
    if isinstance(value, str):
        return {"type": "string"}
    if value is None:
        return {"type": "null"}
    if isinstance(value, list):
        if value:
            return {"type": "array", "items": _infer_basic_schema(value[0])}
        return {"type": "array"}
    if isinstance(value, dict):
        return {
            "type": "object",
            "properties": {str(k): _infer_basic_schema(v) for k, v in value.items()},
        }
    return {"type": "string"}


def _detect_auth_schemes(headers: list[dict[str, Any]]) -> set[str]:
    schemes: set[str] = set()
    for header in headers:
        if not isinstance(header, dict):
            continue
        name = str(header.get("name", "")).strip().lower()
        value = str(header.get("value", "")).strip()
        if name == "authorization" and value:
            lower_val = value.lower()
            if lower_val.startswith("bearer "):
                schemes.add("bearerAuth")
            elif lower_val.startswith("basic "):
                schemes.add("basicAuth")
            else:
                schemes.add("authorizationHeader")
        elif name in {"x-api-key", "api-key"} and value:
            schemes.add("apiKey")
        elif name == "cookie" and value:
            schemes.add("cookieAuth")
    return schemes


def _extract_post_data(
    post_data: Any,
) -> tuple[str | None, dict[str, Any] | None, Any, list[ParameterSpec]]:
    if not isinstance(post_data, dict):
        return None, None, None, []

    mime_type = str(post_data.get("mimeType", "")).split(";", maxsplit=1)[0].strip().lower()
    text = post_data.get("text")
    params_raw = post_data.get("params")

    if isinstance(text, str) and text.strip():
        is_json = mime_type == "application/json" or mime_type.endswith("+json")
        if is_json or text.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(text)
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
                return (mime_type or "application/json"), schema, parsed, body_params

    if isinstance(params_raw, list) and params_raw:
        form_example: dict[str, str] = {}
        form_params: list[ParameterSpec] = []
        for item in params_raw:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name", "")).strip()
            if not name:
                continue
            val = str(item.get("value", ""))
            is_secret = name.lower() in _CREDENTIAL_PARAM_NAMES
            safe_val = "***" if is_secret else val
            form_example[name] = safe_val
            form_params.append(
                ParameterSpec(
                    name=name,
                    location=ParameterLocation.BODY,
                    schema_type="string",
                    example=None if is_secret else val,
                )
            )
        if form_params:
            ct = mime_type or "application/x-www-form-urlencoded"
            return ct, _infer_basic_schema(form_example), form_example, form_params

    return (mime_type or None), None, None, []


@dataclass
class _AggregatedHarOp:
    method: str
    path: str
    params: dict[tuple[str, ParameterLocation], ParameterSpec] = field(default_factory=dict)
    schemes: set[str] = field(default_factory=set)
    body_ct: str | None = None
    body_schema: dict[str, Any] | None = None
    body_example: Any = None
    status_codes: list[str] = field(default_factory=list)


def parse_har_log(
    har_data: dict[str, Any],
    *,
    base_url: str | None = None,
    source: str = "har",
    ignore_static_assets: bool = True,
) -> OperationGraph:
    """Parse a HAR 1.2 JSON mapping into a normalized OperationGraph."""
    log = har_data.get("log") if isinstance(har_data, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(log, dict) or not isinstance(entries, list):
        raise HarLoadError("Invalid HAR 1.2 archive: expected 'log.entries' list.")

    parsed_entries: list[tuple[str, str, dict[str, Any], dict[str, Any]]] = []
    origin_counts: Counter[str] = Counter()

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request")
        if not isinstance(req, dict):
            continue
        method = str(req.get("method", "")).strip().upper()
        raw_url = str(req.get("url", "")).strip()
        if method not in _ALLOWED_METHODS or not raw_url:
            continue

        try:
            split = urlsplit(raw_url)
        except ValueError:
            continue
        scheme = split.scheme.lower()
        if scheme not in {"http", "https"} or not split.netloc:
            continue

        path_part = split.path or "/"
        if ignore_static_assets:
            lower_path = path_part.lower()
            if any(lower_path.endswith(ext) for ext in _STATIC_ASSET_EXTENSIONS):
                continue

        origin = f"{scheme}://{split.netloc}"
        origin_counts[origin.lower()] += 1
        raw_resp = entry.get("response")
        resp: dict[str, Any] = raw_resp if isinstance(raw_resp, dict) else {}
        parsed_entries.append((origin, raw_url, req, resp))

    if not parsed_entries:
        raise HarLoadError("HAR archive contains no eligible HTTP(S) API requests.")

    if base_url:
        resolved_base = base_url.strip().rstrip("/")
        parsed_base = urlsplit(resolved_base)
        target_origin_lower = f"{parsed_base.scheme.lower()}://{parsed_base.netloc.lower()}"
        matching = [item for item in parsed_entries if item[0].lower() == target_origin_lower]
        selected_entries = matching if matching else parsed_entries
    else:
        dominant_origin_lower, _ = origin_counts.most_common(1)[0]
        selected_entries = [
            item for item in parsed_entries if item[0].lower() == dominant_origin_lower
        ]
        resolved_base = selected_entries[0][0]

    base_path_prefix = urlsplit(resolved_base).path.rstrip("/")
    aggregated: dict[tuple[str, str], _AggregatedHarOp] = {}

    for _origin, raw_url, req, resp in selected_entries:
        method = str(req.get("method", "")).strip().upper()
        split = urlsplit(raw_url)
        rel_path = split.path or "/"
        if base_path_prefix and rel_path.startswith(base_path_prefix):
            stripped = rel_path[len(base_path_prefix) :]
            rel_path = stripped if stripped.startswith("/") else f"/{stripped}"

        norm_path, path_params = _normalize_har_path(rel_path)
        key = (method, norm_path)
        agg = aggregated.get(key)
        if agg is None:
            agg = _AggregatedHarOp(method=method, path=norm_path)
            aggregated[key] = agg

        for p in path_params:
            agg.params.setdefault((p.name, p.location), p)

        query_items = req.get("queryString")
        if isinstance(query_items, list) and query_items:
            for q in query_items:
                if not isinstance(q, dict):
                    continue
                q_name = str(q.get("name", "")).strip()
                if not q_name:
                    continue
                q_val = q.get("value")
                is_secret = q_name.lower() in _CREDENTIAL_PARAM_NAMES
                agg.params.setdefault(
                    (q_name, ParameterLocation.QUERY),
                    ParameterSpec(
                        name=q_name,
                        location=ParameterLocation.QUERY,
                        schema_type="string",
                        example=None if is_secret else q_val,
                    ),
                )
        elif split.query:
            for q_name, q_val in parse_qsl(split.query, keep_blank_values=True):
                is_secret = q_name.lower() in _CREDENTIAL_PARAM_NAMES
                agg.params.setdefault(
                    (q_name, ParameterLocation.QUERY),
                    ParameterSpec(
                        name=q_name,
                        location=ParameterLocation.QUERY,
                        schema_type="string",
                        example=None if is_secret else q_val,
                    ),
                )

        headers = req.get("headers")
        if isinstance(headers, list):
            agg.schemes.update(_detect_auth_schemes(headers))
            for hdr in headers:
                if not isinstance(hdr, dict):
                    continue
                h_name = str(hdr.get("name", "")).strip()
                if _is_ignored_header(h_name):
                    continue
                is_secret = h_name.lower() in {"x-api-key", "api-key"}
                agg.params.setdefault(
                    (h_name, ParameterLocation.HEADER),
                    ParameterSpec(
                        name=h_name,
                        location=ParameterLocation.HEADER,
                        schema_type="string",
                        example=None if is_secret else hdr.get("value"),
                    ),
                )

        ct, b_schema, b_example, b_params = _extract_post_data(req.get("postData"))
        if agg.body_ct is None and ct is not None:
            agg.body_ct = ct
        if agg.body_schema is None and b_schema is not None:
            agg.body_schema = b_schema
        if agg.body_example is None and b_example is not None:
            agg.body_example = b_example
        for bp in b_params:
            agg.params.setdefault((bp.name, bp.location), bp)

        status = resp.get("status")
        if isinstance(status, int) and status > 0:
            code_str = str(status)
            if code_str not in agg.status_codes:
                agg.status_codes.append(code_str)

    operations: list[OperationNode] = []
    for (method, norm_path), agg in aggregated.items():
        schemes = tuple(sorted(agg.schemes))
        operations.append(
            OperationNode(
                operation_id=f"{method}:{norm_path}",
                protocol=ProtocolType.REST,
                method=method,
                path=norm_path,
                base_url=resolved_base,
                parameters=tuple(agg.params.values()),
                requires_auth=bool(schemes),
                security_schemes=schemes,
                request_body_content_type=agg.body_ct,
                request_body_schema=agg.body_schema,
                request_body_example=agg.body_example,
                request_body_required=agg.body_example is not None,
                response_status_codes=tuple(agg.status_codes),
            )
        )

    return OperationGraph(
        target_name="HAR Capture",
        base_url=resolved_base,
        operations=operations,
        source=source,
    )


def load_har_from_file(
    path: Path,
    *,
    base_url: str | None = None,
    ignore_static_assets: bool = True,
) -> OperationGraph:
    """Load and parse a local HAR 1.2 JSON file into an OperationGraph."""
    if not path.is_file():
        raise HarLoadError(f"HAR file not found: {path}")
    file_size = path.stat().st_size
    if file_size > MAX_HAR_BYTES:
        raise HarLoadError(
            f"HAR file {path} exceeds maximum allowed size ({MAX_HAR_BYTES} bytes)."
        )

    try:
        raw_text = path.read_text(encoding="utf-8")
        loaded = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HarLoadError(f"Failed to parse HAR file {path}: {exc}") from exc

    if not isinstance(loaded, dict):
        raise HarLoadError("HAR file root must be a JSON object.")

    return parse_har_log(
        loaded,
        base_url=base_url,
        source=str(path),
        ignore_static_assets=ignore_static_assets,
    )
