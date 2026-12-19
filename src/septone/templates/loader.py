"""Safe YAML loader and regex pre-compiler for Nuclei-compatible templates."""

from __future__ import annotations

from pathlib import Path

import regex
import yaml
from pydantic import ValidationError

from septone.templates.models import NucleiTemplate, TemplateError

MAX_TEMPLATE_BYTES = 256 * 1024  # 256 KiB
BUILTIN_TEMPLATES_DIR = Path(__file__).resolve().parent / "builtin"


def _precompile_template_regexes(template: NucleiTemplate) -> None:
    for req in template.http:
        for matcher in req.matchers:
            flags = regex.IGNORECASE if matcher.case_insensitive else 0
            for pattern in matcher.regex:
                try:
                    regex.compile(pattern, flags=flags)
                except regex.error as exc:
                    raise TemplateError(
                        f"Invalid matcher regex in template '{template.id}': {pattern!r} ({exc})"
                    ) from exc
        for extractor in req.extractors:
            for pattern in extractor.regex:
                try:
                    regex.compile(pattern)
                except regex.error as exc:
                    raise TemplateError(
                        f"Invalid extractor regex in template '{template.id}': {pattern!r} ({exc})"
                    ) from exc


def load_template_from_yaml(yaml_text: str) -> NucleiTemplate:
    """Parse and validate a Nuclei-compatible YAML template string."""
    if len(yaml_text.encode("utf-8")) > MAX_TEMPLATE_BYTES:
        raise TemplateError(f"Template exceeds maximum allowed size ({MAX_TEMPLATE_BYTES} bytes).")

    try:
        raw_obj = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise TemplateError(f"Invalid YAML syntax in template: {exc}") from exc

    if not isinstance(raw_obj, dict):
        raise TemplateError("Template YAML root must be a mapping.")

    try:
        template = NucleiTemplate.model_validate(raw_obj)
    except ValidationError as exc:
        raise TemplateError(f"Template schema validation failed: {exc}") from exc

    _precompile_template_regexes(template)
    return template


def load_template_file(path: Path) -> NucleiTemplate:
    """Load and validate a single YAML template file."""
    if not path.is_file():
        raise TemplateError(f"Template file not found: {path}")
    if path.stat().st_size > MAX_TEMPLATE_BYTES:
        raise TemplateError(
            f"Template file {path} exceeds maximum allowed size ({MAX_TEMPLATE_BYTES} bytes)."
        )

    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise TemplateError(f"Failed to read template file {path}: {exc}") from exc

    return load_template_from_yaml(text)


def load_templates_from_path(path: Path) -> list[NucleiTemplate]:
    """Load a single YAML template file or all `.yaml`/`.yml` files under a directory."""
    if not path.exists():
        raise TemplateError(f"Template path not found: {path}")

    if path.is_file():
        return [load_template_file(path)]

    files = sorted(
        p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}
    )
    return [load_template_file(p) for p in files]


def load_builtin_templates() -> list[NucleiTemplate]:
    """Load all curated built-in Septone defensive API hardening templates."""
    if not BUILTIN_TEMPLATES_DIR.is_dir():
        return []
    return load_templates_from_path(BUILTIN_TEMPLATES_DIR)
