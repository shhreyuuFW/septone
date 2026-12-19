"""Typer CLI entry point for `septone` and `spt`."""

from __future__ import annotations

import asyncio
import importlib.metadata
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from septone import APP_NAME, __version__
from septone.auth import AuthError, audit_oidc_file
from septone.benchmark.evaluator import (
    BenchmarkError,
    evaluate_scan_result,
    load_benchmark_manifest,
    write_benchmark_report,
)
from septone.benchmark.models import TargetBenchmarkScore
from septone.core.config import SafetyProfile, SeptoneSettings
from septone.core.logging import configure_logging
from septone.core.transport import build_async_client
from septone.discovery.graphql_adapter import (
    GraphQLLoadError,
    load_graphql_from_sdl_file,
    load_graphql_from_url,
    load_graphql_schema_from_introspection,
    load_graphql_schema_from_sdl,
)
from septone.discovery.graphql_linter import (
    GraphQLQueryPolicy,
    lint_graphql_introspection_file,
    lint_graphql_query_file,
    lint_graphql_sdl_file,
)
from septone.discovery.har import HarLoadError, load_har_from_file
from septone.discovery.linter import lint_openapi_file
from septone.discovery.openapi import (
    OpenAPILoadError,
    load_openapi_from_file,
    load_openapi_from_url,
)
from septone.discovery.postman import PostmanLoadError, load_postman_from_file
from septone.engine.orchestrator import ScanOrchestrator
from septone.models.finding import Severity
from septone.models.scan import ScanResult
from septone.reporting import write_csv_report, write_html_report, write_sarif
from septone.templates import (
    NucleiTemplate,
    TemplateError,
    load_builtin_templates,
    load_templates_from_path,
)

app = typer.Typer(
    name="septone",
    help="Septone v3 — Gray-box API security assessment engine.",
    no_args_is_help=True,
)
console = Console()


def _version_text() -> str:
    py = sys.version_info
    return f"{APP_NAME} {__version__} (Python {py.major}.{py.minor}.{py.micro})"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(_version_text())
        raise typer.Exit()


@app.callback()
def main_callback(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            help="Show Septone version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """Septone v3 CLI root command."""


@app.command()
def version() -> None:
    """Print the installed Septone version."""
    typer.echo(_version_text())


@app.command()
def info() -> None:
    """Display active redacted configuration and security dependency status."""
    settings = SeptoneSettings()

    cfg_table = Table(title=f"{APP_NAME} v{__version__} — Runtime Configuration")
    cfg_table.add_column("Setting", style="cyan", no_wrap=True)
    cfg_table.add_column("Value", style="green")
    for key, value in settings.redacted_summary().items():
        cfg_table.add_row(key, str(value))

    deps_table = Table(title="Security & Transport Dependencies")
    deps_table.add_column("Package", style="cyan", no_wrap=True)
    deps_table.add_column("Version", style="green")
    for pkg in ("httpx", "h2", "regex", "defusedxml", "pydantic", "sqlalchemy", "cryptography"):
        try:
            pkg_ver = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            pkg_ver = "missing"
        deps_table.add_row(pkg, pkg_ver)

    console.print(cfg_table)
    console.print(deps_table)


async def _execute_scan(
    *,
    openapi: str | None = None,
    har: Path | None = None,
    postman: Path | None = None,
    graphql_sdl: Path | None = None,
    graphql_url: str | None = None,
    base_url: str | None = None,
    templates: Path | None = None,
    builtin_templates: bool = False,
    settings: SeptoneSettings,
) -> ScanResult:
    loaded_templates: list[NucleiTemplate] = []
    if builtin_templates:
        loaded_templates.extend(load_builtin_templates())
    if templates is not None:
        loaded_templates.extend(load_templates_from_path(templates))

    async with build_async_client(settings) as client:
        if openapi is not None:
            if openapi.startswith(("http://", "https://")):
                graph = await load_openapi_from_url(
                    openapi,
                    client=client,
                    base_url=base_url,
                    allow_remote_refs=settings.allow_remote_refs,
                )
            else:
                graph = load_openapi_from_file(
                    Path(openapi),
                    base_url=base_url,
                    allow_remote_refs=settings.allow_remote_refs,
                )
        elif har is not None:
            graph = load_har_from_file(har, base_url=base_url)
        elif postman is not None:
            graph = load_postman_from_file(postman, base_url=base_url)
        elif graphql_sdl is not None:
            if not base_url:
                raise GraphQLLoadError("--base-url is required with --graphql-sdl.")
            graph = load_graphql_from_sdl_file(graphql_sdl, endpoint_url=base_url)
        elif graphql_url is not None:
            graph = await load_graphql_from_url(graphql_url, client=client)
        else:
            raise OpenAPILoadError("No discovery input provided.")

        orchestrator = ScanOrchestrator(settings=settings, templates=loaded_templates)
        return await orchestrator.run(graph, client=client)


def _render_scan_summary(result: ScanResult) -> None:
    counts = result.severity_counts()
    summary_table = Table(title=f"Septone Scan Summary — {result.target_base_url}")
    summary_table.add_column("Metric", style="cyan", no_wrap=True)
    summary_table.add_column("Value", style="green")
    summary_table.add_row("Scan ID", result.scan_id)
    summary_table.add_row("Safety Profile", result.safety_profile.value)
    summary_table.add_row("Operations Scanned", str(result.operations_scanned))
    summary_table.add_row("Total Findings", str(len(result.findings)))
    summary_table.add_row(
        "By Severity",
        ", ".join(f"{sev}={counts[sev]}" for sev in ("critical", "high", "medium", "low", "info")),
    )
    summary_table.add_row("Errors", str(len(result.errors)))
    console.print(summary_table)

    if result.findings:
        findings_table = Table(title="Findings")
        findings_table.add_column("Rule", style="cyan", no_wrap=True)
        findings_table.add_column("Severity", style="red", no_wrap=True)
        findings_table.add_column("Confidence", style="yellow", no_wrap=True)
        findings_table.add_column("Method", no_wrap=True)
        findings_table.add_column("Endpoint")
        findings_table.add_column("Title")
        for finding in result.findings:
            findings_table.add_row(
                finding.rule_id,
                finding.severity.value.upper(),
                finding.confidence.value,
                finding.method,
                finding.endpoint,
                finding.title,
            )
        console.print(findings_table)


@app.command()
def scan(
    openapi: Annotated[
        str | None,
        typer.Option(
            "--openapi",
            "-s",
            help="Path to local OpenAPI JSON/YAML file or http(s):// spec URL.",
        ),
    ] = None,
    har: Annotated[
        Path | None,
        typer.Option(
            "--har",
            help="Path to a HAR 1.2 (.har) HTTP capture archive.",
        ),
    ] = None,
    postman: Annotated[
        Path | None,
        typer.Option(
            "--postman",
            help="Path to a Postman Collection v2.1 JSON file.",
        ),
    ] = None,
    graphql_sdl: Annotated[
        Path | None,
        typer.Option(
            "--graphql-sdl",
            help="Path to an offline GraphQL SDL (.graphql/.gql) schema file.",
        ),
    ] = None,
    graphql_url: Annotated[
        str | None,
        typer.Option(
            "--graphql-url",
            help="Live GraphQL HTTP(S) endpoint URL for schema introspection.",
        ),
    ] = None,
    base_url: Annotated[
        str | None,
        typer.Option(
            "--base-url",
            "-u",
            help="Target API base URL override (required with --graphql-sdl).",
        ),
    ] = None,
    profile: Annotated[
        SafetyProfile,
        typer.Option(
            "--profile",
            "-p",
            help="Safety profile governing active checks.",
        ),
    ] = SafetyProfile.SAFE_ACTIVE,
    templates: Annotated[
        Path | None,
        typer.Option(
            "--templates",
            help="Path to a Nuclei-compatible YAML template file or directory.",
        ),
    ] = None,
    builtin_templates: Annotated[
        bool,
        typer.Option(
            "--builtin-templates",
            help="Include Septone's 20 curated defensive API hardening YAML templates.",
        ),
    ] = False,
    rate_limit: Annotated[
        float,
        typer.Option(
            "--rate-limit",
            min=0.0,
            max=1000.0,
            help="Optional maximum request rate in requests per second (0 = unlimited).",
        ),
    ] = 0.0,
    sarif: Annotated[
        Path | None,
        typer.Option(
            "--sarif",
            help="Write OASIS SARIF v2.1.0 output to this file path.",
        ),
    ] = None,
    json_out: Annotated[
        Path | None,
        typer.Option(
            "--json-out",
            help="Write normalized ScanResult JSON output to this file path.",
        ),
    ] = None,
    html_out: Annotated[
        Path | None,
        typer.Option(
            "--html-out",
            help="Write self-contained offline HTML/print-PDF report to this file path.",
        ),
    ] = None,
    csv_out: Annotated[
        Path | None,
        typer.Option(
            "--csv-out",
            help="Write formula-safe CSV findings report to this file path.",
        ),
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option(
            "--fail-on",
            help="Exit with code 1 if any CONFIRMED/FIRM finding meets or exceeds this severity.",
        ),
    ] = None,
) -> None:
    """Run an API security scan from OpenAPI, HAR 1.2, Postman, or GraphQL inputs."""
    provided_inputs = sum(
        1 for item in (openapi, har, postman, graphql_sdl, graphql_url) if item is not None
    )
    if provided_inputs != 1:
        console.print(
            "[red]Input error:[/red] specify exactly one of "
            "--openapi, --har, --postman, --graphql-sdl, or --graphql-url."
        )
        raise typer.Exit(code=2)

    settings = SeptoneSettings(safety_profile=profile, rate_limit_rps=rate_limit)
    configure_logging(settings.log_level)

    try:
        result = asyncio.run(
            _execute_scan(
                openapi=openapi,
                har=har,
                postman=postman,
                graphql_sdl=graphql_sdl,
                graphql_url=graphql_url,
                base_url=base_url,
                templates=templates,
                builtin_templates=builtin_templates,
                settings=settings,
            )
        )
    except (
        OpenAPILoadError,
        HarLoadError,
        PostmanLoadError,
        GraphQLLoadError,
        TemplateError,
        OSError,
    ) as exc:
        console.print(f"[red]Scan configuration/spec error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    _render_scan_summary(result)

    if sarif is not None:
        written_sarif = write_sarif(result, sarif)
        console.print(f"[green]SARIF report written:[/green] {written_sarif}")

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]JSON report written:[/green] {json_out}")

    if html_out is not None:
        written_html = write_html_report(result, html_out)
        console.print(f"[green]HTML report written:[/green] {written_html}")

    if csv_out is not None:
        written_csv = write_csv_report(result, csv_out)
        console.print(f"[green]CSV report written:[/green] {written_csv}")

    if fail_on is not None and result.has_blocking_findings(fail_on):
        console.print(
            f"[red]Policy breach:[/red] found CONFIRMED/FIRM finding >= {fail_on.value}."
        )
        raise typer.Exit(code=1)


def _render_benchmark_score(score: TargetBenchmarkScore) -> None:
    table = Table(title=f"Septone Benchmark Scorecard — {score.target_name}")
    table.add_column("Metric", style="cyan", no_wrap=True)
    table.add_column("Value", style="green")
    table.add_row("Target", score.target_name)
    table.add_row("Phase", score.phase_filter or "all")
    table.add_row("TP / Expected", f"{score.true_positives} / {score.expected_total}")
    table.add_row("False Positives", str(score.false_positives))
    table.add_row("Forbidden FP Hits", str(len(score.forbidden_fp_hits)))
    table.add_row("Recall", f"{score.recall:.4f}")
    table.add_row("Precision", f"{score.precision:.4f}")
    table.add_row("F1", f"{score.f1_score:.4f}")
    console.print(table)


@app.command()
def benchmark(
    target: Annotated[
        str,
        typer.Option(
            "--target",
            "-t",
            help="Target key in benchmark manifest (e.g., vampi, dvga, genuni, crapi).",
        ),
    ],
    manifest: Annotated[
        Path,
        typer.Option(
            "--manifest",
            "-m",
            help="Path to expected_findings.yaml benchmark manifest.",
        ),
    ] = Path("benchmarks/expected_findings.yaml"),
    results_json: Annotated[
        Path | None,
        typer.Option(
            "--results-json",
            "-r",
            help="Evaluate a saved ScanResult JSON file instead of running a live scan.",
        ),
    ] = None,
    phase: Annotated[
        str | None,
        typer.Option(
            "--phase",
            help="Only score expectations with introduced_in_phase <= phase (e.g., 0.2).",
        ),
    ] = None,
    min_recall: Annotated[
        float | None,
        typer.Option(
            "--min-recall",
            help="Exit with code 1 if recall is below this threshold.",
        ),
    ] = None,
    max_fp: Annotated[
        int | None,
        typer.Option(
            "--max-fp",
            help="Exit with code 1 if false positives exceed this count.",
        ),
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option(
            "--out",
            help="Write JSON benchmark scorecard to this file path.",
        ),
    ] = None,
) -> None:
    """Evaluate Septone scan precision and recall against labeled ground truth."""
    try:
        loaded_manifest = load_benchmark_manifest(manifest)
        target_spec = loaded_manifest.targets.get(target)
        if target_spec is None:
            available = ", ".join(sorted(loaded_manifest.targets.keys()))
            raise BenchmarkError(
                f"Target '{target}' not found in manifest. Available: {available}"
            )

        if results_json is not None:
            if not results_json.is_file():
                raise BenchmarkError(f"Results JSON file not found: {results_json}")
            try:
                scan_result = ScanResult.model_validate_json(
                    results_json.read_text(encoding="utf-8")
                )
            except (OSError, ValidationError) as exc:
                raise BenchmarkError(f"Invalid ScanResult JSON {results_json}: {exc}") from exc
        else:
            if not target_spec.openapi_url:
                raise BenchmarkError(
                    f"Target '{target}' has no openapi_url configured; pass --results-json."
                )
            settings = SeptoneSettings(safety_profile=target_spec.safety_profile)
            configure_logging(settings.log_level)
            scan_result = asyncio.run(
                _execute_scan(
                    openapi=target_spec.openapi_url,
                    base_url=target_spec.base_url,
                    settings=settings,
                )
            )

        score = evaluate_scan_result(target_spec, scan_result, max_phase=phase)
    except (BenchmarkError, OpenAPILoadError, OSError) as exc:
        console.print(f"[red]Benchmark error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    _render_benchmark_score(score)

    if out is not None:
        written = write_benchmark_report([score], out)
        console.print(f"[green]Benchmark report written:[/green] {written}")

    if min_recall is not None and score.recall < min_recall:
        console.print(
            f"[red]Benchmark gate failed:[/red] recall {score.recall:.4f} < {min_recall:.4f}."
        )
        raise typer.Exit(code=1)

    if max_fp is not None and score.false_positives > max_fp:
        console.print(
            f"[red]Benchmark gate failed:[/red] false positives "
            f"{score.false_positives} > {max_fp}."
        )
        raise typer.Exit(code=1)


@app.command()
def lint(
    openapi: Annotated[
        Path | None,
        typer.Option(
            "--openapi",
            "-s",
            help="Path to local OpenAPI 2.0/3.0/3.1 JSON or YAML file.",
        ),
    ] = None,
    graphql_sdl: Annotated[
        Path | None,
        typer.Option(
            "--graphql-sdl",
            help="Path to local GraphQL SDL (.graphql/.gql) schema file.",
        ),
    ] = None,
    graphql_introspection: Annotated[
        Path | None,
        typer.Option(
            "--graphql-introspection",
            help="Path to saved GraphQL JSON introspection file.",
        ),
    ] = None,
    graphql_query: Annotated[
        Path | None,
        typer.Option(
            "--graphql-query",
            help="Path to a GraphQL query (.graphql) or JSON single/batch payload file.",
        ),
    ] = None,
    env: Annotated[
        str,
        typer.Option(
            "--env",
            help="Target environment name for GraphQL introspection exposure checks.",
        ),
    ] = "production",
    max_depth: Annotated[
        int,
        typer.Option(
            "--max-depth",
            min=1,
            help="Maximum allowed GraphQL AST query selection depth.",
        ),
    ] = 6,
    max_aliases: Annotated[
        int,
        typer.Option(
            "--max-aliases",
            min=0,
            help="Maximum allowed GraphQL field aliases per operation.",
        ),
    ] = 5,
    max_directives: Annotated[
        int,
        typer.Option(
            "--max-directives",
            min=0,
            help="Maximum allowed GraphQL directives per document.",
        ),
    ] = 5,
    max_batch_size: Annotated[
        int,
        typer.Option(
            "--max-batch-size",
            min=1,
            help="Maximum allowed operations in a batched GraphQL JSON array.",
        ),
    ] = 5,
    base_url: Annotated[
        str | None,
        typer.Option(
            "--base-url",
            "-u",
            help="Optional base URL override when the spec omits servers/host.",
        ),
    ] = None,
    oidc_config: Annotated[
        Path | None,
        typer.Option(
            "--oidc-config",
            help="Path to a local OIDC/OAuth2 discovery JSON document for passive audit.",
        ),
    ] = None,
    sarif: Annotated[
        Path | None,
        typer.Option(
            "--sarif",
            help="Write OASIS SARIF v2.1.0 output to this file path.",
        ),
    ] = None,
    json_out: Annotated[
        Path | None,
        typer.Option(
            "--json-out",
            help="Write normalized ScanResult JSON output to this file path.",
        ),
    ] = None,
    html_out: Annotated[
        Path | None,
        typer.Option(
            "--html-out",
            help="Write self-contained offline HTML/print-PDF report to this file path.",
        ),
    ] = None,
    csv_out: Annotated[
        Path | None,
        typer.Option(
            "--csv-out",
            help="Write formula-safe CSV findings report to this file path.",
        ),
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option(
            "--fail-on",
            help="Exit with code 1 if any CONFIRMED/FIRM finding meets or exceeds this severity.",
        ),
    ] = None,
) -> None:
    """Lint OpenAPI specs, GraphQL schemas/queries, or OIDC discovery metadata offline."""
    has_gql = any(item is not None for item in (graphql_sdl, graphql_introspection, graphql_query))
    mode_count = sum(1 for flag in (openapi is not None, has_gql, oidc_config is not None) if flag)
    if mode_count == 0:
        console.print(
            "[red]Input error:[/red] specify --openapi, --oidc-config, or one of "
            "--graphql-sdl, --graphql-introspection, --graphql-query."
        )
        raise typer.Exit(code=2)
    if mode_count > 1:
        console.print(
            "[red]Input error:[/red] cannot combine --openapi, --oidc-config, "
            "and --graphql-* options."
        )
        raise typer.Exit(code=2)
    if graphql_sdl is not None and graphql_introspection is not None:
        console.print(
            "[red]Input error:[/red] specify only one of --graphql-sdl or --graphql-introspection."
        )
        raise typer.Exit(code=2)

    configure_logging(SeptoneSettings().log_level)

    try:
        if openapi is not None:
            result = lint_openapi_file(openapi, base_url=base_url)
        elif oidc_config is not None:
            result = audit_oidc_file(oidc_config, base_url=base_url)
        else:
            schema_obj = None
            schema_result: ScanResult | None = None
            if graphql_sdl is not None:
                schema_result = lint_graphql_sdl_file(
                    graphql_sdl,
                    base_url=base_url,
                    environment=env,
                )
                schema_obj = load_graphql_schema_from_sdl(
                    graphql_sdl.read_text(encoding="utf-8")
                )
            elif graphql_introspection is not None:
                schema_result = lint_graphql_introspection_file(
                    graphql_introspection,
                    base_url=base_url,
                    environment=env,
                )
                intro_payload = json.loads(graphql_introspection.read_text(encoding="utf-8"))
                schema_obj = load_graphql_schema_from_introspection(intro_payload)

            query_result: ScanResult | None = None
            if graphql_query is not None:
                policy = GraphQLQueryPolicy(
                    max_depth=max_depth,
                    max_aliases=max_aliases,
                    max_directives=max_directives,
                    max_batch_size=max_batch_size,
                )
                query_result = lint_graphql_query_file(
                    graphql_query,
                    policy=policy,
                    schema=schema_obj,
                    base_url=base_url or "https://offline.graphql.local/graphql",
                )

            if schema_result is not None and query_result is not None:
                merged_by_fp = {
                    f.fingerprint: f for f in (*schema_result.findings, *query_result.findings)
                }
                result = ScanResult(
                    target_base_url=schema_result.target_base_url,
                    safety_profile=SafetyProfile.PASSIVE,
                    started_at=schema_result.started_at,
                    completed_at=datetime.now(UTC),
                    operations_scanned=(
                        schema_result.operations_scanned + query_result.operations_scanned
                    ),
                    findings=list(merged_by_fp.values()),
                )
            elif schema_result is not None:
                result = schema_result
            elif query_result is not None:
                result = query_result
            else:
                raise GraphQLLoadError("No GraphQL lint input provided.")
    except (OpenAPILoadError, GraphQLLoadError, AuthError, OSError, json.JSONDecodeError) as exc:
        console.print(f"[red]Lint configuration/spec error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    _render_scan_summary(result)

    if sarif is not None:
        written_sarif = write_sarif(result, sarif)
        console.print(f"[green]SARIF report written:[/green] {written_sarif}")

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]JSON report written:[/green] {json_out}")

    if html_out is not None:
        written_html = write_html_report(result, html_out)
        console.print(f"[green]HTML report written:[/green] {written_html}")

    if csv_out is not None:
        written_csv = write_csv_report(result, csv_out)
        console.print(f"[green]CSV report written:[/green] {written_csv}")

    if fail_on is not None and result.has_blocking_findings(fail_on):
        console.print(
            f"[red]Policy breach:[/red] found CONFIRMED/FIRM finding >= {fail_on.value}."
        )
        raise typer.Exit(code=1)


@app.command()
def serve(
    host: Annotated[
        str,
        typer.Option("--host", help="Bind address for the FastAPI control plane."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", min=1, max=65535, help="Port for the FastAPI control plane."),
    ] = 8000,
) -> None:
    """Start the Septone FastAPI control plane and DB-backed background worker."""
    try:
        import uvicorn

        from septone.api.app import create_app
    except ImportError as exc:
        console.print(
            "[red]Missing platform dependencies.[/red] "
            "Install with: pip install 'septone[platform]'"
        )
        raise typer.Exit(code=2) from exc

    settings = SeptoneSettings()
    configure_logging(settings.log_level)
    fastapi_app = create_app(settings=settings, start_worker=True)
    uvicorn.run(fastapi_app, host=host, port=port)
