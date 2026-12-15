"""Interfaz de línea de comandos (CLI) para VulnMiner."""

from __future__ import annotations

from pathlib import Path
import math
import sys

import click

from vulnminer.gemini_verifier import DEFAULT_GEMINI_MODEL, resolve_gemini_api_key
from vulnminer.reporter import format_console_report, write_html_report, write_json_report
from vulnminer.scanner import resolve_git_diff_files, scan_project


def _finite_confidence(ctx, param, value):
    if not math.isfinite(value):
        raise click.BadParameter("La confianza debe ser un número finito entre 0 y 1.")
    return value


def _default_model_path() -> Path:
    # Localiza models/vulnminer_model.pkl.gz relativo al paquete instalado o al repositorio
    here = Path(__file__).resolve()
    candidates = [
        here.parents[2] / "models" / "vulnminer_model.pkl.gz",
        Path.cwd() / "models" / "vulnminer_model.pkl.gz",
    ]
    for c in candidates:
        if c.exists():
            return c
    return candidates[0]


def _parse_changed_files(raw_values: tuple[str, ...]) -> list[Path]:
    """Parsea rutas pasadas por --changed-files (separadas por coma, repetibles o @archivo.txt)."""
    paths: list[Path] = []
    for raw in raw_values:
        item = raw.strip()
        if not item:
            continue
        if item.startswith("@"):
            list_file = Path(item[1:])
            if not list_file.exists():
                raise click.ClickException(f"No se encontró el archivo de rutas: {list_file}")
            for line in list_file.read_text(encoding="utf-8").splitlines():
                rel = line.strip()
                if rel:
                    paths.append(Path(rel))
        else:
            for part in item.split(","):
                rel = part.strip()
                if rel:
                    paths.append(Path(rel))
    return paths


@click.group()
@click.version_option("1.1.0", prog_name="vulnminer")
def main() -> None:
    """VulnMiner: Análisis inteligente de seguridad en microservicios mediante minería de datos (SEMMA)."""


@main.command()
@click.argument("target", type=click.Path(exists=True, file_okay=False, path_type=Path), default=".")
@click.option(
    "--standards",
    default="owasp2025,api2023",
    show_default=True,
    help="Estándares OWASP a aplicar separados por coma (owasp2025, api2023).",
)
@click.option(
    "--format",
    "formats",
    default="json,html",
    show_default=True,
    help="Formatos de reporte a exportar separados por coma (json, html).",
)
@click.option(
    "--output",
    "output_dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=Path("./reportes"),
    show_default=True,
    help="Directorio de salida para los reportes generados.",
)
@click.option(
    "--model",
    "model_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Ruta al archivo de modelo serializado (.pkl.gz).",
)
@click.option(
    "--min-confidence",
    default=0.45,
    show_default=True,
    type=click.FloatRange(0.0, 1.0),
    callback=_finite_confidence,
    help="Umbral mínimo de confianza del clasificador ML para reportar hallazgos.",
)
@click.option(
    "--use-gemini",
    is_flag=True,
    default=False,
    help="Activa verificación post-inferencia opcional usando la API de Google Gemini.",
)
@click.option(
    "--gemini-model",
    default=DEFAULT_GEMINI_MODEL,
    show_default=True,
    help="Modelo de Gemini a utilizar como verificador.",
)
@click.option(
    "--gemini-api-key",
    default=None,
    help="Clave API de Gemini (opcional; por defecto usa la variable de entorno GEMINI_API_KEY).",
)
@click.option(
    "--gemini-max-calls",
    default=15,
    show_default=True,
    type=click.IntRange(1, 200),
    help="Máximo de hallazgos a verificar con la API de Gemini por escaneo.",
)
@click.option(
    "--gemini-filter-fp",
    is_flag=True,
    default=False,
    help="Excluye del reporte final los hallazgos marcados como falsos positivos por Gemini.",
)
@click.option(
    "--git-diff",
    "git_diff_spec",
    default=None,
    help="Especificación de git diff (ej. origin/dev...HEAD) para analizar únicamente archivos modificados.",
)
@click.option(
    "--changed-files",
    multiple=True,
    help="Rutas de archivos modificados a analizar (separadas por coma, repetible o @archivo.txt).",
)
@click.option(
    "--commit-id",
    default=None,
    help="Identificador del commit a registrar en el reporte JSON (por defecto se detecta vía git o GITHUB_SHA).",
)
@click.option(
    "--fail-on-findings",
    "--ci",
    "fail_on_findings",
    is_flag=True,
    default=False,
    help="Modo CI/DevSecOps: retorna código 0 (sin hallazgos), 1 (vulnerabilidades detectadas) o 2 (error de ejecución).",
)
@click.option("--redact-source", is_flag=True, help="Omite fragmentos de código en los reportes.")
@click.option("--policy-gate", is_flag=True, help="En CI solo bloquea políticas verificadas y errores de ejecución.")
def scan(
    target: Path,
    standards: str,
    formats: str,
    output_dir: Path,
    model_path: Path | None,
    min_confidence: float,
    use_gemini: bool,
    gemini_model: str,
    gemini_api_key: str | None,
    gemini_max_calls: int,
    gemini_filter_fp: bool,
    git_diff_spec: str | None,
    changed_files: tuple[str, ...],
    commit_id: str | None,
    fail_on_findings: bool,
    redact_source: bool,
    policy_gate: bool,
) -> None:
    """Analiza un proyecto de microservicios desde su directorio raíz utilizando el modelo ML entrenado."""
    resolved_model = model_path or _default_model_path()
    if not resolved_model.exists():
        click.echo(f"Error: No se encontró el modelo serializado en: {resolved_model}", err=True)
        sys.exit(2 if fail_on_findings else 1)

    std_list = [s.strip().lower() for s in standards.split(",") if s.strip()]
    fmt_list = [f.strip().lower() for f in formats.split(",") if f.strip()]
    if not std_list or set(std_list) - {"owasp2025", "api2023"}:
        raise click.BadParameter("Use owasp2025, api2023 o ambos.", param_hint="--standards")
    if not fmt_list or set(fmt_list) - {"json", "html"}:
        raise click.BadParameter("Use json, html o ambos.", param_hint="--format")
    if use_gemini and not resolve_gemini_api_key(gemini_api_key):
        click.echo(
            "Error: Para usar --use-gemini debes definir GEMINI_API_KEY en el entorno o pasar --gemini-api-key.",
            err=True,
        )
        sys.exit(2 if fail_on_findings else 1)

    try:
        resolved_changed: list[Path] | None = None
        if git_diff_spec or changed_files:
            resolved_changed = []
            if git_diff_spec:
                resolved_changed.extend(resolve_git_diff_files(target, git_diff_spec))
            if changed_files:
                resolved_changed.extend(_parse_changed_files(changed_files))

        scan_kwargs: dict = {
            "root_dir": target,
            "model_path": resolved_model,
            "standards": std_list,
            "min_confidence": min_confidence,
        }
        if resolved_changed is not None:
            scan_kwargs["changed_files"] = resolved_changed
        if commit_id:
            scan_kwargs["commit_id"] = commit_id
        if use_gemini:
            scan_kwargs.update({
                "use_gemini": True,
                "gemini_api_key": gemini_api_key,
                "gemini_model": gemini_model,
                "gemini_max_calls": gemini_max_calls,
                "gemini_filter_fp": gemini_filter_fp,
            })
        result = scan_project(**scan_kwargs)
        if policy_gate and result["findings"]:
            result["overall_result"] = "FAILED" if result["summary"]["blocking_findings"] else "REVIEW_REQUIRED"
            result["summary"]["overall_result"] = result["overall_result"]
        if redact_source:
            result.pop("root_path", None)
            for finding in result["findings"]:
                finding["technical_evidence"]["snippet"] = ""

        generated: list[str] = []
        if "json" in fmt_list:
            p = write_json_report(result, output_dir / "analisis.json")
            generated.append(str(p))
        if "html" in fmt_list:
            p = write_html_report(result, output_dir / "analisis.html")
            generated.append(str(p))

        if redact_source:
            click.echo(f"Resultado: {result['overall_result']}. Hallazgos: {len(result['findings'])}.")
        else:
            click.echo(format_console_report(result, generated))
    except SystemExit:
        raise
    except Exception as exc:
        detail = type(exc).__name__ if redact_source else str(exc)
        click.echo(f"Error de ejecución durante el análisis: {detail}", err=True)
        sys.exit(2 if fail_on_findings else 1)

    if fail_on_findings and result.get("overall_result") == "FAILED":
        sys.exit(1)


if __name__ == "__main__":
    main()
