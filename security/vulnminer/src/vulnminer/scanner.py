"""Motor de descubrimiento de microservicios, extracción de bloques y clasificación ML con el modelo serializado."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from vulnminer.catalog import (
    ALL_CATALOG,
    EVALUATED_LABELS,
    LABEL_DESCRIPTIONS,
    MANUAL_VERIFICATION_LABELS,
    NON_EVALUATED_LABELS,
    OWASP_2025_CATALOG,
    OWASP_API_2023_CATALOG,
    infer_cwe_for_labels,
)
from vulnminer.features import STATIC_FEATURE_NAMES, extract_static_features_single
from vulnminer.gemini_verifier import DEFAULT_GEMINI_MODEL, resolve_gemini_api_key, verify_findings_batch
from vulnminer.models import load_model_bundle

SOURCE_EXTENSIONS = {
    ".py": "python",
    ".java": "java",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
}

CONFIG_FILENAMES = {
    "application.yml",
    "application.yaml",
    "application.properties",
    "dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "requirements.txt",
    "package.json",
    "pom.xml",
    "openapi.yml",
    "openapi.yaml",
    "swagger.yml",
    "swagger.yaml",
    "openapi.json",
    "swagger.json",
}

IGNORED_DIRS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".idea",
    ".vscode",
    "reportes",
}

# Marcadores de inicio de bloques lógicos en código fuente
BLOCK_START_RE = re.compile(
    r"^\s*("
    r"@app\.|@router\.|def\s+|async\s+def\s+|"
    r"@(Get|Post|Put|Patch|Delete|UseGuards|CrossOrigin|PreAuthorize|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)|"
    r"(public|private|protected)\s+[\w<>\[\]]+\s+\w+\s*\(|"
    r"(export\s+)?(async\s+)?function\s+|"
    r"(?:this\.\w+|(?:const|let|var)\s+\w+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>|"
    r"(app|router)\.(get|post|put|patch|delete|use)\s*\("
    r")"
)


@dataclass
class MicroserviceInfo:
    name: str
    path: str
    technologies: list[str] = field(default_factory=list)
    files_analyzed: int = 0


def detect_technologies(service_dir: Path) -> list[str]:
    techs: list[str] = []
    if (service_dir / "pom.xml").exists() or list(service_dir.rglob("*.java")):
        techs.append("Java / Spring Boot")
    if (service_dir / "requirements.txt").exists() or list(service_dir.rglob("*.py")):
        techs.append("Python / FastAPI")
    if list(service_dir.rglob("*.ts")):
        techs.append("TypeScript / NestJS")
    elif (service_dir / "package.json").exists() or list(service_dir.rglob("*.js")):
        techs.append("JavaScript / Node.js")
    if (service_dir / "Dockerfile").exists():
        techs.append("Docker")
    return techs or ["Configuración / Infraestructura"]


def discover_microservices(root_dir: Path) -> list[MicroserviceInfo]:
    """Identifica automáticamente los microservicios a partir del directorio raíz."""
    services: list[MicroserviceInfo] = []
    children = list(root_dir.iterdir())
    for group in ("apps", "services"):
        directory = root_dir / group
        if directory.is_dir() and not directory.is_symlink():
            children.extend(directory.iterdir())
    for child in sorted(children):
        if not child.is_dir() or child.is_symlink() or child.name in IGNORED_DIRS or child.name.startswith("."):
            continue
        has_marker = any(
            (child / marker).exists()
            for marker in ("package.json", "pom.xml", "requirements.txt", "Dockerfile", "src", "app", "application.yml")
        )
        if has_marker:
            services.append(
                MicroserviceInfo(
                    name=child.name,
                    path=str(child.relative_to(root_dir)),
                    technologies=detect_technologies(child),
                )
            )
    if not services:
        services.append(
            MicroserviceInfo(
                name=root_dir.name,
                path=".",
                technologies=detect_technologies(root_dir),
            )
        )
    return services


def collect_target_files(root_dir: Path, services: list[MicroserviceInfo]) -> list[tuple[str, Path, str]]:
    """Recolecta archivos fuente y de configuración junto con el microservicio al que pertenecen."""
    service_dirs = {svc.name: (root_dir / svc.path).resolve() for svc in services}
    collected: list[tuple[str, Path, str]] = []

    for path in sorted(root_dir.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if any(part in IGNORED_DIRS or part.startswith(".") for part in path.relative_to(root_dir).parts):
            continue

        fname_lower = path.name.lower()
        ext_lower = path.suffix.lower()
        lang: str | None = None
        if fname_lower in CONFIG_FILENAMES or ext_lower in {".yaml", ".yml", ".properties"}:
            lang = "config"
        elif ext_lower in SOURCE_EXTENSIONS:
            lang = SOURCE_EXTENSIONS[ext_lower]

        if lang is None:
            continue

        resolved = path.resolve()
        assigned_svc = "infraestructura-raiz"
        for svc_name, sdir in service_dirs.items():
            try:
                resolved.relative_to(sdir)
                assigned_svc = svc_name
                break
            except ValueError:
                continue
        collected.append((assigned_svc, path, lang))

    return collected


def extract_code_chunks(text: str, lang: str) -> list[tuple[int, str]]:
    """Divide archivos fuente en bloques lógicos (funciones/rutas) o retorna el archivo completo para configuraciones."""
    if lang == "config":
        lines = text.splitlines()
        first = next((i for i, line in enumerate(lines) if line.strip()), len(lines))
        return [(first + 1, "\n".join(lines[first:]).rstrip())] if first < len(lines) else []

    lines = text.splitlines()

    starts: list[int] = []
    for idx, line in enumerate(lines):
        if BLOCK_START_RE.search(line):
            # Evitar agrupar decoradores consecutivos como bloques separados
            if starts and idx - starts[-1] <= 2 and lines[starts[-1]].lstrip().startswith("@"):
                continue
            starts.append(idx)

    # Conservar también imports, credenciales e inicializaciones globales.
    if not starts or starts[0] != 0:
        starts.insert(0, 0)

    chunks: list[tuple[int, str]] = []
    for i, start_idx in enumerate(starts):
        end_idx = starts[i + 1] if i + 1 < len(starts) else len(lines)
        while start_idx < end_idx and not lines[start_idx].strip():
            start_idx += 1
        block = "\n".join(lines[start_idx:end_idx]).rstrip()
        if block.strip():
            chunks.append((start_idx + 1, block))
    return chunks


def extract_evidence_signals(code: str) -> list[str]:
    """Devuelve descripciones legibles de las señales estáticas activadas como evidencia técnica."""
    feats = extract_static_features_single(code)
    signal_map = {
        "has_dynamic_sql": "Construcción dinámica de consulta SQL con concatenación o interpolación",
        "has_os_exec": "Invocación de comando del sistema operativo o shell",
        "has_rest_endpoint": "Definición de endpoint REST expuesto",
        "has_id_param": "Acceso a recurso mediante identificador en ruta o parámetro",
        "has_mass_assign_pattern": "Asignación directa de propiedades desde el cuerpo de la solicitud",
        "has_http_client_call": "Petición HTTP saliente potencialmente controlada por entrada externa",
        "has_weak_crypto": "Uso de algoritmo criptográfico débil o modo inseguro (MD5/SHA-1/ECB/TLS desactivado)",
        "has_hardcoded_secret": "Presencia de credenciales o clave secreta codificada en texto plano",
        "has_insecure_jwt": "Decodificación o validación insegura de token JWT",
        "has_permissive_cors_or_debug": "Configuración permisiva de CORS (*), modo depuración o endpoints de diagnóstico expuestos",
        "has_privileged_container": "Ejecución de contenedor como root, modo privilegiado o etiqueta mutable :latest",
        "has_unbounded_resource": "Ausencia de límite superior en paginación, tamaño de carga o iteración",
        "has_supply_chain_risk": "Dependencia sin versión fijada, versión obsoleta o carga insegura",
        "has_bad_exception_handling": "Exposición de trazas de error internas o silenciamiento de excepciones",
    }
    signals = []
    for name, val in zip(STATIC_FEATURE_NAMES, feats):
        if name in signal_map and val > 0.5:
            signals.append(signal_map[name])
    return signals


def _severity_rank(sev: str) -> int:
    return {"Crítica": 4, "Alta": 3, "Media": 2, "Baja": 1}.get(sev, 0)


def verified_configuration(code: str, path: Path) -> tuple[str, list[str]] | None:
    """Políticas bloqueantes verificables sobre valores YAML, sin confiar en el puntaje del modelo."""
    if path.suffix.lower() not in {".yaml", ".yml"}:
        return None
    try:
        config = yaml.safe_load(code)
    except yaml.YAMLError:
        return None
    if not isinstance(config, dict):
        return None
    if path.stem.lower() in {"compose", "docker-compose"}:
        services = config.get("services")
        if isinstance(services, dict) and any(
            isinstance(service, dict) and str(service.get("privileged")).lower() in {"true", "t", "1"}
            for service in services.values()
        ):
            return "Docker Compose declara un servicio con privileged: true.", ["A02:2025"]
    cors = config.get("cors")
    if isinstance(cors, dict):
        origins = cors.get("origins")
        wildcard = origins == "*" or (isinstance(origins, list) and "*" in origins)
        if wildcard and (cors.get("debug") is True or config.get("debug") is True):
            return "La configuración combina CORS abierto y depuración activa.", ["A02:2025", "API8:2023"]
    return None


def resolve_commit_id(root_dir: Path, explicit_commit: str | None = None) -> str:
    """Obtiene el SHA del commit actual (argumento explícito, GITHUB_SHA o git rev-parse HEAD)."""
    if explicit_commit and explicit_commit.strip():
        return explicit_commit.strip()
    env_sha = (os.environ.get("GITHUB_SHA") or "").strip()
    if env_sha:
        return env_sha
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(root_dir),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return "N/A"


def resolve_git_diff_files(root_dir: Path, diff_spec: str) -> list[Path]:
    """Obtiene las rutas de archivos añadidos o modificados usando `git diff --name-only`."""
    if not diff_spec or diff_spec.startswith("-"):
        raise ValueError("Referencia de git diff inválida")
    proc = subprocess.run(
        ["git", "diff", "--name-only", "-z", "--diff-filter=ACMRT", diff_spec, "--"],
        cwd=str(root_dir),
        capture_output=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        err = os.fsdecode(proc.stderr).strip()
        raise RuntimeError(f"No se pudo ejecutar git diff ({diff_spec}): {err}")

    # Resolver respecto a la raíz del repositorio git si difiere de root_dir
    top_proc = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=str(root_dir),
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    git_root = Path(top_proc.stdout.strip()).resolve() if top_proc.returncode == 0 and top_proc.stdout.strip() else root_dir.resolve()

    resolved_files: list[Path] = []
    for raw in proc.stdout.split(b"\0"):
        rel = os.fsdecode(raw)
        if not rel:
            continue
        candidate = git_root / rel
        if candidate.is_file() and not candidate.is_symlink() and candidate.resolve().is_relative_to(git_root):
            resolved_files.append(candidate)
    return resolved_files


def scan_project(
    root_dir: Path,
    model_path: Path,
    standards: list[str],
    min_confidence: float = 0.45,
    use_gemini: bool = False,
    gemini_api_key: str | None = None,
    gemini_model: str = DEFAULT_GEMINI_MODEL,
    gemini_max_calls: int = 15,
    gemini_filter_fp: bool = False,
    changed_files: list[Path] | None = None,
    commit_id: str | None = None,
) -> dict[str, Any]:
    """Ejecuta el análisis completo del proyecto de microservicios usando el modelo serializado."""
    if not 0.0 <= min_confidence <= 1.0:
        raise ValueError("min_confidence debe estar entre 0 y 1")
    if not standards or set(standards) - {"owasp2025", "api2023"}:
        raise ValueError("Estándares desconocidos o vacíos")
    bundle = load_model_bundle(model_path)
    pipeline = bundle["pipeline"]
    model = bundle["model"]
    label_names: list[str] = bundle["evaluated_labels"]

    services = discover_microservices(root_dir)
    svc_map = {s.name: s for s in services}
    files = collect_target_files(root_dir, services)

    if changed_files is not None:
        allowed_resolved = {
            (p if p.is_absolute() else (root_dir / p)).resolve()
            for p in changed_files
        }
        files = [entry for entry in files if entry[1].resolve() in allowed_resolved]

    for svc_name, _, _ in files:
        if svc_name in svc_map:
            svc_map[svc_name].files_analyzed += 1

    # Preparar todos los bloques de código para inferencia por lotes
    chunk_records: list[dict[str, Any]] = []
    for svc_name, fpath, lang in files:
        content = fpath.read_text(encoding="utf-8")
        rel_path = str(fpath.relative_to(root_dir))
        if svc_name in svc_map and svc_map[svc_name].path != ".":
            try:
                rel_in_svc = str(fpath.relative_to(root_dir / svc_map[svc_name].path))
            except ValueError:
                rel_in_svc = rel_path
        else:
            rel_in_svc = rel_path

        for start_line, block in extract_code_chunks(content, lang):
            chunk_records.append({
                "service": svc_name,
                "file": rel_in_svc,
                "full_rel_path": rel_path,
                "line": start_line,
                "language": lang,
                "code": block,
            })

    findings: list[dict[str, Any]] = []
    if chunk_records:
        codes = [c["code"] for c in chunk_records]
        langs = [c["language"] for c in chunk_records]
        X = pipeline.transform(codes, langs)
        y_bin_pred, Y_pred, p_bin, p_multi = model.predict(X)

        finding_idx = 1
        for i, rec in enumerate(chunk_records):
            bin_conf = float(p_bin[i])
            policy = verified_configuration(rec["code"], Path(rec["full_rel_path"]))
            detected = y_bin_pred[i] != 0 and bin_conf >= min_confidence
            if not detected and policy is None:
                continue

            # Etiquetas OWASP predichas por el modelo ML
            pred_labels = []
            label_probs: dict[str, float] = {}
            for j, lbl in enumerate(label_names):
                prob = float(p_multi[i, j])
                label_probs[lbl] = round(prob, 4)
                if detected and Y_pred[i, j] == 1 and prob >= min_confidence:
                    pred_labels.append(lbl)
            if policy:
                pred_labels.extend(label for label in policy[1] if label not in pred_labels)

            # Filtrar según estándares solicitados
            owasp_2025 = [l for l in pred_labels if l in OWASP_2025_CATALOG] if "owasp2025" in standards else []
            owasp_api = [l for l in pred_labels if l in OWASP_API_2023_CATALOG] if "api2023" in standards else []
            filtered_labels = owasp_2025 + owasp_api

            # Si el clasificador binario detectó riesgo pero ninguna categoría supera el umbral -> Pendiente de revisión
            if not filtered_labels:
                # Una categoría excluida por --standards no es un caso sin clasificar.
                if pred_labels:
                    continue
                status = "Pendiente de revisión"
                severity = "Media"
                sev_just = "El modelo detectó anomalía de seguridad, pero la evidencia por categoría OWASP resultó insuficiente para asignación automática."
                description = "Posible patrón de riesgo detectado con evidencia insuficiente para clasificación OWASP definitiva"
                remediation = "Realizar revisión manual de código y pruebas dinámicas para confirmar el impacto y la categoría aplicable."
                cwe_id = "No determinado"
                model_conf = round(bin_conf, 2)
            else:
                top_lbl = max(filtered_labels, key=lambda l: label_probs[l])
                model_conf = round(max(bin_conf, label_probs[top_lbl]), 2)
                # Severidad independiente de la confianza del modelo (basada en impacto OWASP)
                best_sev_lbl = max(filtered_labels, key=lambda l: _severity_rank(ALL_CATALOG[l]["default_severity"]))
                severity = ALL_CATALOG[best_sev_lbl]["default_severity"]
                sev_just = ALL_CATALOG[best_sev_lbl]["severity_justification"]
                description = LABEL_DESCRIPTIONS.get(top_lbl, ALL_CATALOG[top_lbl]["name_es"])
                remediation = ALL_CATALOG[best_sev_lbl]["remediation"]
                cwe_id = infer_cwe_for_labels(filtered_labels, rec["code"])
                if any(l in MANUAL_VERIFICATION_LABELS for l in filtered_labels) or model_conf < 0.75:
                    status = "Requiere verificación manual"
                else:
                    status = "Hallazgo potencial (requiere confirmación)"

            signals = extract_evidence_signals(rec["code"])
            if policy:
                signals.insert(0, policy[0])
                status = "Política bloqueante verificada"
            snippet_lines = rec["code"].splitlines()
            snippet_preview = "\n".join(snippet_lines)

            findings.append({
                "id": f"HALLAZGO-{finding_idx:03d}",
                "service": rec["service"],
                "file": rec["file"],
                "full_rel_path": rec["full_rel_path"],
                "line": rec["line"],
                "end_line": rec["line"] + len(snippet_lines) - 1,
                "language": rec["language"],
                "description": description,
                "technical_evidence": {
                    "snippet": snippet_preview,
                    "signals": signals or ["Patrón léxico-estructural detectado por el clasificador supervisado"],
                },
                "owasp_top10_2025": owasp_2025 or ["Pendiente de revisión"],
                "owasp_api_2023": owasp_api or ["No aplica"],
                "cwe_id": cwe_id,
                "model_confidence": model_conf,
                "estimated_severity": severity,
                "severity_justification": sev_just,
                "remediation": remediation,
                "verification_status": status,
                "blocking": policy is not None,
                "blocking_reason": policy[0] if policy else None,
                "label_probabilities": {l: label_probs[l] for l in filtered_labels},
            })
            finding_idx += 1

    gemini_summary: dict[str, Any] | None = None
    if use_gemini and findings:
        resolved_key = resolve_gemini_api_key(gemini_api_key)
        if not resolved_key:
            raise ValueError(
                "Se activó --use-gemini pero no se encontró GEMINI_API_KEY "
                "(define la variable de entorno GEMINI_API_KEY o pasa --gemini-api-key)."
            )
        findings, gemini_summary = verify_findings_batch(
            findings=findings,
            standards=standards,
            api_key=resolved_key,
            model=gemini_model,
            max_calls=gemini_max_calls,
            filter_false_positives=gemini_filter_fp,
        )

    # Resúmenes por microservicio y por categoría
    by_service: dict[str, int] = {s.name: 0 for s in services}
    by_category: dict[str, int] = {}
    for f in findings:
        by_service[f["service"]] = by_service.get(f["service"], 0) + 1
        for cat in f["owasp_top10_2025"] + f["owasp_api_2023"]:
            if cat not in ("No aplica", "Pendiente de revisión"):
                by_category[cat] = by_category.get(cat, 0) + 1

    overall_result = "FAILED" if findings else "PASSED"
    blocking_count = sum(f["blocking"] for f in findings)
    resolved_commit = resolve_commit_id(root_dir, commit_id)

    result_payload: dict[str, Any] = {
        "project_name": root_dir.resolve().name,
        "root_path": str(root_dir.resolve()),
        "commit_id": resolved_commit,
        "overall_result": overall_result,
        "model_info": {
            "model_name": bundle["model_name"],
            "version": bundle["version"],
            "model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
            "dataset_sha256": bundle.get("dataset_sha256"),
            "evaluated_categories": label_names,
            "non_evaluated_categories": [
                {
                    "code": code,
                    "name_es": ALL_CATALOG[code]["name_es"],
                    "standard": ALL_CATALOG[code]["standard"],
                    "reason": ALL_CATALOG[code].get("non_evaluated_reason", "Datos insuficientes"),
                }
                for code in NON_EVALUATED_LABELS
            ],
        },
        "standards_requested": standards,
        "summary": {
            "microservices_identified": len(services),
            "files_analyzed": len(files),
            "changed_files_only": changed_files is not None,
            "code_blocks_evaluated": len(chunk_records),
            "potential_findings": len(findings),
            "blocking_findings": blocking_count,
            "overall_result": overall_result,
            "by_service": by_service,
            "by_category": by_category,
        },
        "microservices": [
            {
                "name": s.name,
                "path": s.path,
                "technologies": s.technologies,
                "files_analyzed": s.files_analyzed,
            }
            for s in services
        ],
        "findings": findings,
    }
    if gemini_summary is not None:
        result_payload["gemini_verification_summary"] = gemini_summary
    return result_payload
