"""Capa opcional de verificación semántica post-inferencia mediante la API REST de Google Gemini.

No modifica el modelo supervisado SEMMA ni sus pesos; actúa exclusivamente como segundo nivel
de verificación para reducir falsos positivos, confirmar categorías OWASP/CWE y enriquecer la
remediación cuando el usuario activa explícitamente `--use-gemini`.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any

from vulnminer.catalog import ALL_CATALOG, OWASP_2025_CATALOG, OWASP_API_2023_CATALOG

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
GEMINI_ENDPOINT_TEMPLATE = (
    "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
)

VALID_VERDICTS = {"confirmed", "false_positive", "needs_review"}
VALID_SEVERITIES = {"Crítica", "Alta", "Media", "Baja"}
CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def resolve_gemini_api_key(explicit_key: str | None = None) -> str:
    """Resuelve la clave de API desde el argumento explícito o variables de entorno."""
    key = (explicit_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
    return key


def _build_verification_prompt(finding: dict[str, Any], standards: list[str]) -> str:
    allowed_cats = []
    if "owasp2025" in standards:
        allowed_cats.extend(sorted(OWASP_2025_CATALOG.keys()))
    if "api2023" in standards:
        allowed_cats.extend(sorted(OWASP_API_2023_CATALOG.keys()))

    ml_cats = [
        c
        for c in (finding.get("owasp_top10_2025", []) + finding.get("owasp_api_2023", []))
        if c not in ("No aplica", "Pendiente de revisión")
    ]
    snippet = finding.get("technical_evidence", {}).get("snippet", "")
    # Limitar longitud del bloque para controlar tokens
    if len(snippet) > 4500:
        snippet = snippet[:4500] + "\n# ... [truncado]"

    return (
        "Eres un auditor de seguridad de aplicaciones (AppSec). "
        "Un clasificador ML estático (SEMMA) marcó el siguiente fragmento de código como posible vulnerabilidad.\n"
        "Tu tarea es VERIFICAR técnicamente si el hallazgo es real o un falso positivo.\n\n"
        f"Archivo: {finding.get('file', '')} (líneas {finding.get('line', '?')}-{finding.get('end_line', '?')})\n"
        f"Lenguaje: {finding.get('language', '')}\n"
        f"Predicción ML inicial -> Confianza: {finding.get('model_confidence', 0)} | "
        f"Categorías ML: {ml_cats or ['Pendiente de revisión']} | CWE ML: {finding.get('cwe_id', 'No determinado')}\n"
        f"Categorías OWASP permitidas: {', '.join(allowed_cats)}\n\n"
        "Fragmento de código:\n"
        f"```{finding.get('language', '')}\n{snippet}\n```\n\n"
        "Responde ÚNICAMENTE con un objeto JSON válido con exactamente estas claves:\n"
        "{\n"
        '  "verdict": "confirmed" | "false_positive" | "needs_review",\n'
        '  "is_vulnerable": true | false,\n'
        '  "owasp_labels": ["lista de códigos exactos de las categorías permitidas, o [] si es falso positivo"],\n'
        '  "cwe_id": "CWE-NNN o NONE",\n'
        '  "severity": "Crítica" | "Alta" | "Media" | "Baja",\n'
        '  "reasoning": "Explicación técnica breve en español (máximo 2 oraciones).",\n'
        '  "remediation": "Recomendación concreta para corregir este fragmento en español (o cadena vacía si es falso positivo)."\n'
        "}"
    )


def _parse_gemini_json(raw_text: str, standards: list[str]) -> dict[str, Any]:
    """Parsea y sanitiza la respuesta JSON devuelta por Gemini."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)

    data = json.loads(cleaned)
    verdict = str(data.get("verdict", "needs_review")).strip().lower()
    if verdict not in VALID_VERDICTS:
        verdict = "confirmed" if data.get("is_vulnerable") else "needs_review"

    is_vuln = bool(data.get("is_vulnerable", verdict == "confirmed"))

    raw_labels = data.get("owasp_labels") or []
    if isinstance(raw_labels, str):
        raw_labels = [raw_labels]
    valid_labels: list[str] = []
    for lbl in raw_labels:
        code = str(lbl).strip()
        if code in ALL_CATALOG:
            if code in OWASP_2025_CATALOG and "owasp2025" not in standards:
                continue
            if code in OWASP_API_2023_CATALOG and "api2023" not in standards:
                continue
            if code not in valid_labels:
                valid_labels.append(code)

    raw_cwe = str(data.get("cwe_id") or "").strip()
    m = CWE_RE.search(raw_cwe)
    cwe_id = m.group(0).upper() if m else ("NONE" if verdict == "false_positive" else "No determinado")

    severity = str(data.get("severity") or "Media").strip()
    if severity not in VALID_SEVERITIES:
        severity = "Media"

    return {
        "status": "ok",
        "verdict": verdict,
        "is_vulnerable": is_vuln,
        "owasp_labels": valid_labels,
        "cwe_id": cwe_id,
        "severity": severity,
        "reasoning": str(data.get("reasoning") or "").strip(),
        "remediation": str(data.get("remediation") or "").strip(),
    }


def call_gemini_api(
    prompt: str,
    api_key: str,
    model: str = DEFAULT_GEMINI_MODEL,
    timeout_sec: int = 30,
) -> str:
    """Realiza una llamada HTTP POST a la API REST de Google Gemini sin dependencias externas."""
    url = GEMINI_ENDPOINT_TEMPLATE.format(model=model)
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
        },
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        body = json.loads(resp.read().decode("utf-8"))

    candidates = body.get("candidates") or []
    if not candidates:
        raise ValueError("La API de Gemini no devolvió candidatos en la respuesta.")
    parts = candidates[0].get("content", {}).get("parts") or []
    text = "".join(str(p.get("text", "")) for p in parts).strip()
    if not text:
        raise ValueError("La API de Gemini devolvió una respuesta vacía.")
    return text


def verify_finding_with_gemini(
    finding: dict[str, Any],
    standards: list[str],
    api_key: str,
    model: str = DEFAULT_GEMINI_MODEL,
    timeout_sec: int = 30,
) -> dict[str, Any]:
    """Verifica un hallazgo individual del modelo ML usando la API de Gemini."""
    prompt = _build_verification_prompt(finding, standards)
    try:
        raw_text = call_gemini_api(prompt=prompt, api_key=api_key, model=model, timeout_sec=timeout_sec)
        parsed = _parse_gemini_json(raw_text, standards)
        parsed["model"] = model
        return parsed
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", errors="ignore")[:240]
        except Exception:
            pass
        return {
            "status": "error",
            "verdict": "needs_review",
            "model": model,
            "error": f"HTTP {exc.code}: {detail or exc.reason}",
        }
    except Exception as exc:
        return {
            "status": "error",
            "verdict": "needs_review",
            "model": model,
            "error": str(exc),
        }


def verify_findings_batch(
    findings: list[dict[str, Any]],
    standards: list[str],
    api_key: str,
    model: str = DEFAULT_GEMINI_MODEL,
    max_calls: int = 15,
    filter_false_positives: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Aplica verificación Gemini sobre una lista de hallazgos ML respetando el límite de llamadas."""
    stats = {
        "enabled": True,
        "model": model,
        "max_calls": max_calls,
        "calls_made": 0,
        "confirmed": 0,
        "false_positives": 0,
        "needs_review": 0,
        "errors": 0,
        "filtered_out": 0,
    }

    output: list[dict[str, Any]] = []
    for finding in findings:
        enriched = dict(finding)
        if stats["calls_made"] >= max_calls:
            enriched["gemini_verification"] = {
                "status": "skipped",
                "verdict": "needs_review",
                "model": model,
                "reasoning": f"Omitido por límite --gemini-max-calls={max_calls}.",
            }
            output.append(enriched)
            continue

        result = verify_finding_with_gemini(
            finding=enriched,
            standards=standards,
            api_key=api_key,
            model=model,
        )
        stats["calls_made"] += 1
        enriched["gemini_verification"] = result

        if result.get("status") != "ok":
            stats["errors"] += 1
            output.append(enriched)
            continue

        verdict = result["verdict"]
        if verdict == "confirmed":
            stats["confirmed"] += 1
            enriched["verification_status"] = "Confirmado por Gemini (post-ML)"
            # Si el modelo ML quedó en "Pendiente de revisión", Gemini completa la categoría OWASP/CWE
            if result.get("owasp_labels"):
                o25 = [l for l in result["owasp_labels"] if l in OWASP_2025_CATALOG]
                api23 = [l for l in result["owasp_labels"] if l in OWASP_API_2023_CATALOG]
                if enriched.get("owasp_top10_2025") == ["Pendiente de revisión"] and o25:
                    enriched["owasp_top10_2025"] = o25
                if enriched.get("owasp_api_2023") == ["No aplica"] and api23:
                    enriched["owasp_api_2023"] = api23
            if enriched.get("cwe_id") == "No determinado" and result.get("cwe_id") not in ("", "NONE", "No determinado"):
                enriched["cwe_id"] = result["cwe_id"]
            if result.get("remediation"):
                enriched["gemini_remediation"] = result["remediation"]
            output.append(enriched)
        elif verdict == "false_positive":
            stats["false_positives"] += 1
            if filter_false_positives:
                stats["filtered_out"] += 1
                continue
            enriched["verification_status"] = "Posible falso positivo según Gemini"
            output.append(enriched)
        else:
            stats["needs_review"] += 1
            enriched["verification_status"] = "Requiere verificación manual (Gemini)"
            output.append(enriched)

    return output, stats
