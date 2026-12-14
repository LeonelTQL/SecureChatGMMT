"""Ingestión, normalización y mapeo CWE->OWASP de datasets reales externos (CleanVul, Kaggle CSV)."""

from __future__ import annotations

import ast
import csv
import json
import re
from collections import Counter
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

import pandas as pd

from vulnminer.catalog import EVALUATED_LABELS
from vulnminer.data_quality import canonical_code, code_hash

# Mapeo ampliado de CWEs reales a las 13 categorías evaluadas de OWASP Top 10:2025 y API Security Top 10:2023
EXTENDED_CWE_TO_OWASP: dict[str, tuple[list[str], str]] = {
    # A01:2025 Broken Access Control (+ API1, API3, API7)
    "CWE-639": (["A01:2025", "API1:2023"], "Authorization Bypass Through User-Controlled Key (IDOR/BOLA)"),
    "CWE-284": (["A01:2025"], "Improper Access Control"),
    "CWE-285": (["A01:2025"], "Improper Authorization"),
    "CWE-862": (["A01:2025"], "Missing Authorization"),
    "CWE-863": (["A01:2025"], "Incorrect Authorization"),
    "CWE-22": (["A01:2025"], "Path Traversal"),
    "CWE-23": (["A01:2025"], "Relative Path Traversal"),
    "CWE-352": (["A01:2025"], "Cross-Site Request Forgery (CSRF)"),
    "CWE-601": (["A01:2025"], "URL Redirection to Untrusted Site (Open Redirect)"),
    "CWE-276": (["A01:2025"], "Incorrect Default Permissions"),
    "CWE-200": (["A01:2025"], "Exposure of Sensitive Information to an Unauthorized Actor"),
    "CWE-915": (["A01:2025", "API3:2023"], "Mass Assignment / Improperly Controlled Modification of Object Attributes"),
    "CWE-1321": (["A01:2025", "API3:2023"], "Improperly Controlled Modification of Object Prototype Attributes"),
    "CWE-918": (["A01:2025", "API7:2023"], "Server-Side Request Forgery (SSRF)"),
    # A02:2025 Security Misconfiguration (+ API4, API8)
    "CWE-16": (["A02:2025", "API8:2023"], "Security Misconfiguration"),
    "CWE-942": (["A02:2025", "API8:2023"], "Permissive Cross-domain Policy with Untrusted Domains (CORS)"),
    "CWE-215": (["A02:2025", "API8:2023"], "Insertion of Sensitive Information Into Debugging Code"),
    "CWE-250": (["A02:2025", "API8:2023"], "Execution with Unnecessary Privileges"),
    "CWE-611": (["A02:2025", "API8:2023"], "Improper Restriction of XML External Entity Reference (XXE)"),
    "CWE-614": (["A02:2025", "API8:2023"], "Sensitive Cookie in HTTPS Session Without Secure Attribute"),
    "CWE-1004": (["A02:2025", "API8:2023"], "Sensitive Cookie Without HttpOnly Flag"),
    "CWE-400": (["A02:2025", "API4:2023"], "Uncontrolled Resource Consumption"),
    "CWE-770": (["A02:2025", "API4:2023"], "Allocation of Resources Without Limits or Throttling"),
    "CWE-1333": (["A02:2025", "API4:2023"], "Inefficient Regular Expression Complexity (ReDoS)"),
    # A03:2025 Supply Chain Failures
    "CWE-1104": (["A03:2025"], "Use of Unmaintained Third Party Components"),
    "CWE-829": (["A03:2025"], "Inclusion of Functionality from Untrusted Control Sphere"),
    "CWE-1357": (["A03:2025"], "Reliance on Insufficiently Trustworthy Component"),
    # A04:2025 Cryptographic Failures (+ API2)
    "CWE-327": (["A04:2025"], "Use of a Broken or Risky Cryptographic Algorithm"),
    "CWE-326": (["A04:2025"], "Inadequate Encryption Strength"),
    "CWE-328": (["A04:2025"], "Use of Weak Hash"),
    "CWE-310": (["A04:2025"], "Cryptographic Issues"),
    "CWE-311": (["A04:2025"], "Missing Encryption of Sensitive Data"),
    "CWE-319": (["A04:2025"], "Cleartext Transmission of Sensitive Information"),
    "CWE-295": (["A04:2025"], "Improper Certificate Validation"),
    "CWE-330": (["A04:2025"], "Use of Insufficiently Random Values"),
    "CWE-331": (["A04:2025"], "Insufficient Entropy"),
    "CWE-338": (["A04:2025"], "Use of Cryptographically Weak PRNG"),
    "CWE-798": (["A04:2025", "API2:2023"], "Use of Hard-coded Credentials"),
    "CWE-259": (["A04:2025", "API2:2023"], "Use of Hard-coded Password"),
    "CWE-321": (["A04:2025", "API2:2023"], "Use of Hard-coded Cryptographic Key"),
    # A05:2025 Injection
    "CWE-89": (["A05:2025"], "SQL Injection"),
    "CWE-78": (["A05:2025"], "OS Command Injection"),
    "CWE-77": (["A05:2025"], "Command Injection"),
    "CWE-79": (["A05:2025"], "Cross-Site Scripting (XSS)"),
    "CWE-74": (["A05:2025"], "Improper Neutralization of Special Elements in Output (Injection)"),
    "CWE-88": (["A05:2025"], "Improper Neutralization of Argument Delimiters in a Command"),
    "CWE-94": (["A05:2025"], "Improper Control of Generation of Code (Code Injection)"),
    "CWE-95": (["A05:2025"], "Eval Injection"),
    "CWE-90": (["A05:2025"], "LDAP Injection"),
    "CWE-91": (["A05:2025"], "XML Injection"),
    "CWE-93": (["A05:2025"], "CRLF Injection"),
    "CWE-1236": (["A05:2025"], "Improper Neutralization of Formula Elements in a CSV File"),
    "CWE-643": (["A05:2025"], "XPath Injection"),
    "CWE-917": (["A05:2025"], "Expression Language Injection"),
    "CWE-943": (["A05:2025"], "NoSQL Injection"),
    # A07:2025 Authentication Failures (+ API2)
    "CWE-287": (["A07:2025", "API2:2023"], "Improper Authentication"),
    "CWE-347": (["A07:2025", "API2:2023"], "Improper Verification of Cryptographic Signature"),
    "CWE-305": (["A07:2025", "API2:2023"], "Authentication Bypass by Primary Weakness"),
    "CWE-306": (["A07:2025", "API2:2023"], "Missing Authentication for Critical Function"),
    "CWE-307": (["A07:2025", "API2:2023"], "Improper Restriction of Excessive Authentication Attempts"),
    "CWE-384": (["A07:2025", "API2:2023"], "Session Fixation"),
    "CWE-521": (["A07:2025", "API2:2023"], "Weak Password Requirements"),
    "CWE-613": (["A07:2025", "API2:2023"], "Insufficient Session Expiration"),
    "CWE-640": (["A07:2025", "API2:2023"], "Weak Password Recovery Mechanism"),
    # A10:2025 Mishandling of Exceptional Conditions
    "CWE-209": (["A10:2025"], "Generation of Error Message Containing Sensitive Information"),
    "CWE-390": (["A10:2025"], "Detection of Error Condition Without Action"),
    "CWE-391": (["A10:2025"], "Unchecked Error Condition"),
    "CWE-755": (["A10:2025"], "Improper Handling of Exceptional Conditions"),
    "CWE-754": (["A10:2025"], "Improper Check for Unusual or Exceptional Conditions"),
    "CWE-248": (["A10:2025"], "Uncaught Exception"),
}

EXT_TO_LANGUAGE: dict[str, str] = {
    "py": "python",
    "python": "python",
    "java": "java",
    "js": "javascript",
    "mjs": "javascript",
    "cjs": "javascript",
    "jsx": "javascript",
    "javascript": "javascript",
    "ts": "typescript",
    "tsx": "typescript",
    "typescript": "typescript",
    "yml": "config",
    "yaml": "config",
    "json": "config",
    "properties": "config",
    "dockerfile": "config",
    "config": "config",
}

# Repositorios reservados exclusivamente para evaluación externa (nunca deben entrar al entrenamiento)
EXCLUDED_EVAL_REPOS = {"vampi", "nodegoat"}

CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def normalize_language(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    key = raw.strip().lower().lstrip(".")
    return EXT_TO_LANGUAGE.get(key)


def parse_cwe_ids(raw: object) -> list[str]:
    """Extrae identificadores CWE-NNN normalizados desde cadenas, listas o literales de Python."""
    if raw is None or (isinstance(raw, float) and pd.isna(raw)):
        return []
    text = str(raw).strip()
    if not text or text.lower() in {"nan", "none", "null"}:
        return []
    found: list[str] = []
    try:
        parsed = ast.literal_eval(text)
        if isinstance(parsed, (list, tuple, set)):
            for item in parsed:
                found.extend(m.upper() for m in CWE_RE.findall(str(item)))
    except (ValueError, SyntaxError):
        pass
    if not found:
        found = [m.upper() for m in CWE_RE.findall(text)]
    # Preservar orden sin duplicados
    return list(dict.fromkeys(found))


def map_cwes_to_owasp(cwes: Iterable[str]) -> tuple[list[str], str, str]:
    """Mapea una lista de CWEs a categorías evaluadas OWASP 2025 / API 2023."""
    labels: list[str] = []
    primary_cwe = "NONE"
    primary_desc = ""
    for cwe in cwes:
        if cwe in EXTENDED_CWE_TO_OWASP:
            mapped_labels, desc = EXTENDED_CWE_TO_OWASP[cwe]
            valid_labels = [lbl for lbl in mapped_labels if lbl in EVALUATED_LABELS]
            if valid_labels:
                if primary_cwe == "NONE":
                    primary_cwe = cwe
                    primary_desc = desc
                for lbl in valid_labels:
                    if lbl not in labels:
                        labels.append(lbl)
    return labels, primary_cwe, primary_desc


def _extract_repo_slug(url: str | None, fallback: str) -> str:
    if not url or not isinstance(url, str):
        return fallback
    parsed = urlparse(url)
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}".lower()
    return fallback


def _is_valid_code_snippet(code: str, min_chars: int = 40, max_chars: int = 8000, max_lines: int = 250) -> bool:
    if not code or not isinstance(code, str):
        return False
    stripped = code.strip()
    if len(stripped) < min_chars or len(stripped) > max_chars:
        return False
    if stripped.count("\n") + 1 > max_lines:
        return False
    return bool(canonical_code(stripped))


def load_cleanvul_csvs(
    csv_paths: list[Path],
    existing_hashes: set[str] | None = None,
    max_per_cwe: int = 120,
    include_patched_safe: bool = True,
    id_prefix: str = "REAL-CV",
) -> list[dict]:
    """Carga y normaliza pares vulnerable/parcheado desde CSVs de CleanVul (HuggingFace)."""
    seen_hashes = set(existing_hashes or set())
    cwe_counts: Counter[str] = Counter()
    records: list[dict] = []
    seq = 1

    frames = [pd.read_csv(p) for p in csv_paths if p.exists()]
    if not frames:
        return []
    df = pd.concat(frames, ignore_index=True)

    # Priorizar mayor vulnerability_score primero (score=4 antes que score=3)
    if "vulnerability_score" in df.columns:
        df = df.sort_values(by="vulnerability_score", ascending=False, kind="stable")

    for _, row in df.iterrows():
        if bool(row.get("is_test", False)):
            continue
        lang = normalize_language(row.get("extension"))
        if lang not in {"python", "java", "javascript", "typescript"}:
            continue

        cwes = parse_cwe_ids(row.get("cwe_id"))
        labels, primary_cwe, primary_desc = map_cwes_to_owasp(cwes)
        if not labels:
            continue
        if cwe_counts[primary_cwe] >= max_per_cwe:
            continue

        commit_url = str(row.get("commit_url") or "")
        repo_slug = _extract_repo_slug(commit_url, f"cleanvul_{seq}")
        if any(excl in repo_slug for excl in EXCLUDED_EVAL_REPOS):
            continue

        func_before = str(row.get("func_before") or "").strip()
        func_after = str(row.get("func_after") or "").strip()
        if not _is_valid_code_snippet(func_before):
            continue

        digest_before = code_hash(func_before)
        if digest_before in seen_hashes:
            continue

        family = f"cleanvul::{repo_slug}"
        cve = str(row.get("cve_id") or "").strip()
        if cve.lower() in {"nan", "none"}:
            cve = ""
        ref = commit_url or str(row.get("file_name") or "cleanvul")

        seen_hashes.add(digest_before)
        cwe_counts[primary_cwe] += 1
        records.append({
            "id": f"{id_prefix}-{seq:05d}",
            "project_origin": f"real::{repo_slug}",
            "template_family": family,
            "generator": f"cleanvul_{primary_cwe.lower().replace('-', '_')}",
            "split": "",
            "source": "CleanVul (yikun-li/CleanVul, commit real de parche de seguridad)",
            "source_reference": ref,
            "label_rationale": f"Commit real {cve or primary_cwe}: {primary_desc} (score={row.get('vulnerability_score', '')})",
            "language": lang,
            "file_type": "source",
            "is_vulnerable": 1,
            "vuln_type": primary_desc,
            "cwe_id": primary_cwe,
            "owasp_2025": ";".join(l for l in labels if l.startswith("A") and not l.startswith("API")),
            "owasp_api_2023": ";".join(l for l in labels if l.startswith("API")),
            "labels": ";".join(labels),
            "code_sha256": digest_before,
            "code": func_before,
        })
        seq += 1

        if include_patched_safe and _is_valid_code_snippet(func_after):
            digest_after = code_hash(func_after)
            if digest_after not in seen_hashes:
                seen_hashes.add(digest_after)
                records.append({
                    "id": f"{id_prefix}-{seq:05d}",
                    "project_origin": f"real::{repo_slug}",
                    "template_family": family,
                    "generator": "cleanvul_patched_safe",
                    "split": "",
                    "source": "CleanVul (yikun-li/CleanVul, versión parcheada de commit real)",
                    "source_reference": ref,
                    "label_rationale": f"Versión corregida del commit para {primary_cwe} ({primary_desc})",
                    "language": lang,
                    "file_type": "source",
                    "is_vulnerable": 0,
                    "vuln_type": f"Patched safe ({primary_cwe})",
                    "cwe_id": "NONE",
                    "owasp_2025": "",
                    "owasp_api_2023": "",
                    "labels": "",
                    "code_sha256": digest_after,
                    "code": func_after,
                })
                seq += 1

    return records


def load_generic_kaggle_csv(
    csv_path: Path,
    existing_hashes: set[str] | None = None,
    max_per_cwe: int = 200,
    id_prefix: str = "REAL-KG",
) -> list[dict]:
    """Carga un CSV externo de Kaggle (ej. Vulnerability Fix Dataset, CVEfixes, CrossVul) con autodetección de columnas."""
    seen_hashes = set(existing_hashes or set())
    cwe_counts: Counter[str] = Counter()
    records: list[dict] = []
    seq = 1

    df = pd.read_csv(csv_path)
    cols_lower = {c.lower().strip(): c for c in df.columns}

    def pick(*names: str) -> str | None:
        for n in names:
            if n in cols_lower:
                return cols_lower[n]
        return None

    col_code = pick("code", "vulnerable_code", "func_before", "func", "snippet", "source_code")
    col_fixed = pick("fixed_code", "func_after", "patched_code", "safe_code")
    col_cwe = pick("cwe_id", "cwe", "cwe_ids", "vulnerability_type", "vuln_type")
    col_lang = pick("language", "lang", "extension", "programming_language")
    col_vuln = pick("is_vulnerable", "vulnerable", "vul", "target", "label")
    col_proj = pick("project", "repo", "repository", "project_origin", "commit_url")

    if not col_code or not col_cwe:
        raise ValueError(
            f"El CSV {csv_path.name} debe incluir al menos una columna de código "
            f"(code/vulnerable_code/func_before) y una de CWE (cwe_id/cwe). Columnas encontradas: {list(df.columns)}"
        )

    stem = csv_path.stem.lower()
    for idx, row in df.iterrows():
        lang = normalize_language(str(row[col_lang])) if col_lang else "python"
        if lang not in {"python", "java", "javascript", "typescript", "config"}:
            continue

        cwes = parse_cwe_ids(row[col_cwe])
        labels, primary_cwe, primary_desc = map_cwes_to_owasp(cwes)

        raw_vuln = row[col_vuln] if col_vuln else 1
        is_vuln = 1 if str(raw_vuln).strip().lower() in {"1", "true", "yes", "vulnerable", "vuln"} else 0
        if is_vuln and not labels:
            continue
        if is_vuln and cwe_counts[primary_cwe] >= max_per_cwe:
            continue

        proj = str(row[col_proj]).strip().lower() if col_proj and pd.notna(row[col_proj]) else f"{stem}_{idx // 5}"
        if any(excl in proj for excl in EXCLUDED_EVAL_REPOS):
            continue
        family = f"kaggle::{stem}::{proj[:60]}"

        code = str(row[col_code] or "").strip()
        if _is_valid_code_snippet(code):
            digest = code_hash(code)
            if digest not in seen_hashes:
                seen_hashes.add(digest)
                if is_vuln:
                    cwe_counts[primary_cwe] += 1
                records.append({
                    "id": f"{id_prefix}-{seq:05d}",
                    "project_origin": f"kaggle::{stem}",
                    "template_family": family,
                    "generator": f"kaggle_{primary_cwe.lower().replace('-', '_')}" if is_vuln else "kaggle_safe",
                    "split": "",
                    "source": f"Dataset externo Kaggle ({csv_path.name})",
                    "source_reference": f"{csv_path.name}#row={idx + 2}",
                    "label_rationale": f"Registro externo {primary_cwe}: {primary_desc}" if is_vuln else "Registro seguro externo",
                    "language": lang,
                    "file_type": "config" if lang == "config" else "source",
                    "is_vulnerable": is_vuln,
                    "vuln_type": primary_desc if is_vuln else "Safe external sample",
                    "cwe_id": primary_cwe if is_vuln else "NONE",
                    "owasp_2025": ";".join(l for l in labels if l.startswith("A") and not l.startswith("API")) if is_vuln else "",
                    "owasp_api_2023": ";".join(l for l in labels if l.startswith("API")) if is_vuln else "",
                    "labels": ";".join(labels) if is_vuln else "",
                    "code_sha256": digest,
                    "code": code,
                })
                seq += 1

        if col_fixed and pd.notna(row[col_fixed]):
            fixed = str(row[col_fixed]).strip()
            if _is_valid_code_snippet(fixed):
                digest_f = code_hash(fixed)
                if digest_f not in seen_hashes:
                    seen_hashes.add(digest_f)
                    records.append({
                        "id": f"{id_prefix}-{seq:05d}",
                        "project_origin": f"kaggle::{stem}",
                        "template_family": family,
                        "generator": "kaggle_patched_safe",
                        "split": "",
                        "source": f"Dataset externo Kaggle ({csv_path.name}, versión corregida)",
                        "source_reference": f"{csv_path.name}#row={idx + 2}",
                        "label_rationale": f"Versión parcheada de {primary_cwe}" if primary_cwe != "NONE" else "Versión corregida externa",
                        "language": lang,
                        "file_type": "source",
                        "is_vulnerable": 0,
                        "vuln_type": f"Patched safe ({primary_cwe})" if primary_cwe != "NONE" else "Patched safe",
                        "cwe_id": "NONE",
                        "owasp_2025": "",
                        "owasp_api_2023": "",
                        "labels": "",
                        "code_sha256": digest_f,
                        "code": fixed,
                    })
                    seq += 1

    return records


CODE_FENCE_RE = re.compile(r"```[a-zA-Z0-9_+-]*\n(.*?)```", re.DOTALL)

# Reglas semánticas para inferir CWE desde descripciones textuales (ej. CyberNative DPO)
TEXT_TO_CWE_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"sql\s*inject|sqli", re.I), "CWE-89"),
    (re.compile(r"command\s*inject|os\s*command|shell\s*inject|subprocess|os\.system", re.I), "CWE-78"),
    (re.compile(r"cross-?site\s*script|\bxss\b", re.I), "CWE-79"),
    (re.compile(r"\beval\(|code\s*inject|arbitrary\s*code\s*execut|remote\s*code\s*execut|format\s*string|ldap\s*inject|xpath\s*inject|nosql\s*inject|injection\s*flaw", re.I), "CWE-94"),
    (re.compile(r"ssrf|server-?side\s*request\s*forgery", re.I), "CWE-918"),
    (re.compile(r"prototype\s*pollut|mass\s*assign", re.I), "CWE-1321"),
    (re.compile(r"\bidor\b|\bbola\b|insecure\s*direct\s*object", re.I), "CWE-639"),
    (re.compile(r"path\s*travers|directory\s*travers", re.I), "CWE-22"),
    (re.compile(r"\bcsrf\b|cross-?site\s*request\s*forgery", re.I), "CWE-352"),
    (re.compile(r"open\s*redirect|unvalidated\s*redirect", re.I), "CWE-601"),
    (re.compile(r"access\s*control|unauthorized|missing\s*authoriz|improper\s*authoriz", re.I), "CWE-862"),
    (re.compile(r"hard-?coded|static\s*final.*(password|secret|key)|credentials?\s*in\s*code|api\s*key", re.I), "CWE-798"),
    (re.compile(r"\bjwt\b|signature\s*verif", re.I), "CWE-347"),
    (re.compile(r"authenticat|session\s*fix|weak\s*password|brute\s*force", re.I), "CWE-287"),
    (re.compile(r"\bmd5\b|\bsha-?1\b|\bdes\b|\becb\b|weak\s*crypt|weak\s*hash|insecure\s*random|cleartext|tls|ssl|certificate", re.I), "CWE-327"),
    (re.compile(r"\bxxe\b|xml\s*external\s*entit", re.I), "CWE-611"),
    (re.compile(r"\bcors\b|cross-?origin", re.I), "CWE-942"),
    (re.compile(r"debug|system\.out\.println|sensitive\s*information.*debug", re.I), "CWE-215"),
    (re.compile(r"redos|regular\s*expression.*dos|catastrophic\s*backtrack", re.I), "CWE-1333"),
    (re.compile(r"resource\s*leak|denial\s*of\s*service|\bdos\b|memory\s*leak|unbounded|infinite\s*loop|exhaust", re.I), "CWE-400"),
    (re.compile(r"exception\s*handl|unhandled\s*(error|exception)|null\s*pointer|stack\s*trace|error\s*message", re.I), "CWE-755"),
]


def _extract_code_from_markdown(text: str) -> str:
    if not text:
        return ""
    blocks = CODE_FENCE_RE.findall(text)
    if blocks:
        return "\n\n".join(b.strip() for b in blocks if b.strip()).strip()
    return text.strip()


def infer_cwe_from_text(description: str) -> list[str]:
    if not description:
        return []
    explicit = parse_cwe_ids(description)
    if explicit:
        return explicit
    matched: list[str] = []
    for pattern, cwe in TEXT_TO_CWE_RULES:
        if pattern.search(description):
            if cwe not in matched:
                matched.append(cwe)
    return matched


def load_cybernative_dpo_json(
    json_path: Path,
    existing_hashes: set[str] | None = None,
    max_per_cwe_lang: int = 80,
    id_prefix: str = "REAL-DPO",
) -> list[dict]:
    """Carga pares seguro/vulnerable desde CyberNative/Code_Vulnerability_Security_DPO (JSONL)."""
    if not json_path.exists():
        return []

    seen_hashes = set(existing_hashes or set())
    counts: Counter[tuple[str, str]] = Counter()
    records: list[dict] = []
    seq = 1

    with json_path.open("r", encoding="utf-8") as f:
        for line_idx, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            lang = normalize_language(item.get("lang"))
            if lang not in {"python", "java", "javascript", "typescript"}:
                continue

            vuln_desc = str(item.get("vulnerability") or "").strip()
            cwes = infer_cwe_from_text(vuln_desc)
            labels, primary_cwe, primary_desc = map_cwes_to_owasp(cwes)
            if not labels:
                continue
            if counts[(primary_cwe, lang)] >= max_per_cwe_lang:
                continue

            vuln_code = _extract_code_from_markdown(str(item.get("rejected") or ""))
            safe_code = _extract_code_from_markdown(str(item.get("chosen") or ""))
            if not _is_valid_code_snippet(vuln_code):
                continue

            digest_v = code_hash(vuln_code)
            if digest_v in seen_hashes:
                continue

            family = f"dpo::{lang}::{primary_cwe.lower()}::{line_idx}"
            seen_hashes.add(digest_v)
            counts[(primary_cwe, lang)] += 1

            records.append({
                "id": f"{id_prefix}-{seq:05d}",
                "project_origin": f"dpo::{lang}",
                "template_family": family,
                "generator": f"dpo_{primary_cwe.lower().replace('-', '_')}",
                "split": "",
                "source": "CyberNative/Code_Vulnerability_Security_DPO (HuggingFace)",
                "source_reference": f"secure_programming_dpo.json#L{line_idx}",
                "label_rationale": f"{primary_cwe} ({primary_desc}): {vuln_desc[:140]}",
                "language": lang,
                "file_type": "source",
                "is_vulnerable": 1,
                "vuln_type": primary_desc,
                "cwe_id": primary_cwe,
                "owasp_2025": ";".join(l for l in labels if l.startswith("A") and not l.startswith("API")),
                "owasp_api_2023": ";".join(l for l in labels if l.startswith("API")),
                "labels": ";".join(labels),
                "code_sha256": digest_v,
                "code": vuln_code,
            })
            seq += 1

            if _is_valid_code_snippet(safe_code):
                digest_s = code_hash(safe_code)
                if digest_s not in seen_hashes:
                    seen_hashes.add(digest_s)
                    records.append({
                        "id": f"{id_prefix}-{seq:05d}",
                        "project_origin": f"dpo::{lang}",
                        "template_family": family,
                        "generator": "dpo_safe_pair",
                        "split": "",
                        "source": "CyberNative/Code_Vulnerability_Security_DPO (versión segura)",
                        "source_reference": f"secure_programming_dpo.json#L{line_idx}",
                        "label_rationale": f"Contraparte segura para {primary_cwe} ({primary_desc})",
                        "language": lang,
                        "file_type": "source",
                        "is_vulnerable": 0,
                        "vuln_type": f"Safe pair ({primary_cwe})",
                        "cwe_id": "NONE",
                        "owasp_2025": "",
                        "owasp_api_2023": "",
                        "labels": "",
                        "code_sha256": digest_s,
                        "code": safe_code,
                    })
                    seq += 1

    return records

