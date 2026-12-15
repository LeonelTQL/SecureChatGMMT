"""Envía por Slack un resumen del análisis de un PR ya bloqueado."""

import io
import json
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path


LIMIT = 2 * 1024 * 1024
CATEGORY = re.compile(r"^(A(?:0[1-9]|10):2025|API(?:[1-9]|10):2023)\b")
SEVERITIES = {"Crítica", "Alta", "Media", "Baja"}


def github(path, limit=LIMIT):
    repo = os.environ["GITHUB_REPOSITORY"]
    endpoints = (
        r"/actions/(?:runs/[0-9]+/artifacts|artifacts/[0-9]+/zip)"
        r"|/pulls/[0-9]+(?:/reviews/[0-9]+)?"
        r"|/commits/[a-f0-9]{40}/pulls\?per_page=100"
    )
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or not re.fullmatch(
        rf"/repos/{re.escape(repo)}(?:{endpoints})", path
    ):
        raise ValueError("Endpoint de GitHub fuera del alcance del notificador")
    request = urllib.request.Request(
        "https://api.github.com" + path,
        headers={"Accept": "application/vnd.github+json"},
    )
    # La URL firmada del artefacto no necesita la cabecera Authorization.
    request.add_unredirected_header("Authorization", "Bearer " + os.environ["GH_TOKEN"])
    with urllib.request.urlopen(request, timeout=20) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Respuesta GitHub demasiado grande")
    return data


def github_json(path):
    return json.loads(github(path))


def run_report(repo, run):
    listing = github_json(f"/repos/{repo}/actions/runs/{run['id']}/artifacts")
    name = f"security-report-{run['run_attempt']}"
    artifact = next((a for a in listing["artifacts"]
                     if a["name"] == name and not a["expired"]), None)
    if artifact is None:
        return None
    data = github(f"/repos/{repo}/actions/artifacts/{int(artifact['id'])}/zip")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        member = archive.getinfo("analisis.json")
        if member.file_size > LIMIT:
            raise ValueError("Reporte demasiado grande")
        return json.loads(archive.read(member))


def pull_request(repo, run):
    candidates = run.get("pull_requests") or github_json(
        f"/repos/{repo}/commits/{run['head_sha']}/pulls?per_page=100"
    )
    matches = []
    for item in candidates:
        pr = github_json(f"/repos/{repo}/pulls/{int(item['number'])}")
        if (pr["head"]["sha"] == run["head_sha"]
                and pr["head"]["ref"] == run["head_branch"]
                and pr["base"]["ref"] in {"dev", "test", "main"}):
            matches.append(pr)
    if len(matches) != 1:
        raise ValueError("No se pudo identificar un PR único para la ejecución")
    return matches[0]


def summary(repo, run, pr, findings, *, blocked=True):
    categories = set()
    severities = set()
    services = set()
    for finding in findings:
        service = finding["service"]
        if re.fullmatch(r"[A-Za-z0-9._-]{1,64}", service):
            services.add(service)
        severity = finding["estimated_severity"]
        if severity in SEVERITIES:
            severities.add(severity)
        for label in finding["owasp_top10_2025"] + finding["owasp_api_2023"]:
            match = CATEGORY.match(label)
            if match:
                categories.add(match[1])
    return "\n".join([
        f"DevSecOps · PR #{pr['number']} " + ("bloqueado" if blocked else "con hallazgos para revisión"),
        f"Repositorio: {repo}",
        f"Autor: @{pr['user']['login']}",
        f"Commit: {run['head_sha']}",
        f"Ramas: {pr['head']['ref'][:120]} → {pr['base']['ref']}",
        f"Servicios: {', '.join(sorted(services))[:400] or 'Consultar reporte'}",
        f"Hallazgos {'bloqueantes' if blocked else 'para revisión'}: {len(findings)}",
        f"OWASP: {', '.join(sorted(categories)) or 'Consultar reporte'}",
        f"Severidad: {', '.join(sorted(severities)) or 'Consultar reporte'}",
        "Mitigación: descarga el reporte del análisis y revisa la recomendación de cada hallazgo.",
        f"https://github.com/{repo}/actions/runs/{run['id']}",
    ])


def send_message(message):
    webhook = os.environ.get("SLACK_WEBHOOK_URL", "")
    if not re.fullmatch(r"https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9_-]+", webhook):
        raise ValueError("Webhook de Slack ausente o inválido")
    body = json.dumps({"text": message, "mrkdwn": False, "unfurl_links": False, "unfurl_media": False})
    request = urllib.request.Request(
        webhook,
        data=body.encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        if response.read(16).strip() != b"ok":
            raise ValueError("Slack no confirmó el envío")


def main():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    run = event["workflow_run"]
    repo = os.environ["GITHUB_REPOSITORY"]
    report = run_report(repo, run)
    if not report or report["overall_result"] != "FAILED" or not report["findings"]:
        print("La ejecución no contiene hallazgos notificables.")
        return
    if report["commit_id"] != run["head_sha"]:
        raise ValueError("El reporte pertenece a otro commit")
    pr = pull_request(repo, run)
    send_message(summary(repo, run, pr, report["findings"]))
    print("Slack confirmó el envío.")


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as error:
        print(f"Error de comunicación HTTP ({error.code}).", file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as error:
        print(f"No se completó la notificación ({type(error).__name__}).", file=sys.stderr)
        sys.exit(1)
