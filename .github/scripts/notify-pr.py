"""Notifica eventos de revisión verificados mediante la API de GitHub."""

import io
import json
import os
import runpy
import zipfile
from pathlib import Path

from slack_notifications import send


def event_references(notify, repo, run):
    listing = notify["github_json"](f"/repos/{repo}/actions/runs/{run['id']}/artifacts")
    name = f"pr-event-{run['run_attempt']}"
    artifact = next((a for a in listing["artifacts"]
                     if a["name"] == name and not a["expired"]), None)
    if artifact is None:
        return None
    data = notify["github"](f"/repos/{repo}/actions/artifacts/{artifact['id']}/zip", limit=8192)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entry = archive.getinfo("pr-event.json")
        if entry.file_size > 1024:
            raise ValueError("Evento de PR demasiado grande")
        return json.loads(archive.read(entry))


def message_for(notify, repo, run, references):
    number = references["pr"]
    if type(number) is not int or number < 1:
        raise ValueError("Número de PR inválido")
    route = f"/repos/{repo}/pulls/{number}"
    pr = notify["github_json"](route)
    head_repo = pr["head"].get("repo")
    if (pr["base"]["ref"] not in {"dev", "test", "main"}
            or pr["head"]["sha"] != run["head_sha"]
            or pr["head"]["ref"] != run["head_branch"]
            or not head_repo
            or head_repo["id"] != run["head_repository"]["id"]):
        return None

    pending = [f"@{user['login']}" for user in pr["requested_reviewers"]]
    pending.extend(f"equipo {team['slug']}" for team in pr["requested_teams"])
    lines = [
        f"{repo} · {pr['head']['ref']} → {pr['base']['ref']}",
        "Revisión solicitada a " + ", ".join(pending) if pending else
        "GitHub no muestra revisores pendientes asignados.",
        f"https://github.com/{repo}/pull/{number}",
    ]
    review_id = references["review"]
    if run["event"] == "pull_request":
        if review_id is not None or pr["state"] != "open":
            return None
        status = "en borrador" if pr["draft"] else "listo para revisión"
        lines.insert(0, f"DevSecOps · PR #{number} {status}")
        lines.insert(1, f"Autor: @{pr['user']['login']} · {pr['title'][:180]}")
        return "\n".join(lines), [user["login"] for user in pr["requested_reviewers"]]

    if run["event"] != "pull_request_review" or type(review_id) is not int or review_id < 1:
        return None
    review = notify["github_json"](f"{route}/reviews/{review_id}")
    if (review["state"] != "APPROVED" or review["commit_id"] != pr["head"]["sha"]
            or review["user"]["id"] != run["actor"]["id"]):
        return None
    lines.insert(0, f"DevSecOps · aprobación registrada en PR #{number}")
    lines.insert(1, f"Aprobó @{review['user']['login']}")
    lines.insert(-1, "Consulta el PR para ver los checks y requisitos de merge.")
    return "\n".join(lines), [pr["user"]["login"]]


def main():
    notify = runpy.run_path("scripts/notify-devsecops.py")
    run = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))["workflow_run"]
    repo = os.environ["GITHUB_REPOSITORY"]
    references = event_references(notify, repo, run)
    message = message_for(notify, repo, run, references) if references else None
    if message is None:
        print("Evento sin aviso aplicable o desactualizado.")
        return
    send(*message)
    print("Slack confirmó el envío.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as error:
        raise SystemExit(f"No se completó el aviso ({type(error).__name__}).") from None
