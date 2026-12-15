"""Menciones de Slack asociadas a cuentas de GitHub verificadas por el workflow."""

import html
import json
import os
import re
import urllib.request


def payload(message, recipients=(), user_ids=None):
    if user_ids is None:
        user_ids = json.loads(os.environ.get("SLACK_USER_IDS") or "{}")
    if not isinstance(user_ids, dict):
        raise ValueError("SLACK_USER_IDS debe ser un objeto JSON")
    mapping = {
        login.casefold(): member
        for login, member in user_ids.items()
        if isinstance(member, str) and re.fullmatch(r"[UW][A-Z0-9]{8,24}", member)
    }
    mentions = dict.fromkeys(mapping[login.casefold()] for login in recipients if login.casefold() in mapping)
    data = {"text": message, "mrkdwn": False, "unfurl_links": False, "unfurl_media": False}
    if mentions:
        # Los títulos y ramas proceden del PR. Solo las menciones validadas se
        # emiten como marcado, en un bloque separado del contenido de GitHub.
        lines = []
        for line in message.splitlines():
            prefix, host, path = line.partition("https://github.com/")
            if host and re.fullmatch(r"[A-Za-z0-9._/-]+", path):
                lines.append(f"{html.escape(prefix, quote=False)}<{host}{path}>")
            else:
                lines.append(html.escape(line, quote=False))
        data["blocks"] = [
            {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines), "verbatim": True}},
            {"type": "section", "text": {
                "type": "mrkdwn",
                "text": "Atención: " + " ".join(f"<@{member}>" for member in mentions),
                "verbatim": True,
            }},
        ]
    return data


def send(message, recipients=()):
    webhook = os.environ.get("SLACK_WEBHOOK_URL", "")
    if not re.fullmatch(r"https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9_-]+", webhook):
        raise ValueError("Webhook de Slack ausente o inválido")
    request = urllib.request.Request(
        webhook,
        data=json.dumps(payload(message, recipients)).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        if response.read(16).strip() != b"ok":
            raise ValueError("Slack no confirmó el envío")
