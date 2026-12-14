"""Reproduce localmente los códigos del modelo con commits y un diff real."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MINER = ROOT / "security/vulnminer"
MODEL = MINER / "models/vulnminer_model.pkl.gz"


def git(directory, *args):
    return subprocess.check_output(["git", "-C", str(directory), *args], text=True).strip()


def commit(directory, name, config):
    (directory / "application.yaml").write_text(config, encoding="utf-8")
    git(directory, "add", "application.yaml")
    git(directory, "commit", "-qm", name)
    return git(directory, "rev-parse", "HEAD")


def scan(directory, base, output, name, expected):
    head = git(directory, "rev-parse", "HEAD")
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(MINER / "src"), env.get("PYTHONPATH")]))
    args = [sys.executable, "-m", "vulnminer.cli", "scan", str(directory),
            "--git-diff", f"{base}..{head}", "--commit-id", head,
            "--ci", "--redact-source", "--format", "json", "--output", str(output / name)]
    if expected == 2:
        invalid_model = directory / "modelo-corrupto.pkl.gz"
        invalid_model.write_bytes(b"invalid gzip")
        args += ["--model", str(invalid_model)]
    executed = subprocess.run(args, env=env, capture_output=True, text=True, check=False)
    if executed.returncode != expected:
        raise RuntimeError(f"{name}: se esperaba {expected}, se recibió {executed.returncode}: "
                           f"{executed.stdout}{executed.stderr}")
    report = output / name / "analisis.json"
    if expected != 2:
        parsed = json.loads(report.read_text(encoding="utf-8"))
        assert parsed["commit_id"] == head and parsed["summary"]["files_analyzed"] == 1
        assert bool(parsed["findings"]) == (expected == 1)
        assert all(not f["technical_evidence"]["snippet"] for f in parsed["findings"])
        if expected == 1:
            assert any("A02:2025" in f["owasp_top10_2025"] and "API8:2023" in f["owasp_api_2023"]
                       for f in parsed["findings"])
    evidence = {"escenario": name, "base": base, "commit": head, "codigo": executed.returncode}
    if expected == 2:
        evidence["diagnostico"] = executed.stderr.strip()
    else:
        evidence["reporte"] = report.relative_to(output).as_posix()
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    output = parser.parse_args().output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    clean = 'app:\n  version: "1.0"\n'
    with tempfile.TemporaryDirectory(prefix="securechat-devsecops-") as tmp:
        repo = Path(tmp)
        git(repo, "init", "-q")
        git(repo, "config", "user.name", "SecureChat DevSecOps")
        git(repo, "config", "user.email", "devsecops@example.invalid")
        base = commit(repo, "Estado base", clean)
        commit(repo, "Configuración aprobada", clean.replace("1.0", "1.1"))
        results = [scan(repo, base, output, "E01-control-local", 0)]
        git(repo, "switch", "-qc", "feature/demo-control", base)
        commit(repo, "Marcador de configuración en un archivo inerte",
               clean + 'cors:\n  origins: ["*"]\n  debug: true\n')
        results.append(scan(repo, base, output, "E02-control-local", 1))
        results.append(scan(repo, base, output, "E08-control-local", 2))
        commit(repo, "Eliminar privilegio y actualizar versión de prueba", clean.replace("1.0", "1.2"))
        results.append(scan(repo, base, output, "E10-control-local", 0))
    manifest = {
        "alcance": "CLI y Git locales en un repositorio temporal. No se ejecutan contenedores de prueba.",
        "modelo_sha256": hashlib.sha256(MODEL.read_bytes()).hexdigest(),
        "resultados": results,
    }
    (output / "resultados.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    for item in results:
        print(f"{item['escenario']} -> {item['codigo']}")


if __name__ == "__main__":
    main()
