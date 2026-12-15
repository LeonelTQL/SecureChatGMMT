"""Adaptador de ejecución aislada. El algoritmo app.detector corresponde a Diana."""
import json
import os
import re
import sys
from pathlib import Path


def sample_path(directory: Path, filename: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}", filename):
        raise ValueError("Nombre de muestra inválido")
    root = directory.resolve(strict=True)
    candidate = root / filename
    resolved = candidate.resolve(strict=True)
    if candidate.is_symlink() or resolved.parent != root or not resolved.is_file():
        raise ValueError("La muestra debe ser un archivo de su directorio privado")
    return resolved


def main():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (45, 45))
        resource.setrlimit(resource.RLIMIT_AS, (3 * 1024 ** 3, 3 * 1024 ** 3))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except ImportError:
        raise SystemExit("Se requieren límites Linux")
    from app.detector import analyze
    if len(sys.argv) != 2:
        raise SystemExit("Se requiere un nombre de muestra")
    path = sample_path(Path(os.environ["DETECTOR_SAMPLE_DIRECTORY"]), sys.argv[1])
    print(json.dumps(analyze(path), allow_nan=False))


if __name__ == "__main__":
    main()
