"""La interfaz del worker solo debe aceptar muestras del directorio asignado."""

import pytest

from app.detector_worker import sample_path


def test_worker_accepts_a_sample_and_rejects_external_paths(tmp_path):
    directory = tmp_path / "quarantine"
    directory.mkdir()
    sample = directory / "sample.png"
    sample.touch()
    assert sample_path(directory, sample.name) == sample.resolve()
    for invalid in ("../outside.png", "/outside.png", r"nested\sample.png", ".."):
        with pytest.raises(ValueError):
            sample_path(directory, invalid)


def test_worker_rejects_symlinks_and_directories(tmp_path):
    (tmp_path / "subdirectory").mkdir()
    path = tmp_path / "sample"
    path.touch()
    link = tmp_path / "alias"
    try:
        link.symlink_to(path)
    except OSError:
        pytest.skip("El sistema no permite crear enlaces simbólicos")
    for invalid in (link, tmp_path / "subdirectory"):
        with pytest.raises(ValueError):
            sample_path(tmp_path, invalid.name)
