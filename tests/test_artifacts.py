"""Verified artifact reads and OpenAPI derivation from local artifacts."""

import hashlib
import os
from pathlib import Path

import pytest

from partex import artifacts
from partex.artifacts import MAX_ARTIFACT_READ_BYTES, read_verified_artifact
from partex.bundle import MAX_CONTENT_BYTES
from partex.engine import _derive_openapi_from_artifact
from partex.ids import evidence_id
from partex.models import ArtifactAsset, ArtifactEvidence
from partex.target import DEFAULT_MAX_ASSET_BYTES


def _artifact(tmp_path: Path, data: bytes) -> tuple[ArtifactEvidence, Path]:
    digest = hashlib.sha256(data).hexdigest()
    directory = tmp_path / 'run.db.artifacts'
    directory.mkdir(exist_ok=True)
    path = directory / digest
    path.write_bytes(data)
    item = ArtifactEvidence(
        id='',
        source='capture:test',
        artifact=ArtifactAsset(
            url='https://app.test/a.js',
            status_code=200,
            headers=[],
            content_type='application/javascript',
            sha256=digest,
            size_bytes=len(data),
        ),
        file_path=str(path),
    )
    return item.model_copy(update={'id': evidence_id(item)}), path


def test_read_limit_matches_the_download_cap() -> None:
    assert MAX_ARTIFACT_READ_BYTES == DEFAULT_MAX_ASSET_BYTES


def test_valid_artifact_is_read(tmp_path: Path) -> None:
    item, _ = _artifact(tmp_path, b'const a = 1;')
    assert read_verified_artifact(item) == (b'const a = 1;', None)


@pytest.mark.skipif(not os.path.exists('/dev/zero'), reason='needs /dev/zero')
def test_symlink_to_a_device_is_refused_without_reading(tmp_path: Path) -> None:
    item, path = _artifact(tmp_path, b'x')
    path.unlink()
    path.symlink_to('/dev/zero')
    data, error = read_verified_artifact(item)
    assert data is None and error == 'artifact file_path is not a regular file'


def test_oversized_file_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    item, _ = _artifact(tmp_path, b'0123456789')
    monkeypatch.setattr(artifacts, 'MAX_ARTIFACT_READ_BYTES', 4)
    data, error = read_verified_artifact(item)
    assert data is None and error is not None and 'read limit' in error


_OPENAPI = b'openapi: 3.1.0\ninfo: {title: Demo, version: "1"}\npaths: {}\n'


def test_openapi_derivation_requires_verified_artifact(tmp_path: Path) -> None:
    item, path = _artifact(tmp_path, _OPENAPI)
    assert _derive_openapi_from_artifact(item) is not None

    forged = tmp_path / path.name
    forged.write_bytes(_OPENAPI)
    assert _derive_openapi_from_artifact(item.model_copy(update={'file_path': str(forged)})) is None

    path.write_bytes(_OPENAPI.replace(b'Demo', b'Test'))
    assert _derive_openapi_from_artifact(item) is None

    path.unlink()
    path.mkdir()
    assert _derive_openapi_from_artifact(item) is None


def test_openapi_derivation_rejects_oversized_artifact_even_with_small_declared_size(tmp_path: Path) -> None:
    data = _OPENAPI.ljust(MAX_CONTENT_BYTES + 1, b' ')
    item, _ = _artifact(tmp_path, data)
    assert _derive_openapi_from_artifact(item) is None

    metadata = item.artifact.model_copy(update={'size_bytes': len(_OPENAPI)})
    assert _derive_openapi_from_artifact(item.model_copy(update={'artifact': metadata})) is None
