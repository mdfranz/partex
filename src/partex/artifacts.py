"""Verified reads of local files referenced by artifact evidence."""

import hashlib
from pathlib import Path

from .models import ArtifactEvidence


def read_verified_artifact(item: ArtifactEvidence) -> tuple[bytes | None, str | None]:
    """Return the artifact's bytes or a diagnostic explaining why it could not be read.

    ``file_path`` is excluded from evidence identity. Require the declared SHA-256 as the filename,
    directly under an ``*.artifacts`` directory or in its ``run_*`` subdirectory, and verify the bytes
    against that digest before returning them.
    """
    if item.file_path is None:
        return None, 'artifact has no local file_path'
    path = Path(item.file_path)
    digest = item.artifact.sha256
    in_artifacts = path.parent.name.endswith('.artifacts') or (
        path.parent.parent.name.endswith('.artifacts') and path.parent.name.startswith('run_')
    )
    if path.name != digest or not in_artifacts:
        return None, 'artifact file_path is not a partex artifact file'
    try:
        data = path.read_bytes()
    except OSError as exc:
        return None, f'cannot read artifact file: {exc}'
    if hashlib.sha256(data).hexdigest() != digest:
        return None, 'artifact file does not match its recorded sha256'
    return data, None
