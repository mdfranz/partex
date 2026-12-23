"""Verified reads of local files referenced by artifact evidence."""

import hashlib
import stat
from pathlib import Path

from .models import ArtifactEvidence

MAX_ARTIFACT_READ_BYTES = 20 * 1024 * 1024
"""Largest artifact file read back: ``target.DEFAULT_MAX_ASSET_BYTES``, the cap ``download_asset`` writes under."""


def read_verified_artifact(
    item: ArtifactEvidence, *, max_bytes: int = MAX_ARTIFACT_READ_BYTES
) -> tuple[bytes | None, str | None]:
    """Return the artifact's bytes or a diagnostic explaining why it could not be read.

    ``file_path`` is excluded from evidence identity. Require the declared SHA-256 as the filename,
    directly under an ``*.artifacts`` directory or in its ``run_*`` subdirectory, and verify the bytes
    against that digest before returning them. Require a regular file within ``max_bytes``,
    capped at :data:`MAX_ARTIFACT_READ_BYTES`, and enforce the limit before reading and before
    hashing. A negative limit raises ValueError.
    """
    if max_bytes < 0:
        raise ValueError('max_bytes must be non-negative')
    limit = min(max_bytes, MAX_ARTIFACT_READ_BYTES)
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
        info = path.stat()  # a missing file raises here and reports 'cannot read'
        if not stat.S_ISREG(info.st_mode):
            return None, 'artifact file_path is not a regular file'
        if info.st_size > limit:
            return None, f'artifact file is over the {limit} byte read limit'
        with path.open('rb') as handle:
            data = handle.read(limit + 1)  # bounded even if the file grows after stat
    except OSError as exc:
        return None, f'cannot read artifact file: {exc}'
    if len(data) > limit:
        return None, f'artifact file is over the {limit} byte read limit'
    if hashlib.sha256(data).hexdigest() != digest:
        return None, 'artifact file does not match its recorded sha256'
    return data, None
