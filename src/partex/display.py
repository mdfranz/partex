"""Pure display helpers shared by the ``/status`` and ``/targets`` rollups."""

from collections.abc import Sequence
from urllib.parse import urlsplit

from .export import SEVERITY_RANK
from .models import ArtifactEvidence, Finding, Severity

_SEVERITIES: tuple[Severity, ...] = tuple(sorted(SEVERITY_RANK, key=lambda s: -SEVERITY_RANK[s]))


def truncate(text: str, limit: int) -> str:
    """Cut *text* to at most *limit* characters, marking a cut with an ellipsis."""
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + '…'


def severity_summary(findings: Sequence[Finding]) -> str:
    """Count *findings* by severity, most severe first, e.g. ``1 high, 2 low``."""
    counts: dict[Severity, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return ', '.join(f'{counts[sev]} {sev}' for sev in _SEVERITIES if sev in counts)


def is_js_artifact(artifact: ArtifactEvidence) -> bool:
    """Whether *artifact* is JavaScript, by URL path suffix or content type. A malformed URL has no path."""
    try:
        path = urlsplit(artifact.artifact.url).path.lower()
    except ValueError:
        path = ''
    content_type = (artifact.artifact.content_type or '').lower()
    return path.endswith(('.js', '.mjs')) or 'javascript' in content_type
