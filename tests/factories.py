"""Pure, explicit factory helpers shared across hermetic tests.

No ``autouse`` fixtures, no network access, no environment mutations.
"""

import json
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, TypeIs
from urllib.parse import urlparse

from pydantic_ai.messages import (
    ModelMessage,
    ModelResponse,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models.function import AgentInfo, DeltaToolCall, DeltaToolCalls, FunctionModel

from partex.ids import evidence_id, finding_id
from partex.models import (
    Engagement,
    Evidence,
    Finding,
    HttpEvidence,
    HttpExchange,
    HttpRequest,
    HttpResponse,
    Severity,
)

type HeaderArg = Mapping[str, str] | Sequence[tuple[str, str]] | None
type ToolCallSpec = tuple[str, dict[str, Any]]
type StepSpec = ToolCallSpec | Sequence[ToolCallSpec]


def _header_pairs(headers: HeaderArg) -> list[tuple[str, str]]:
    if isinstance(headers, Mapping):
        return list(headers.items())
    return list(headers or ())


def _is_tool_call_spec(step: StepSpec) -> TypeIs[ToolCallSpec]:
    return isinstance(step, tuple) and len(step) == 2 and isinstance(step[0], str)


def make_http_evidence(
    method: str = 'GET',
    url: str = 'https://example.test/',
    *,
    headers: HeaderArg = None,
    status_code: int = 200,
    response_headers: HeaderArg = None,
    body: str | None = '<html><body>OK</body></html>',
    source: str = 'test',
    secret_fields: Sequence[str] | None = None,
) -> HttpEvidence:
    """Build an ``HttpEvidence`` record with a computed deterministic ID."""
    item = HttpEvidence(
        id='',
        source=source,
        http=HttpExchange(
            request=HttpRequest(method=method, url=url, headers=_header_pairs(headers)),
            response=HttpResponse(
                status_code=status_code,
                headers=_header_pairs(response_headers),
                body=body,
            ),
        ),
        secret_fields=list(secret_fields or ()),
    )
    return item.model_copy(update={'id': evidence_id(item)})


def make_finding(
    check_id: str,
    severity: Severity,
    title: str,
    evidence: Sequence[Evidence] | None = None,
    *,
    evidence_ids: Sequence[str] | None = None,
    check_version: str = '1.0.0',
    subject: str | None = None,
    description: str | None = None,
    remediation: str | None = None,
    status: str = 'reported',
    verification_id: str | None = None,
) -> Finding:
    """Build a ``Finding`` record with a computed deterministic ID."""
    ev_ids = list(evidence_ids) if evidence_ids is not None else [item.id for item in evidence or ()]
    resolved_subject = subject if subject is not None else f'test:{title}'
    return Finding.model_validate(
        {
            'id': finding_id(check_id, resolved_subject, title, ev_ids),
            'check_id': check_id,
            'check_version': check_version,
            'severity': severity,
            'subject': resolved_subject,
            'title': title,
            'description': description if description is not None else f'Detail for {title}',
            'evidence_ids': ev_ids,
            'remediation': remediation if remediation is not None else f'Fix {title}',
            'status': status,
            'verification_id': verification_id,
        }
    )


def make_engagement(
    *,
    name: str = 'fixture-app',
    base_url: str | None = None,
    port: int | None = None,
    hosts: Sequence[str] | None = None,
    path_prefixes: Sequence[str] | None = ('/',),
    exclusions: Sequence[str] | None = ('/admin/shutdown',),
    max_rps: float = 64,
    max_requests: int = 100,
    scope: Mapping[str, Any] | None = None,
    credentials: Mapping[str, str] | None = None,
    suggested_checks: Sequence[str] | None = None,
    tls: Mapping[str, Any] | None = None,
    http: Mapping[str, Any] | None = None,
    attestation: str = 'local fixture app on loopback',
    operator: str = 'test',
    **overrides: Any,
) -> Engagement:
    """Build a validated ``Engagement`` with loopback-friendly defaults.

    *scope* merges into the default scope mapping rather than replacing it; pass
    explicit ``path_prefixes=None`` / ``exclusions=None`` or use *overrides* to
    replace individual keys or the whole ``scope`` mapping.
    """
    resolved_url = (
        base_url if base_url is not None else f'http://127.0.0.1:{port}/' if port is not None else 'http://127.0.0.1/'
    )
    parsed_host = urlparse(resolved_url).hostname
    resolved_hosts = list(hosts) if hosts is not None else [parsed_host or '127.0.0.1']

    scope_data: dict[str, Any] = {'hosts': resolved_hosts}
    if path_prefixes is not None:
        scope_data['path_prefixes'] = list(path_prefixes)
    if exclusions is not None:
        scope_data['exclusions'] = list(exclusions)
    if port is not None:
        scope_data['ports'] = [port]
    scope_data['max_rps'] = max_rps
    scope_data['max_requests'] = max_requests
    if scope:
        scope_data.update(scope)

    payload: dict[str, Any] = {
        'schema_version': 1,
        'target': {'name': name, 'base_url': resolved_url},
        'scope': scope_data,
        'authorization': {'attestation': attestation, 'operator': operator},
    }
    if credentials is not None:
        payload['credentials'] = dict(credentials)
    if suggested_checks is not None:
        payload['suggested_checks'] = list(suggested_checks)
    if tls is not None:
        payload['tls'] = dict(tls)
    if http is not None:
        payload['http'] = dict(http)
    payload.update(overrides)
    return Engagement.model_validate(payload)


def write_engagement(
    tmp_path: Path,
    engagement: Engagement | None = None,
    *,
    dir_name: str = 'engagement',
    **kwargs: Any,
) -> Path:
    """Write ``engagement.json`` under ``tmp_path / dir_name`` and return that directory."""
    if engagement is not None:
        if kwargs:
            names = ', '.join(sorted(kwargs))
            raise TypeError(f'write_engagement() cannot combine engagement= with keyword overrides: {names}')
        resolved = engagement
    else:
        resolved = make_engagement(**kwargs)
    directory = tmp_path / dir_name
    directory.mkdir(parents=True, exist_ok=True)
    (directory / 'engagement.json').write_text(
        json.dumps(resolved.model_dump(mode='json', exclude_unset=True)),
        encoding='utf-8',
    )
    return directory


def make_streaming_model(
    respond: Callable[[list[ModelMessage], AgentInfo], ModelResponse],
) -> FunctionModel:
    """Wrap *respond* in a ``FunctionModel`` that also streams its text and tool-call parts."""

    async def stream(messages: list[ModelMessage], info: AgentInfo) -> AsyncIterator[str | DeltaToolCalls]:
        deltas: DeltaToolCalls = {}
        for part in respond(messages, info).parts:
            if isinstance(part, TextPart):
                yield part.content
            elif isinstance(part, ToolCallPart):
                deltas[len(deltas)] = DeltaToolCall(
                    name=part.tool_name,
                    json_args=part.args_as_json_str(),
                    tool_call_id=part.tool_call_id,
                )
        if deltas:
            yield deltas

    return FunctionModel(respond, stream_function=stream)


def make_scripted_model(
    steps: Sequence[StepSpec],
    *,
    final_text: str = 'done',
    stream: bool = True,
) -> FunctionModel:
    """Return a ``FunctionModel`` emitting each tool-call step in order, then *final_text*.

    Each element of *steps* may be a single ``(tool_name, args)`` pair or a sequence of pairs
    emitted together in one model turn. The active step is derived from ``ToolReturnPart``
    count in message history so retried tool calls repeat their step and reusing the model
    in a fresh run starts from the beginning.
    """
    normalized_steps: list[list[ToolCallSpec]] = [[step] if _is_tool_call_spec(step) else list(step) for step in steps]

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        del info
        completed_calls = sum(isinstance(part, ToolReturnPart) for message in messages for part in message.parts)
        offset = 0
        for step_index, calls in enumerate(normalized_steps):
            if completed_calls < offset + len(calls):
                return ModelResponse(
                    parts=[
                        ToolCallPart(
                            tool_name=name,
                            args=args,
                            tool_call_id=f'call_{step_index}_{call_index}',
                        )
                        for call_index, (name, args) in enumerate(calls)
                    ]
                )
            offset += len(calls)
        return ModelResponse(parts=[TextPart(final_text)])

    return make_streaming_model(respond) if stream else FunctionModel(respond)
