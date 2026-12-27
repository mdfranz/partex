"""Hermetic tests for web_search credential egress matching across encodings and retired values (#413)."""

import json
from typing import Any
from urllib.parse import quote, quote_plus

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic_ai import ModelProfile, ToolFailed, WebSearchTool
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart
from pydantic_ai.models import ModelRequestParameters
from pydantic_ai.models.function import FunctionModel
from pydantic_ai.settings import ModelSettings
from pydantic_ai.usage import RequestUsage

from partex.agent_adapter import WebSearcher, build_search_agent
from partex.agent_adapter.search import QueryRefused, validate_search_query
from partex.credentials import DEFAULT_OTP_NAME, CredentialStore
from partex.models import REDACTED
from partex.models_config import SearchModelConfig


class _UnreachableSearchModel(FunctionModel):
    """Hermetic search model double that records calls so tests can assert nothing left the machine."""

    def __init__(self) -> None:
        super().__init__(
            lambda messages, info: ModelResponse(parts=[TextPart('ok')]),
            model_name='fake-search',
            profile=ModelProfile(supported_native_tools=frozenset({WebSearchTool})),
        )
        self.calls: list[list[ModelMessage]] = []

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        self.calls.append(list(messages))
        return ModelResponse(parts=[TextPart('ok')], usage=RequestUsage(input_tokens=5, output_tokens=2))


def _mixed_case_percent(value: str) -> str:
    upper = quote(value, safe='')
    chars = list(upper)
    for idx, ch in enumerate(chars):
        if ch == '%' and idx + 2 < len(chars) and (idx // 3) % 2 == 1:
            chars[idx + 1] = chars[idx + 1].lower()
            chars[idx + 2] = chars[idx + 2].lower()
    return ''.join(chars)


def test_validate_search_query_refuses_active_retired_and_otp_credentials_across_encodings() -> None:
    active_val = 'act1ve secret/key "alpha"\\1 café'
    retired_val = 'ret1red token/path "beta"\\2'
    multiline_val = 'multi  space\nsecret'
    otp_val = '604918'

    store = CredentialStore({'PARTEX_CRED_ACTIVE': active_val})
    store.set('PARTEX_CRED_OLD', retired_val)
    store.clear('PARTEX_CRED_OLD')
    store.set('PARTEX_CRED_MULTI', multiline_val)
    store.set(DEFAULT_OTP_NAME, otp_val, ephemeral=True)
    assert store.retire_ephemeral([DEFAULT_OTP_NAME]) == (DEFAULT_OTP_NAME,)

    encoded_cases = [
        # Active credential in raw, upper/lower/mixed percent, +-for-space, and JSON-escaped forms
        active_val,
        quote(active_val, safe=''),
        quote(active_val, safe='').lower(),
        _mixed_case_percent(active_val),
        quote_plus(active_val),
        active_val.replace(' ', '+').replace('/', '%2f'),
        json.dumps(active_val)[1:-1],
        json.dumps(active_val, ensure_ascii=False)[1:-1],
        # Retired credential in raw, mixed percent, +-for-space, and JSON-escaped forms
        retired_val,
        _mixed_case_percent(retired_val),
        quote_plus(retired_val),
        json.dumps(retired_val)[1:-1],
        # Multiline / multi-space credential must not slip past whitespace normalization
        multiline_val,
        json.dumps(multiline_val)[1:-1],
        quote_plus(multiline_val),
        # Auto-retired single-use /cred otp credential in raw and percent-encoded forms
        otp_val,
        _mixed_case_percent(otp_val),
    ]

    for encoded in encoded_cases:
        query = f'nginx auth error {encoded} advisory'
        # Covered when using CredentialStore.secrets()
        with pytest.raises(QueryRefused) as exc_store:
            validate_search_query(query, secrets=store.secrets())
        assert exc_store.value.reason == 'secret'
        assert encoded not in str(exc_store.value)

    # Also covered when a caller passes raw env values (or a one-shot generator) without CredentialStore.secrets().
    for raw_only_form in (
        active_val,
        _mixed_case_percent(active_val),
        quote_plus(active_val),
        json.dumps(active_val)[1:-1],
        multiline_val,
    ):
        with pytest.raises(QueryRefused) as exc_raw:
            validate_search_query(
                f'lookup {raw_only_form}',
                secrets=(s for s in (active_val, multiline_val)),
            )
        assert exc_raw.value.reason == 'secret'


async def test_web_searcher_refuses_encoded_and_retired_otp_secrets_without_leaking_to_audit_or_spans(
    in_memory_span_exporter: InMemorySpanExporter,
) -> None:
    secret_val = 's3cr3t phrase/with "quote"'
    otp_val = '318492'
    store = CredentialStore({'PARTEX_CRED_PW': secret_val})
    store.set(DEFAULT_OTP_NAME, otp_val, ephemeral=True)
    store.retire_ephemeral([DEFAULT_OTP_NAME])

    fake_model = _UnreachableSearchModel()
    agent = build_search_agent(fake_model, provider='openai')
    cfg = SearchModelConfig(
        spec='openai:gpt-5.5',
        provider='openai',
        model_name='gpt-5.5',
        auth_mode='api_key',
        model=fake_model,
    )
    searcher = WebSearcher(config=cfg, agent=agent)
    audits: list[tuple[str, dict[str, Any], dict[str, Any]]] = []

    async def record_audit(tool: str, args: dict[str, Any], result: dict[str, Any]) -> None:
        audits.append((tool, args, result))

    variants = [
        f'error {_mixed_case_percent(secret_val)} details',
        f'error {quote_plus(secret_val)} details',
        f'error {json.dumps(secret_val)[1:-1]} details',
        f'mfa code {otp_val} rejected',
    ]
    for candidate in variants:
        with pytest.raises(ToolFailed, match='registered engagement secret'):
            await searcher.search(candidate, secrets=store.secrets(), audit=record_audit)

    assert fake_model.calls == []
    assert searcher.calls_used == 0
    assert len(audits) == len(variants)
    for tool, args, result in audits:
        assert tool == 'web_search'
        assert args['query'] == REDACTED
        assert result == {'refused': 'secret'}

    spans = [sp for sp in in_memory_span_exporter.get_finished_spans() if sp.name == 'partex.web_search']
    assert len(spans) == len(variants)
    for sp in spans:
        attrs = dict(sp.attributes or {})
        assert attrs.get('refused') == 'secret'
        assert 'search_query' not in attrs
        dumped = sp.to_json()
        assert 's3cr3t' not in dumped and otp_val not in dumped


async def test_web_searcher_isolates_parent_gen_ai_baggage_without_conflicts(
    in_memory_span_exporter: InMemorySpanExporter,
) -> None:
    """#507: nested partex_search_agent keeps run_id and parent linkage without baggage_conflict.gen_ai.*."""
    import logfire
    from opentelemetry import baggage as otel_baggage

    class _FlakySearchModel(FunctionModel):
        def __init__(self) -> None:
            super().__init__(
                lambda messages, info: ModelResponse(parts=[TextPart('ok')]),
                model_name='fake-search',
                profile=ModelProfile(supported_native_tools=frozenset({WebSearchTool})),
            )
            self.fail = False

        async def request(
            self,
            messages: list[ModelMessage],
            model_settings: ModelSettings | None,
            model_request_parameters: ModelRequestParameters,
        ) -> ModelResponse:
            if self.fail:
                raise RuntimeError('search boom')
            return ModelResponse(
                parts=[TextPart('factual answer')], usage=RequestUsage(input_tokens=4, output_tokens=2)
            )

    fake_model = _FlakySearchModel()
    agent = build_search_agent(fake_model, provider='openai')
    cfg = SearchModelConfig(
        spec='openai:gpt-5.5',
        provider='openai',
        model_name='gpt-5.5',
        auth_mode='api_key',
        model=fake_model,
    )
    searcher = WebSearcher(config=cfg, agent=agent)

    async def noop_audit(tool: str, args: dict[str, Any], result: dict[str, Any]) -> None:
        return None

    parent_baggage = {
        'run_id': 'run_baggage_507',
        'gen_ai.agent.name': 'partex_tester_agent',
        'gen_ai.agent.call.id': 'parent_call_id',
        'gen_ai.conversation.id': 'parent_conv_id',
    }
    with logfire.set_baggage(**parent_baggage):
        await searcher.search('nginx stable release', secrets=(), audit=noop_audit)
        assert dict(otel_baggage.get_all()) == parent_baggage

        fake_model.fail = True
        with pytest.raises(RuntimeError, match='search boom'):
            await searcher.search('nginx changelog', secrets=(), audit=noop_audit)
        assert dict(otel_baggage.get_all()) == parent_baggage

    finished = in_memory_span_exporter.get_finished_spans()
    web_span = next(sp for sp in finished if sp.name == 'partex.web_search')
    web_ctx = web_span.get_span_context()
    assert web_ctx is not None
    search_span = next(
        sp
        for sp in finished
        if sp.name == 'invoke_agent partex_search_agent'
        and sp.parent is not None
        and sp.parent.span_id == web_ctx.span_id
    )
    attrs = dict(search_span.attributes or {})
    assert attrs.get('run_id') == 'run_baggage_507'
    assert not [key for key in attrs if key.startswith('baggage_conflict.')]


async def test_web_searcher_restores_parent_gen_ai_baggage_on_cancellation() -> None:
    """#507: cancelling WebSearcher.search mid-flight restores parent gen_ai.* and run_id baggage."""
    import anyio
    import logfire
    from opentelemetry import baggage as otel_baggage

    entered = anyio.Event()
    inside_snapshot: dict[str, object] = {}
    restored_in_task: dict[str, object] = {}

    class _BlockingSearchModel(FunctionModel):
        def __init__(self) -> None:
            super().__init__(
                lambda messages, info: ModelResponse(parts=[TextPart('ok')]),
                model_name='fake-search',
                profile=ModelProfile(supported_native_tools=frozenset({WebSearchTool})),
            )

        async def request(
            self,
            messages: list[ModelMessage],
            model_settings: ModelSettings | None,
            model_request_parameters: ModelRequestParameters,
        ) -> ModelResponse:
            inside_snapshot.update(otel_baggage.get_all())
            entered.set()
            await anyio.sleep_forever()
            raise AssertionError('unreachable')

    fake_model = _BlockingSearchModel()
    cfg = SearchModelConfig(
        spec='openai:gpt-5.5',
        provider='openai',
        model_name='gpt-5.5',
        auth_mode='api_key',
        model=fake_model,
    )
    searcher = WebSearcher(config=cfg, agent=build_search_agent(fake_model, provider='openai'))

    async def noop_audit(tool: str, args: dict[str, Any], result: dict[str, Any]) -> None:
        return None

    parent_baggage = {
        'run_id': 'run_search_cancel_507',
        'gen_ai.agent.name': 'partex_tester_agent',
        'gen_ai.agent.call.id': 'parent_call_id',
        'gen_ai.conversation.id': 'parent_conv_id',
    }

    async def _worker() -> None:
        try:
            await searcher.search('nginx release', secrets=(), audit=noop_audit)
        finally:
            restored_in_task.update(otel_baggage.get_all())

    with logfire.set_baggage(**parent_baggage):
        async with anyio.create_task_group() as tg:
            tg.start_soon(_worker)
            await entered.wait()
            tg.cancel_scope.cancel()
        assert dict(otel_baggage.get_all()) == parent_baggage

    assert inside_snapshot['run_id'] == 'run_search_cancel_507'
    assert inside_snapshot['gen_ai.agent.name'] == 'partex_search_agent'
    assert inside_snapshot['gen_ai.agent.call.id'] != 'parent_call_id'
    assert inside_snapshot['gen_ai.conversation.id'] != 'parent_conv_id'
    assert restored_in_task == parent_baggage
