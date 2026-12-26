"""Harness 1.0 ``PlanMode``, tool markers, TTY-only ``AskUser``, and ``plan_approval`` auditing (#441).

Inside Pax sessions (``partex agent``), Pax's built-in ``SessionPlanMode`` owns ``PlanModeGuard``,
``/plan``, ``Shift+Tab``, and the footer indicator. Attaching a Harness ``PlanModeGuard`` statically
on the agent would mark plan mode as externally managed and disable ``/plan`` / ``Shift+Tab``.
Instead, :class:`PlanModePlugin` supplies the ``partex``-specific pieces that Pax natively detects
and composes with:

- always-bound :class:`PartexPlanModeGuard` (NOT a subclass of Harness ``PlanModeGuard``), which
  denies marked tools while Plan Mode is bound, fails closed if ``--plan`` startup activation fails,
  and hides ``ask_user_question`` outside Plan Mode. After a mid-turn ``/plan on`` / ``Shift+Tab``
  (Pax ``SessionPlanMode.pending_on``: ``PlanMode`` is not bound until the next prompt) it follows Pax
  and holds each marked tool for a person's approval for the rest of that turn (#473);
- append-only :class:`PartexPlanModeGuidance` (active whenever any guard is active, naming only the
  planning and ``exit_plan_mode`` tools actually bound, and the pending mid-turn state; #474);
- ``Planning(enable_subtasks=True)`` + ``PlanPanels`` when ``--plan`` starts active;
- TTY-only ``AskUser`` and an auditing ``ApprovalHandler`` routing ``exit_plan_mode`` through
  :func:`auditing_plan_approver` (omitted on non-TTY / headless consoles so Pax's
  ``DenyUnansweredInSession`` fails closed without hanging).
"""

import inspect
from collections.abc import AsyncIterable, AsyncIterator, Awaitable, Callable, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from anyio import to_thread
from pydantic_ai import AgentStreamEvent, RunContext
from pydantic_ai.capabilities import AbstractCapability, CapabilityOrdering
from pydantic_ai.exceptions import ApprovalRequired, SkipToolExecution
from pydantic_ai.messages import InstructionPart, ToolCallPart
from pydantic_ai.tools import ToolDefinition, ToolDenied
from pydantic_ai_harness._capability_tree import capabilities_of_type
from pydantic_ai_harness._plan_mode_markers import DENIED_IN_PLAN_MODE_METADATA_KEY
from pydantic_ai_harness.ask_user import TOOL_NAME as ASK_USER_TOOL_NAME
from pydantic_ai_harness.ask_user import AskUser
from pydantic_ai_harness.permissions import Permissions, approved_by
from pydantic_ai_harness.plan_mode import (
    PlanApprovalDecision,
    PlanApprovalRequest,
    PlanApprover,
    PlanMode,
    plan_mode_guards,
)
from pydantic_ai_harness.planning import (
    InMemoryPlanStore,
    PlanCreatedEvent,
    PlanDeletedEvent,
    Planning,
    PlanStore,
    PlanUpdatedEvent,
    SqlitePlanStore,
)
from pydantic_ai_pax.builtin_plugins.ask_user_menu import (
    TerminalAnswerer,
    render_question,
    terminal_approver,
    terminal_plan_approver,
)
from pydantic_ai_pax.builtin_plugins.planning import PLAN_DATABASE, PlanPanels, _create_private, clear_plan
from pydantic_ai_pax.commands import Commands
from pydantic_ai_pax.plugins import (
    CommandEnd,
    ConversationChanged,
    ConversationDeleted,
    NoSettings,
    Plugin,
    PluginHost,
    SessionStart,
    TurnStart,
)
from pydantic_ai_pax.runtime.permissions import approval_handler
from rich.console import RenderableType

from ..engine import LiveSession
from ..models import scrub_secrets
from ..storage import RunStore
from .tools import session_secrets

PLAN_MODE_PLUGIN_ID = 'partex_plan_mode'
PLAN_MODE_PLUGIN_FACTORY = 'partex.agent_adapter.plan_mode:PlanModePlugin'

PLAN_APPROVAL_SUMMARY_CHARS = 2_000
PLAN_APPROVAL_FEEDBACK_CHARS = 2_000

PLAN_MODE_DENIED_TOOLS: dict[str, str] = {
    'http_request': 'target HTTP requests',
    'http_request_batch': 'target HTTP requests',
    'download_asset': 'target HTTP requests',
    'run_check': 'security check executions',
    'save_report': 'report writes',
    'web_search': 'external web searches',
    # Once #448 lands, add: 'record_coverage': 'coverage ledger writes',
}
"""Tool names denied in Plan Mode via ``DENIED_IN_PLAN_MODE_METADATA_KEY`` (strictly zero-egress default)."""

PLAN_MODE_ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        'list_runs',
        'list_findings',
        'get_finding',
        'list_evidence',
        'list_coverage',
        'lookup_evidence',
        'list_research',
        'lookup_research',
        'list_reports',
        'read_report',
        'list_surface',
        'discover_js_assets',
    }
)
"""Tester tool names intentionally permitted during Plan Mode (offline read/analysis only)."""

_PLAN_MODE_INSTRUCTIONS_PREFIX = (
    'Partex plan mode is active (strictly zero-egress: inspect and plan only). '
    'Target-reaching, check, report-write, and external web-search tools '
    '(http_request, http_request_batch, download_asset, run_check, save_report, web_search) '
    'are disabled in code until the operator approves the plan or turns plan mode off (/plan off). '
    'Inspect baseline findings, coverage gaps, captured evidence and /artifacts '
    '(read tools, discover_js_assets, list_surface, and Monty run_code remain available). '
    'When scope or testing-track choices materially affect the plan and ask_user_question is available, '
    'ask concise clarifying questions before finalizing. '
    'ask_user_question is only for clarifying questions: an answer never approves the plan or exits plan mode, '
    'and disabled tools stay disabled afterwards. '
)
_PLAN_MODE_INSTRUCTIONS_SUFFIX = (
    'Do not attempt to bypass disabled tools or assume plan approval pre-approves state-changing writes '
    '(WriteGate still approves every non-safe or credentialed request individually).'
)

_PLAN_MODE_PLAN_COST = (
    'noting target surfaces, relevant skill playbooks, and estimated HTTP request and write-budget cost per wave. '
)
_PLAN_MODE_SUBTASK_TOOLS = 'write_plan, read_plan, update_task_status, add_subtask, set_dependency, get_available_tasks'
_PLAN_MODE_BASIC_TOOLS = 'write_plan, read_plan, update_task_status, update_task_statuses'
_PLAN_MODE_EXIT = (
    'Only exit_plan_mode(summary=...) asks the operator to approve the plan. '
    'When ready, call exit_plan_mode(summary=...) for operator approval or typed revision feedback.'
)
_PLAN_MODE_NO_EXIT = (
    'exit_plan_mode is not available, so present the plan as text and wait: '
    'only the operator can end plan mode (/plan off).'
)


def _plan_mode_instructions(*, planning_tools: str | None, exit_tool: bool) -> str:
    """Plan Mode guidance naming only the planning and ``exit_plan_mode`` tools actually bound (#474)."""
    if planning_tools is None:
        plan = 'Write a prioritized wave plan as text ' + _PLAN_MODE_PLAN_COST
    else:
        plan = f'Write a prioritized wave plan with your planning tools ({planning_tools}) ' + _PLAN_MODE_PLAN_COST
    return (
        _PLAN_MODE_INSTRUCTIONS_PREFIX
        + plan
        + _PLAN_MODE_INSTRUCTIONS_SUFFIX
        + ' '
        + (_PLAN_MODE_EXIT if exit_tool else _PLAN_MODE_NO_EXIT)
    )


PARTEX_PLAN_MODE_INSTRUCTIONS = _plan_mode_instructions(planning_tools=_PLAN_MODE_SUBTASK_TOOLS, exit_tool=True)
PARTEX_PLAN_MODE_INSTRUCTIONS_BASIC = _plan_mode_instructions(planning_tools=_PLAN_MODE_BASIC_TOOLS, exit_tool=True)
PARTEX_PLAN_MODE_INSTRUCTIONS_NO_PLANNING = _plan_mode_instructions(planning_tools=None, exit_tool=True)
"""Guidance for a ``PlanMode`` bound without ``Planning``: names no planning tools (#474)."""

PARTEX_PLAN_MODE_PENDING_INSTRUCTIONS = (
    'Partex plan mode was switched on during this turn. Full plan mode, with planning tools and exit_plan_mode, '
    "starts on the operator's next prompt. For the rest of this turn, target-reaching, check, report-write, and "
    'external web-search tools (http_request, http_request_batch, download_asset, run_check, save_report, web_search) '
    'ask the operator before each call; do not retry a call the operator denied. '
    'Stop testing: summarize what you have found, write your proposed plan as text, and end the turn. '
    'ask_user_question is only for clarifying questions: an answer never approves the plan or exits plan mode.'
)
"""Guidance while Pax ``SessionPlanMode.pending_on`` (Plan Mode on mid-turn, ``PlanMode`` not yet bound; #473)."""

PENDING_APPROVAL_REASON = 'Plan mode was switched on during this turn: approve this call before it runs.'
"""Reason shown in the operator's approval picker for a marked tool held while Plan Mode is pending."""

UNATTENDED_PLAN_DENIAL = 'Plan mode cannot be approved in a non-interactive or headless session; stay in plan mode.'


def plan_mode_bound[DepsT](ctx: RunContext[DepsT]) -> bool:
    """Whether a Harness ``PlanMode`` guard (and so ``exit_plan_mode``) is bound for this run."""
    return bool(plan_mode_guards(list(ctx.capabilities.values())))


def pending_approval() -> ApprovalRequired:
    """Hold a marked tool for a person's approval, as Pax's ``read-only`` mode does mid-turn (#473).

    The metadata is the Harness plain person-only approval shape, so Pax's ``approval_handler`` asks the
    operator (with no approve-for-session choice) and records the answer as the person's; without a
    handler (non-TTY / headless) Pax's ``DenyUnansweredInSession`` denies the call.
    """
    return ApprovalRequired(metadata={'permissions': {'person_only': True}, 'reason': PENDING_APPROVAL_REASON})


def tool_plan_mode_metadata(tool_name: str) -> dict[str, str] | None:
    """Return Harness plan-mode denial metadata for *tool_name*, or ``None`` if allowed in Plan Mode."""
    phrase = PLAN_MODE_DENIED_TOOLS.get(tool_name)
    if phrase is None:
        return None
    return {DENIED_IN_PLAN_MODE_METADATA_KEY: phrase}


def _bound_scrub(text: str, secrets: Sequence[str], limit: int) -> str:
    scrubbed = scrub_secrets(text, secrets)
    if len(scrubbed) > limit:
        return scrubbed[:limit] + '…'
    return scrubbed


def auditing_plan_approver(
    approver: PlanApprover,
    *,
    store: RunStore,
    run_id: str,
    secrets_provider: Callable[[], Sequence[str]] = lambda: (),
    on_approved: Callable[[], None] | None = None,
) -> PlanApprover:
    """Wrap *approver* to record a secret-scrubbed ``plan_approval`` audit row in ``tool_calls``."""

    async def approve(request: PlanApprovalRequest) -> PlanApprovalDecision:
        decision = await approver(request)
        if decision.approved and on_approved is not None:
            on_approved()
        # Read live secrets at approval time so credentials added via /cred set mid-session are scrubbed too.
        secrets = secrets_provider()
        args = {'summary': _bound_scrub(request.summary, secrets, PLAN_APPROVAL_SUMMARY_CHARS)}
        scrubbed_feedback = (
            _bound_scrub(decision.feedback, secrets, PLAN_APPROVAL_FEEDBACK_CHARS)
            if decision.feedback is not None
            else None
        )
        result: dict[str, Any] = {
            'decision': 'approved' if decision.approved else 'revise',
            'feedback_provided': bool(decision.feedback),
            **({'feedback': scrubbed_feedback} if scrubbed_feedback is not None else {}),
        }
        await store.record_tool_call(run_id, 'plan_approval', args, result)
        return decision

    return approve


def headless_plan_approver(
    *,
    store: RunStore | None = None,
    run_id: str | None = None,
    secrets_provider: Callable[[], Sequence[str]] = lambda: (),
) -> PlanApprover:
    """Fail-closed approver for non-TTY / headless runs: stays in Plan Mode without hanging."""

    async def approve(request: PlanApprovalRequest) -> PlanApprovalDecision:
        decision = PlanApprovalDecision(approved=False, feedback=UNATTENDED_PLAN_DENIAL)
        if store is not None and run_id is not None:
            secrets = secrets_provider()
            await store.record_tool_call(
                run_id,
                'plan_approval',
                {'summary': _bound_scrub(request.summary, secrets, PLAN_APPROVAL_SUMMARY_CHARS)},
                {
                    'decision': 'revise',
                    'feedback_provided': True,
                    'feedback': _bound_scrub(UNATTENDED_PLAN_DENIAL, secrets, PLAN_APPROVAL_FEEDBACK_CHARS),
                    'unattended': True,
                },
            )
        return decision

    return approve


@dataclass(kw_only=True)
class PartexPlanModeGuard[DepsT](AbstractCapability[DepsT]):
    """Always-bound ``partex`` guard enforcing Plan Mode, including mid-turn toggles.

    Intentionally does NOT subclass Harness ``PlanModeGuard``, so Pax's ``has_plan_mode_guard`` stays
    ``False`` and ``SessionPlanMode`` keeps owning ``/plan``, ``Shift+Tab``, and the footer indicator.
    While Plan Mode is bound it denies marked tools. After a mid-turn ``/plan on`` (*host_active* is on
    but no Harness ``PlanMode`` is bound until the next prompt) it holds each marked tool for a person's
    approval instead, matching Pax's mid-turn ``read-only`` mode (#473). Also fails closed when ``--plan``
    startup activation fails, and hides ``ask_user_question`` outside Plan Mode so default
    non-Plan-Mode TTY tool surfaces stay unchanged.
    """

    is_active: Callable[[RunContext[DepsT]], bool]
    fail_closed_reason: Callable[[], str | None] = lambda: None
    host_active: Callable[[], bool] = lambda: False
    on_active_observed: Callable[[], None] | None = None
    gate_ask_user: bool = True
    id: str | None = 'partex_plan_mode_guard'

    @classmethod
    def get_serialization_name(cls) -> str | None:
        return None

    def get_ordering(self) -> CapabilityOrdering:
        """Run outside ``Permissions`` so plan-mode denials fire before permission prompts."""
        return CapabilityOrdering(wraps=[Permissions])

    def active_for(self, ctx: RunContext[DepsT]) -> bool:
        return self.fail_closed_reason() is not None or self.is_active(ctx)

    def pending_for(self, ctx: RunContext[DepsT]) -> bool:
        """Pax's ``pending_on``: Plan Mode was switched on mid-turn and ``PlanMode`` is not bound yet."""
        return self.fail_closed_reason() is None and self.host_active() and not plan_mode_bound(ctx)

    async def prepare_tools(self, ctx: RunContext[DepsT], tool_defs: list[ToolDefinition]) -> list[ToolDefinition]:
        if self.gate_ask_user and not self.active_for(ctx):
            return [tool_def for tool_def in tool_defs if tool_def.name != ASK_USER_TOOL_NAME]
        return tool_defs

    async def before_tool_execute(
        self,
        ctx: RunContext[DepsT],
        *,
        call: ToolCallPart,
        tool_def: ToolDefinition,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        del call
        reason = self.fail_closed_reason()
        active = self.is_active(ctx)
        if active and self.on_active_observed is not None:
            self.on_active_observed()
        if self.gate_ask_user and tool_def.name == ASK_USER_TOOL_NAME and not (reason is not None or active):
            raise SkipToolExecution(ToolDenied('ask_user_question is only available while plan mode is active.'))
        denied = (tool_def.metadata or {}).get(DENIED_IN_PLAN_MODE_METADATA_KEY)
        if isinstance(denied, str):
            if reason is not None:
                raise SkipToolExecution(ToolDenied(f'{reason}: {denied} are disabled (fail closed).'))
            if active and self.pending_for(ctx):
                if ctx.tool_call_approved and approved_by(ctx.tool_call_metadata) == 'person':
                    return args
                raise pending_approval()
            if active:
                has_active_harness = any(g.is_active(ctx) for g in plan_mode_guards(list(ctx.capabilities.values())))
                if has_active_harness:
                    message = (
                        f'Plan mode is active: {denied} are disabled until the user approves the plan. '
                        'Explore with read-only tools, update the plan, and call `exit_plan_mode` when ready.'
                    )
                else:
                    message = (
                        f'Plan mode is active: {denied} are disabled until the operator turns plan mode off (/plan off). '
                        'Explore with read-only tools and present the plan as text.'
                    )
                raise SkipToolExecution(ToolDenied(message))
        return args


@dataclass
class PartexPlanModeGuidance[DepsT](AbstractCapability[DepsT]):
    """Append-only ``partex`` Plan Mode guidance emitted only while a guard is active.

    Uses ``InstructionPart(..., dynamic=True, name='partex_plan_mode', on_change='append')`` so toggling
    Plan Mode on or off never invalidates the static instruction cache prefix. Names only the tools bound
    for the run: subtask tools only with ``Planning(enable_subtasks=True)``, no planning tools without
    ``Planning``, and ``exit_plan_mode`` only with a Harness ``PlanMode`` (#474). While Plan Mode is pending
    mid-turn it emits :data:`PARTEX_PLAN_MODE_PENDING_INSTRUCTIONS` instead (#473). Skips emitting when an
    active Harness guard already carries these instructions.
    """

    id: str | None = 'partex_plan_mode_guidance'

    @classmethod
    def get_serialization_name(cls) -> str | None:
        return None

    def get_instructions(self) -> Callable[[RunContext[DepsT]], InstructionPart]:
        def _instructions(ctx: RunContext[DepsT]) -> InstructionPart:
            caps = list(ctx.capabilities.values())
            active_harness = [guard for guard in plan_mode_guards(caps) if guard.is_active(ctx)]
            active_partex = [
                guard for guard in capabilities_of_type(caps, PartexPlanModeGuard) if guard.active_for(ctx)
            ]
            already_provided = any(
                guard.instructions
                in (
                    PARTEX_PLAN_MODE_INSTRUCTIONS,
                    PARTEX_PLAN_MODE_INSTRUCTIONS_BASIC,
                    PARTEX_PLAN_MODE_INSTRUCTIONS_NO_PLANNING,
                )
                for guard in active_harness
            )
            if (active_harness or active_partex) and not already_provided:
                if not active_harness and any(guard.pending_for(ctx) for guard in active_partex):
                    text = PARTEX_PLAN_MODE_PENDING_INSTRUCTIONS
                else:
                    plannings = capabilities_of_type(caps, Planning)
                    if any(planning.enable_subtasks for planning in plannings):
                        tools: str | None = _PLAN_MODE_SUBTASK_TOOLS
                    else:
                        tools = _PLAN_MODE_BASIC_TOOLS if plannings else None
                    text = _plan_mode_instructions(planning_tools=tools, exit_tool=bool(active_harness))
            else:
                text = ''
            return InstructionPart(text, dynamic=True, name='partex_plan_mode', on_change='append')

        return _instructions


def partex_plan_mode[DepsT](
    *,
    active: bool | Callable[[RunContext[DepsT]], bool] = True,
    store: PlanStore | None = None,
    on_approve: Callable[[RunContext[DepsT]], None | Awaitable[None]] | None = None,
) -> PlanMode[DepsT]:
    """Standalone Harness ``PlanMode`` configured with ``partex`` instructions and subtask planning."""
    planning = Planning[DepsT](store=store, enable_subtasks=True)
    return PlanMode[DepsT](
        active,
        planning=planning,
        instructions=PARTEX_PLAN_MODE_INSTRUCTIONS,
        on_approve=on_approve,
    )


@dataclass(slots=True)
class PlanModeControl:
    """Session state bridged between the agent's always-bound guard and :class:`PlanModePlugin`."""

    session: LiveSession
    store: RunStore
    start_active: bool = False
    plan_db_path: Path | None = None
    host_plan_active: Callable[[], bool] = lambda: False
    activation_confirmed: bool = field(init=False)
    activation_error: str | None = None
    seen_active: bool = False
    guard_on_agent: bool = False

    def __post_init__(self) -> None:
        self.activation_confirmed = not self.start_active

    def is_active(self) -> bool:
        return bool(self.host_plan_active())

    def fail_closed_reason(self) -> str | None:
        if self.start_active and not self.activation_confirmed:
            if self.activation_error:
                return f'Plan mode failed to activate ({self.activation_error})'
            return 'Plan mode startup has not completed activation'
        return None

    def mark_active_observed(self) -> None:
        self.seen_active = True

    def mark_approved(self) -> None:
        self.seen_active = False


def build_agent_plan_mode_guard(control: PlanModeControl) -> PartexPlanModeGuard[Any]:
    """Always-bound agent-level guard backed directly by *control* (cannot be unloaded on plugin failure)."""
    control.guard_on_agent = True
    return PartexPlanModeGuard[Any](
        is_active=lambda ctx: (
            control.is_active() or any(g.is_active(ctx) for g in plan_mode_guards(list(ctx.capabilities.values())))
        ),
        fail_closed_reason=control.fail_closed_reason,
        host_active=control.is_active,
        on_active_observed=control.mark_active_observed,
        gate_ask_user=True,
    )


current_plan_mode: ContextVar[PlanModeControl | None] = ContextVar('partex_plan_mode_control', default=None)
"""Set by ``run_agent`` before Pax starts; :class:`PlanModePlugin` reads it when loaded."""


@dataclass
class _PlanTaskAudit(AbstractCapability[Any]):
    """Keep an operator-facing task history independent of the temporary plan store."""

    control: PlanModeControl

    async def wrap_run_event_stream(
        self, ctx: RunContext[Any], *, stream: AsyncIterable[AgentStreamEvent]
    ) -> AsyncIterator[AgentStreamEvent]:
        async for event in stream:
            if isinstance(event, (PlanCreatedEvent, PlanUpdatedEvent, PlanDeletedEvent)):
                await self._record_task(event)
            yield event

    async def _record_task(self, event: PlanCreatedEvent | PlanUpdatedEvent | PlanDeletedEvent) -> None:
        session = self.control.session
        item = event.item
        secrets = session_secrets(session)
        match event:
            case PlanCreatedEvent():
                action = 'created'
            case PlanUpdatedEvent():
                action = 'updated'
            case PlanDeletedEvent():
                action = 'removed'
        result = {'action': action, 'status': item.status.value}
        if isinstance(event, PlanUpdatedEvent) and event.previous_item is not None:
            result['previous_status'] = event.previous_item.status.value
        await self.control.store.record_tool_call(
            session.run_id,
            'plan_task',
            {
                'task_id': _bound_scrub(item.id, secrets, 120),
                'content': _bound_scrub(item.content, secrets, 2_000),
            },
            result,
        )


class PlanModePlugin(Plugin[NoSettings, Any]):
    """Compose ``partex`` Plan Mode guard, guidance, ``--plan`` startup, TTY ``AskUser``, and auditing with Pax.

    Does NOT register a Harness ``PlanModeGuard`` so Pax's ``SessionPlanMode`` keeps owning ``/plan``,
    ``Shift+Tab``, and the footer indicator. On startup and ``/new`` with ``--plan``, invokes Pax's
    registered ``/plan on`` command via ``host._commands()`` (internal ``pydantic-ai-pax 1.0.0`` API,
    asserted by ``tests/test_agent_plan_mode.py``). If activation fails, :class:`PartexPlanModeGuard`
    fails closed until activation succeeds or the operator runs ``/plan off``.
    """

    def __init__(self, host: PluginHost[Any], settings: NoSettings) -> None:
        super().__init__(host, settings)
        self._control = current_plan_mode.get()
        self._database: Path | None = None
        self._panels: PlanPanels[Any] | None = None
        self._planning: Planning[Any] | None = None
        if self._control is None:
            return
        self._control.host_plan_active = self._host_plan_active
        self._database = (
            self._control.plan_db_path
            if self._control.plan_db_path is not None
            else (None if host.settings_database is None else host.settings_database.with_name(PLAN_DATABASE))
        )
        if self._control.start_active:
            self._panels = PlanPanels[Any](
                fallback_conversation=lambda: self.host.conversation.conversation_id,
                database=self._database,
            )
            self._planning = Planning[Any](store_resolver=self._store, enable_subtasks=True)

    def _host_plan_active(self) -> bool:
        plan_mode = self.host.status.plan_mode
        return bool(plan_mode()) if callable(plan_mode) else bool(plan_mode)

    def _fail_closed_reason(self) -> str | None:
        return self._control.fail_closed_reason() if self._control is not None else None

    def _mark_active_observed(self) -> None:
        if self._control is not None:
            self._control.mark_active_observed()

    def _mark_approved(self) -> None:
        if self._control is not None:
            self._control.mark_approved()

    def _store(self, ctx: RunContext[Any]) -> PlanStore:
        conversation_id = self.host.conversation.conversation_id
        if self._database is None or ctx.conversation_id != conversation_id:
            return InMemoryPlanStore()
        store = SqlitePlanStore(str(self._database), session=conversation_id)
        if self._panels is not None:
            self._panels.track(ctx.run_id, store)
        return store

    async def _activate_plan_mode(self, *, announce: bool, raise_on_error: bool = False) -> None:
        assert self._control is not None
        self._control.activation_confirmed = False
        self._control.activation_error = None
        try:
            if self._database is not None:
                await to_thread.run_sync(_create_private, self._database)
            # Relies on Pax 1.0.0 PluginHost._commands() exposing the built-in `/plan` command;
            # asserted directly in tests/test_agent_plan_mode.py.
            commands = self.host._commands()
            plan_command = commands.get('plan') if isinstance(commands, Commands) else None
            if plan_command is None:
                raise RuntimeError('Pax /plan command is unavailable; cannot activate --plan mode')
            result = plan_command.handler(['on'])
            if inspect.isawaitable(result):
                await result
            if not self._host_plan_active():
                raise RuntimeError('Pax /plan on did not activate plan mode')
        except Exception as exc:
            self._control.activation_confirmed = False
            self._control.activation_error = str(exc) or type(exc).__name__
            self.host.console.print(
                f'plan mode warning: failed to activate --plan ({self._control.activation_error}); '
                'target-reaching tools remain blocked (fail closed).',
                style='yellow',
                markup=False,
            )
            if raise_on_error:
                raise
            return
        self._control.activation_confirmed = True
        self._control.seen_active = True
        if announce:
            self.host.console.print(
                '[dim]plan mode: active (read-only planning until you approve the plan or run /plan off)[/]'
            )

    async def _record_skipped(self, trigger: str) -> None:
        if self._control is None:
            return
        await self._control.store.record_tool_call(
            self._control.session.run_id,
            'plan_approval',
            {'trigger': trigger},
            {'decision': 'skipped', 'feedback_provided': False},
        )

    async def _sync_plan_state(self, *, trigger: str) -> None:
        if self._control is None:
            return
        if self._host_plan_active():
            self._control.seen_active = True
        elif self._control.seen_active:
            self._control.seen_active = False
            await self._record_skipped(trigger)

    def get_capabilities(self) -> Sequence[Any]:
        if self._control is None:
            return ()
        # Manual /plan activation binds Pax's own Planning capability on a later turn.
        capabilities: list[Any] = [PartexPlanModeGuidance[Any](), _PlanTaskAudit(self._control)]
        if not self._control.guard_on_agent:
            capabilities.insert(
                0,
                PartexPlanModeGuard[Any](
                    is_active=lambda ctx: (
                        self._host_plan_active()
                        or any(g.is_active(ctx) for g in plan_mode_guards(list(ctx.capabilities.values())))
                    ),
                    fail_closed_reason=self._fail_closed_reason,
                    host_active=self._host_plan_active,
                    on_active_observed=self._mark_active_observed,
                    gate_ask_user=True,
                ),
            )
        if self._planning is not None and self._panels is not None:
            capabilities.extend((self._planning, self._panels))
        # Only bind AskUser and the plan/permission approval handler on interactive TTYs.
        # Non-TTY / headless runs omit both so Pax's DenyUnansweredInSession fails closed without hanging.
        # PartexPlanModeGuard hides ask_user_question outside Plan Mode.
        if self.host.console.is_terminal:
            answerer = TerminalAnswerer(
                full_screen=self.host.full_screen,
                console=self.host.console,
                composer=self.host.ask_in_composer,
            )
            session = self._control.session
            plan_approver = auditing_plan_approver(
                terminal_plan_approver(answerer),
                store=self._control.store,
                run_id=session.run_id,
                secrets_provider=lambda: session_secrets(session),
                on_approved=self._mark_approved,
            )
            approvals = approval_handler(terminal_approver(answerer), approve_plan=plan_approver)
            capabilities.extend((AskUser(answerer=answerer), approvals))
        return tuple(capabilities)

    async def on_session_start(self, event: SessionStart) -> None:
        del event
        if self._control is not None and self._control.start_active:
            await self._activate_plan_mode(announce=True)

    async def on_conversation_changed(self, event: ConversationChanged) -> None:
        del event
        if self._control is None:
            return
        if self._control.start_active:
            await self._activate_plan_mode(announce=False)
        else:
            await self._sync_plan_state(trigger='conversation_switch')

    async def on_command_end(self, event: CommandEnd) -> None:
        if self._control is None or event.error is not None:
            return
        cmd = event.text.strip()
        if cmd != '/plan' and not cmd.startswith('/plan '):
            return
        if self._host_plan_active():
            self._control.activation_confirmed = True
            self._control.activation_error = None
            self._control.seen_active = True
        elif self._control.start_active and not self._control.activation_confirmed and cmd == '/plan off':
            # Explicit operator override after a failed --plan startup.
            self._control.activation_confirmed = True
            self._control.activation_error = None
            self._control.seen_active = False
            await self._record_skipped('/plan off')
        else:
            await self._sync_plan_state(trigger=cmd)

    async def on_turn_start(self, event: TurnStart) -> None:
        del event
        await self._sync_plan_state(trigger='toggle')

    async def on_conversation_deleted(self, event: ConversationDeleted) -> None:
        await clear_plan(self._database, event.conversation_id)

    def render(self, event: AgentStreamEvent) -> RenderableType | None:
        if self._panels is not None and (panel := self._panels.render(event)) is not None:
            return panel
        return render_question(event)
