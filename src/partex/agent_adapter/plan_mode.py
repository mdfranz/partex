"""Harness 1.0 ``PlanMode``, tool markers, TTY-only ``AskUser``, and ``plan_approval`` auditing (#441).

Inside Pax sessions (``partex agent``), Pax's built-in ``SessionPlanMode`` owns ``PlanModeGuard``,
``/plan``, ``Shift+Tab``, and the footer indicator. Attaching a ``PlanModeGuard`` statically on the
agent would mark plan mode as externally managed and disable ``/plan`` / ``Shift+Tab``. Instead,
:class:`PlanModePlugin` supplies the ``partex``-specific pieces that Pax natively detects and
composes with:

- append-only :class:`PartexPlanModeGuidance` (active whenever any ``PlanModeGuard`` is active);
- ``Planning(enable_subtasks=True)`` + ``PlanPanels`` when ``--plan`` starts active;
- TTY-only ``AskUser`` and an auditing ``ApprovalHandler`` routing ``exit_plan_mode`` through
  :func:`auditing_plan_approver` (omitted on non-TTY / headless consoles so Pax's
  ``DenyUnansweredInSession`` fails closed without hanging).
"""

import inspect
import os
from collections.abc import Awaitable, Callable, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from anyio import to_thread
from pydantic_ai import AgentStreamEvent, RunContext
from pydantic_ai.capabilities import AbstractCapability
from pydantic_ai.messages import InstructionPart
from pydantic_ai_harness._plan_mode_markers import DENIED_IN_PLAN_MODE_METADATA_KEY
from pydantic_ai_harness.ask_user import AskUser
from pydantic_ai_harness.plan_mode import (
    PlanApprovalDecision,
    PlanApprovalRequest,
    PlanApprover,
    PlanMode,
    plan_mode_guards,
)
from pydantic_ai_harness.planning import InMemoryPlanStore, Planning, PlanStore, SqlitePlanStore
from pydantic_ai_pax.builtin_plugins.ask_user_menu import (
    TerminalAnswerer,
    render_question,
    terminal_approver,
    terminal_plan_approver,
)
from pydantic_ai_pax.builtin_plugins.planning import PLAN_DATABASE, PlanPanels, _create_private, clear_plan
from pydantic_ai_pax.commands import Commands
from pydantic_ai_pax.plugins import ConversationDeleted, NoSettings, Plugin, PluginHost, SessionStart
from pydantic_ai_pax.runtime.permissions import approval_handler
from rich.console import RenderableType

from ..engine import LiveSession
from ..models import scrub_secrets
from ..storage import RunStore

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

PARTEX_PLAN_MODE_INSTRUCTIONS = (
    'Partex plan mode is active (strictly zero-egress: inspect and plan only). '
    'Target-reaching, check, report-write, and external web-search tools '
    '(http_request, http_request_batch, download_asset, run_check, save_report, web_search) '
    'are disabled in code until the operator approves the plan or turns plan mode off (/plan off). '
    'Inspect baseline findings, coverage gaps, captured evidence and /artifacts '
    '(read tools, discover_js_assets, list_seed_surface, and Monty run_code remain available). '
    'When scope or testing-track choices materially affect the plan and ask_user_question is available, '
    'ask concise clarifying questions before finalizing. '
    'Write a prioritized wave plan with your planning tools (write_plan, read_plan, update_task_status, '
    'add_subtask, set_dependency, get_available_tasks) noting target surfaces, relevant skill playbooks, '
    'and estimated HTTP request and write-budget cost per wave. '
    'Do not attempt to bypass disabled tools or assume plan approval pre-approves state-changing writes '
    '(WriteGate still approves every non-safe or credentialed request individually). '
    'When ready, call exit_plan_mode(summary=...) for operator approval or typed revision feedback.'
)

UNATTENDED_PLAN_DENIAL = 'Plan mode cannot be approved in a non-interactive or headless session; stay in plan mode.'


def tool_plan_mode_metadata(tool_name: str) -> dict[str, str] | None:
    """Return Harness plan-mode denial metadata for *tool_name*, or ``None`` if allowed in Plan Mode."""
    phrase = PLAN_MODE_DENIED_TOOLS.get(tool_name)
    if phrase is None:
        return None
    return {DENIED_IN_PLAN_MODE_METADATA_KEY: phrase}


def session_secrets(session: LiveSession) -> tuple[str, ...]:
    """Registered capture secrets and engagement credential values (active and retired), longest first."""
    engagement = session.engagement
    env_values = {os.environ.get(var, '') for var in (*engagement.credentials.values(), *engagement.roles.values())}
    client_secrets = getattr(session.client, '_secrets', ())
    return tuple(sorted({value for value in (*env_values, *client_secrets) if value}, key=len, reverse=True))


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
) -> PlanApprover:
    """Wrap *approver* to record a secret-scrubbed ``plan_approval`` audit row in ``tool_calls``."""

    async def approve(request: PlanApprovalRequest) -> PlanApprovalDecision:
        decision = await approver(request)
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


@dataclass
class PartexPlanModeGuidance[DepsT](AbstractCapability[DepsT]):
    """Append-only ``partex`` Plan Mode guidance emitted only while a ``PlanModeGuard`` is active.

    Uses ``InstructionPart(..., dynamic=True, name='partex_plan_mode', on_change='append')`` so toggling
    Plan Mode on or off never invalidates the static instruction cache prefix. Skips emitting when an
    active guard already carries :data:`PARTEX_PLAN_MODE_INSTRUCTIONS` (e.g. standalone
    :func:`partex_plan_mode`).
    """

    id: str | None = 'partex_plan_mode_guidance'

    @classmethod
    def get_serialization_name(cls) -> str | None:
        return None

    def get_instructions(self) -> Callable[[RunContext[DepsT]], InstructionPart]:
        def _instructions(ctx: RunContext[DepsT]) -> InstructionPart:
            guards = plan_mode_guards(list(ctx.capabilities.values()))
            active_guards = [guard for guard in guards if guard.is_active(ctx)]
            needs_guidance = bool(active_guards) and not any(
                guard.instructions == PARTEX_PLAN_MODE_INSTRUCTIONS for guard in active_guards
            )
            text = PARTEX_PLAN_MODE_INSTRUCTIONS if needs_guidance else ''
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
    """Session state bridged to :class:`PlanModePlugin` via :data:`current_plan_mode`."""

    session: LiveSession
    store: RunStore
    start_active: bool = False
    plan_db_path: Path | None = None


current_plan_mode: ContextVar[PlanModeControl | None] = ContextVar('partex_plan_mode_control', default=None)
"""Set by ``run_agent`` before Pax starts; :class:`PlanModePlugin` reads it when loaded."""


class PlanModePlugin(Plugin[NoSettings, Any]):
    """Compose ``partex`` Plan Mode guidance, ``--plan`` startup, TTY ``AskUser``, and approval auditing with Pax.

    Does NOT register a ``PlanModeGuard`` so Pax's ``SessionPlanMode`` keeps owning ``/plan``, ``Shift+Tab``,
    and the footer indicator. On startup with ``--plan``, invokes Pax's registered ``/plan on`` command via
    ``host._commands()`` (internal ``pydantic-ai-pax 1.0.0`` API, asserted by ``tests/test_agent_plan_mode.py``).
    """

    def __init__(self, host: PluginHost[Any], settings: NoSettings) -> None:
        super().__init__(host, settings)
        self._control = current_plan_mode.get()
        self._database: Path | None = None
        self._panels: PlanPanels[Any] | None = None
        self._planning: Planning[Any] | None = None
        if self._control is None:
            return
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

    def _store(self, ctx: RunContext[Any]) -> PlanStore:
        conversation_id = self.host.conversation.conversation_id
        if self._database is None or ctx.conversation_id != conversation_id:
            return InMemoryPlanStore()
        store = SqlitePlanStore(str(self._database), session=conversation_id)
        if self._panels is not None:
            self._panels.track(ctx.run_id, store)
        return store

    def get_capabilities(self) -> Sequence[Any]:
        if self._control is None:
            return ()
        capabilities: list[Any] = [PartexPlanModeGuidance[Any]()]
        if self._planning is not None and self._panels is not None:
            capabilities.extend((self._planning, self._panels))
        # Only bind AskUser and the plan/permission approval handler on interactive TTYs.
        # Non-TTY / headless runs omit both so Pax's DenyUnansweredInSession fails closed without hanging.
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
            )
            approvals = approval_handler(terminal_approver(answerer), approve_plan=plan_approver)
            capabilities.extend((AskUser(answerer=answerer), approvals))
        return tuple(capabilities)

    async def on_session_start(self, event: SessionStart) -> None:
        del event
        if self._control is None or not self._control.start_active:
            return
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

    async def on_conversation_deleted(self, event: ConversationDeleted) -> None:
        await clear_plan(self._database, event.conversation_id)

    def render(self, event: AgentStreamEvent) -> RenderableType | None:
        if self._panels is not None and (panel := self._panels.render(event)) is not None:
            return panel
        return render_question(event)
