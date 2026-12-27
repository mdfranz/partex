"""Operator-supplied initial prompt submitted on Pax ``SessionStart`` as a model turn (#487).

``-p`` / ``--prompt`` and ``--prompt-file`` on ``partex agent`` auto-submit turn 1 via
``PluginHost.send_input`` while keeping the session inside Pax for live observation, steering,
and ``WriteGate`` approvals. ``InitialPromptPlugin`` is strictly operator-side
(``get_capabilities()`` always returns ``()``) and rejects command-shaped input (leading ``/``,
leading ``!``, or bare ``clear``) so an initial prompt always runs as a model turn rather than a
Pax slash command or shell line.
"""

from collections.abc import Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import logfire
from pydantic_ai_pax.plugins import NoSettings, Plugin, PluginHost, SessionStart

from ..telemetry import suppress_unconfigured_warning

INITIAL_PROMPT_PLUGIN_ID = 'partex_initial_prompt'
INITIAL_PROMPT_PLUGIN_FACTORY = 'partex.agent_adapter.initial_prompt:InitialPromptPlugin'


def validate_initial_prompt(text: str) -> str:
    """Validate and strip an operator initial prompt, rejecting empty or command-shaped text."""
    stripped = text.strip()
    if not stripped:
        raise ValueError('initial prompt must not be empty')
    if stripped.startswith(('/', '!')) or stripped.lower() == 'clear':
        raise ValueError(
            "initial prompt cannot start with '/' or '!' or be 'clear' "
            '(Pax treats those as commands); phrase it as a model prompt instead'
        )
    return stripped


def load_prompt_file(path: Path) -> str:
    """Read a UTF-8 prompt file and validate its contents without exposing a traceback."""
    if path.is_dir():
        raise ValueError(f'prompt file is a directory: {path}')
    try:
        raw = path.read_text(encoding='utf-8')
    except FileNotFoundError:
        raise ValueError(f'prompt file not found: {path}') from None
    except UnicodeDecodeError:
        raise ValueError(f'prompt file is not valid UTF-8: {path}') from None
    except OSError as exc:
        raise ValueError(f'cannot read prompt file {path}: {exc.strerror or exc}') from None
    return validate_initial_prompt(raw)


def resolve_initial_prompt(*, prompt: str | None = None, prompt_file: Path | None = None) -> str | None:
    """Validate mutually exclusive ``prompt`` / ``prompt_file`` options and return the prompt text."""
    if prompt is not None and prompt_file is not None:
        raise ValueError('--prompt and --prompt-file are mutually exclusive')
    if prompt is not None:
        return validate_initial_prompt(prompt)
    if prompt_file is not None:
        return load_prompt_file(prompt_file)
    return None


@dataclass(slots=True)
class InitialPromptControl:
    """Per-session initial prompt state shared with :class:`InitialPromptPlugin`."""

    prompt: str
    submitted: bool = False

    def __post_init__(self) -> None:
        self.prompt = validate_initial_prompt(self.prompt)


current_initial_prompt: ContextVar[InitialPromptControl | None] = ContextVar('partex_initial_prompt', default=None)


class InitialPromptPlugin(Plugin[NoSettings]):
    """Pax plugin that submits one validated operator prompt on ``SessionStart(reason='startup')``."""

    id = INITIAL_PROMPT_PLUGIN_ID

    def __init__(self, host: PluginHost, settings: NoSettings) -> None:
        super().__init__(host, settings)
        self._control = current_initial_prompt.get()

    def get_capabilities(self) -> Sequence[Any]:
        return ()

    async def on_session_start(self, event: SessionStart) -> None:
        if event.reason != 'startup' or self._control is None or self._control.submitted:
            return
        prompt = validate_initial_prompt(self._control.prompt)
        self._control.submitted = True
        suppress_unconfigured_warning()
        with logfire.span('partex.initial_prompt', prompt_chars=len(prompt)) as span:
            try:
                self.host.send_input(prompt)
            except RuntimeError as exc:
                span.set_attribute('submitted', False)
                span.set_attribute('error_type', 'RuntimeError')
                self.host.console.print(
                    f'initial prompt warning: could not auto-submit prompt ({exc}); '
                    'enter it manually or run in an interactive terminal.',
                    style='yellow',
                    markup=False,
                )
            else:
                span.set_attribute('submitted', True)
