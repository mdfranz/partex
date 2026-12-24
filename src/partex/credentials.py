"""Engagement credential values by environment-variable name, held in memory only (PLAN §5; #183).

A request template names a credential as ``{{cred:PARTEX_CRED_X}}``; ``target.py`` substitutes the value at send time
when its caller asks for that. The store also lists every value it has ever held, so capture can redact them.
Nothing here is written to disk, logged, or put in an error message.
"""

import os
import re
from collections.abc import Callable, Iterable, Mapping

from .engagement import ENV_VAR_PATTERN
from .errors import PartexError
from .models import Engagement

PLACEHOLDER = re.compile(r'\{\{cred:([^{}]*)\}\}')
DEFAULT_OTP_NAME = 'PARTEX_CRED_OTP'
MIN_VALUE_CHARS = 4
"""Shorter values are refused by :meth:`CredentialStore.set`: redacting them would blank unrelated text."""


class CredentialStore:
    """Credential values keyed by ``PARTEX_*`` name.  ``repr`` shows names only."""

    def __init__(self, values: Mapping[str, str] | None = None) -> None:
        self._values = {name: value for name, value in (values or {}).items() if value}
        self._revisions = {name: object() for name in self._values}
        self._ephemeral: set[str] = set()
        self._retired: set[str] = set()

    @classmethod
    def from_engagement(cls, engagement: Engagement, env: Mapping[str, str] | None = None) -> CredentialStore:
        """Every variable ``credentials`` and ``roles`` name that is set; unset ones are the run gate's business."""
        environment = os.environ if env is None else env
        names = (*engagement.credentials.values(), *engagement.roles.values())
        return cls({name: environment.get(name, '') for name in names})

    def __repr__(self) -> str:
        return f'CredentialStore(names={list(self.names())})'

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._values))

    def lengths(self) -> tuple[tuple[str, int], ...]:
        """``(name, number of characters)`` for the operator's listing; never a value."""
        return tuple((name, len(self._values[name])) for name in self.names())

    def set(self, name: str, value: str, *, ephemeral: bool = False) -> None:
        """Add or replace one credential.  A replaced value is still redacted afterwards."""
        if not ENV_VAR_PATTERN.fullmatch(name):
            raise PartexError('credential names must match PARTEX_[A-Z0-9_]+', rule_code='credential-invalid')
        if len(value) < MIN_VALUE_CHARS:
            raise PartexError(
                f'credential values must be at least {MIN_VALUE_CHARS} characters', rule_code='credential-invalid'
            )
        self.clear(name)
        self._values[name] = value
        self._revisions[name] = object()
        if ephemeral:
            self._ephemeral.add(name)

    def clear(self, name: str) -> bool:
        """Remove *name* so it can no longer be sent; its value stays on the redaction list."""
        self._ephemeral.discard(name)
        value = self._values.pop(name, None)
        if value is not None:
            del self._revisions[name]
            self._retired.add(value)
        return value is not None

    def is_ephemeral(self, name: str) -> bool:
        """Return whether *name* is marked single-use and will auto-retire after one sent request."""
        return name in self._ephemeral

    def retire_ephemeral(self, names: Iterable[str]) -> tuple[str, ...]:
        """Clear every ephemeral credential in *names*, keeping their values on the redaction list."""
        retired: list[str] = []
        for name in sorted(set(names)):
            if name in self._ephemeral:
                self.clear(name)
                retired.append(name)
        return tuple(retired)

    def revisions(self, names: Iterable[str]) -> dict[str, object]:
        """Snapshot opaque identities for the validated names a request will use."""
        return {name: self._revisions[name] for name in names}

    def check_revisions(self, approved: Mapping[str, object]) -> None:
        """Refuse approval for a credential that was replaced or cleared."""
        if any(self._revisions.get(name) is not revision for name, revision in approved.items()):
            raise PartexError(
                'a credential changed while approval was pending; request approval again; nothing was sent',
                rule_code='credential-changed',
            )

    def secrets(self) -> tuple[str, ...]:
        """Every value to redact: current and retired raw values, longest first.

        JSON-escaped, percent-encoded, and ``+``-for-space forms are expanded once by the matching and
        scrubbing helpers in :mod:`partex.models`, keeping pattern size and escape depth uniform across callers.
        """
        found = {value for value in (*self._values.values(), *self._retired) if value}
        return tuple(sorted(found, key=lambda s: (-len(s), s)))

    def substitute(self, template: str, encode: Callable[[str], str]) -> str:
        """*template* with each placeholder replaced by ``encode(value)``; an unknown name refuses the whole text."""

        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in self._values:
                # The name comes from the caller; never echo anything that is not shaped like a credential name.
                if ENV_VAR_PATTERN.fullmatch(name):
                    problem = f'unknown credential {name}; the name must be one partex holds'
                else:
                    problem = (
                        'unknown credential; a placeholder must give the full name, like {{cred:PARTEX_CRED_NAME}}'
                    )
                configured = ', '.join(self.names())
                known = f'configured names: {configured}' if configured else 'no credentials are configured'
                raise PartexError(f'{problem} ({known}); nothing was sent', rule_code='credential-missing')
            return encode(self._values[name])

        return PLACEHOLDER.sub(replace, template)
