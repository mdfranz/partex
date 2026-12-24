"""The operator-only ``/cred`` command (#183). Values are typed at a hidden prompt and held in memory only."""

from collections.abc import Awaitable, Callable

from ..credentials import DEFAULT_OTP_NAME, CredentialStore
from ..engagement import ENV_VAR_PATTERN
from ..errors import PartexError

CRED_SUBCOMMANDS = ('set', 'otp', 'list', 'clear')
CRED_USAGE = (
    'Usage: /cred [list | set NAME | otp [NAME] | clear NAME] (NAME is PARTEX_..., default PARTEX_CRED_OTP for otp)'
)

type SecretReader = Callable[[str], Awaitable[str | None]]


def _listing(store: CredentialStore) -> str:
    entries = [
        f'  {name} ({length} characters, single-use)' if store.is_ephemeral(name) else f'  {name} ({length} characters)'
        for name, length in store.lengths()
    ]
    return '\n'.join(['Credentials in memory:', *entries]) if entries else 'No credentials in memory.'


async def _prompt_and_set(
    store: CredentialStore, name: str, read_secret: SecretReader | None, *, ephemeral: bool
) -> str:
    if read_secret is None:
        return 'Not set: there is no terminal to type the value into.'
    prompt = f'One-time code for {name} (hidden): ' if ephemeral else f'Value for {name} (hidden): '
    value = await read_secret(prompt)
    if value is None:
        return 'Cancelled; nothing changed.'
    try:
        store.set(name, value, ephemeral=ephemeral)
    except PartexError as exc:
        return f'Not set: {exc}'
    if ephemeral:
        return (
            f'{name} set (single-use: retires after one sent request). '
            f'The agent refers to it as {{{{cred:{name}}}}}; use waits for your approval.'
        )
    return f'{name} set. The agent refers to it as {{{{cred:{name}}}}}; each use waits for your approval.'


async def handle_cred(store: CredentialStore, args: list[str], read_secret: SecretReader | None) -> str:
    """Never echoes an argument or a value: a mistyped command may contain the secret itself."""
    match args:
        case [] | ['list']:
            return f'{_listing(store)}\n\n{CRED_USAGE}'
        case ['set', name] if ENV_VAR_PATTERN.fullmatch(name):
            return await _prompt_and_set(store, name, read_secret, ephemeral=False)
        case ['otp']:
            return await _prompt_and_set(store, DEFAULT_OTP_NAME, read_secret, ephemeral=True)
        case ['otp', name] if ENV_VAR_PATTERN.fullmatch(name):
            return await _prompt_and_set(store, name, read_secret, ephemeral=True)
        case ['otp', *_]:
            return (
                'Refused: never type the code on the command line; run /cred otp (or /cred otp NAME) and enter it '
                'at the hidden prompt. If that was a real code, it may be in your input history.\n\n' + CRED_USAGE
            )
        case ['clear', name] if ENV_VAR_PATTERN.fullmatch(name):
            return f'{name} cleared.' if store.clear(name) else f'{name} was not set.'
        case ['set', _, _, *_]:
            return (
                'Refused: never type the value on the command line; use /cred set NAME and enter it at the prompt. '
                'If that was a real secret, it may be in your input history.\n\n' + CRED_USAGE
            )
        case _:
            return CRED_USAGE
