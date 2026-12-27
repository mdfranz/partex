"""Shared standalone database and reader helpers for read-only Pax plugins.

Composed directly by ``StatusControl``, ``TargetsControl``, and ``ResearchControl`` so each plugin
keeps its own lifecycle without a shared base class.
"""

import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from ..paths import state_dir
from ..storage import RunReader


class DbPluginSettings(BaseModel):
    """Optional settings for standalone Pax use; empty when loaded inside partex."""

    model_config = ConfigDict(extra='forbid', frozen=True)

    db: str | None = None


def resolve_standalone_db(configured: str | None) -> Path:
    """Resolve the database path for standalone Pax mode: explicit setting, ``$PARTEX_DB``, or default."""
    if configured:
        return Path(configured).expanduser()
    if env_db := os.environ.get('PARTEX_DB'):
        return Path(env_db).expanduser()
    return state_dir() / 'partex.db'


@asynccontextmanager
async def open_standalone_reader(db_path: Path) -> AsyncGenerator[RunReader]:
    """Open *db_path* read-only for a single standalone plugin command."""
    async with await RunReader.open(db_path) as reader:
        yield reader
