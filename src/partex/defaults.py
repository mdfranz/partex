"""Shared runtime defaults imported by both the CLI and the agent adapter.

Kept free of ``pydantic_ai`` and ``pydantic_ai_pax`` imports so ``cli.build_parser()`` and
offline commands never load the agent stack (#542).
"""

DEFAULT_REQUEST_LIMIT = 200
"""Model turns one operator prompt may take. ``chat()`` does not apply Pax's ``request_limit`` setting (only its CLI
does), so without an explicit ``usage_limits`` pydantic-ai's own default of 50 silently stopped long turns mid-task."""
