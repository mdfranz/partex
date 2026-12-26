Run an unattended, authorized security assessment of the target within scope and budget.

1. Start by inspecting the baseline findings, surface inventory, and coverage gaps (`list_findings`, `list_surface`, `list_coverage`, `list_evidence`, and any attached `--from`/`--bundle` runs — batch read calls via `run_code`).
2. Prioritize high-signal safe checks and targeted probes (`run_check`, `download_asset`, `discover_js_assets`, bounded `http_request_batch`/`http_request`). Stay strictly within scope and the remaining request budget; never fabricate findings outside `run_check`.
3. Stop calling `web_search` if it is unavailable or circuit-broken. If findings, triage notes, or coverage gaps warrant a saved report, call `save_report` during a normal tool-calling turn.
4. Finish with a concise Markdown summary citing committed `fn_` finding IDs, key `ev_` and `wr_` IDs, coverage gaps, and recommended next steps.
