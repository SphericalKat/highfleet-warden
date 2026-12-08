# Agent Guidelines

## Design Principles

Build **deep modules**: hide substantial logic behind a small, cohesive interface.
Apply the **deletion test** before keeping a helper, class, or file: if inlining or folding it into its sole caller removes indirection without duplicating logic across multiple callers, fold it in.
Keep entrypoints (`app.py`, `cli.py`) thin: they wire top-level deep modules and expose the HTTP/CLI seam, owning zero domain parsing, orchestration pipelines, callback plumbing, or dangling helpers.
Co-locate single-caller sub-steps inside the deep module that owns the workflow rather than scattering one pipeline across many shallow files or leaking internal collaborators up to the entrypoint.

**Parse at the seam**: convert untrusted JSON, alert payloads, and external responses into typed Pydantic models or dataclasses at the I/O boundary.
Pass typed models between internal functions and methods instead of raw `dict[str, Any]` or multi-element tuples.

Keep files in **stepdown order**: place entrypoints and public methods at the top, and place private helpers below their callers so a reader follows control flow top-down.

Preserve **Command-Query Separation**: keep predicate functions (`is_*`, `should_*`, `has_*`, `can_*`) pure, and name state-mutating operations as commands.

Keep classes cohesive: group methods around shared state and one workflow, and split disconnected pipelines into separate modules.

## Verification

Run all four checks before reporting a task complete:

```bash
.venv/bin/ruff check .
.venv/bin/ty check
.venv/bin/python scripts/lint_design.py src scripts
.venv/bin/pytest
```

Fix root causes rather than suppressing diagnostics.
When a genuine I/O boundary requires a suppression, use an explicit rule code (`# noqa: CODE`, `# ty: ignore[rule]`, or `# design: ignore[DESIGN00X]`) with a brief reason.
