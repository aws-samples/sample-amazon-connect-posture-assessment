# AGENTS.md

This file provides guidance to Codex (Codex.ai/code) when working with code in this repository.

## Project overview

Amazon Connect Customer Posture Assessment Tool — evaluates Amazon Connect Customer deployments using checks informed by AWS Well-Architected best practices. Checks span 5 pillars (Reliability, Security, Cost Optimization, Performance Efficiency, Operational Excellence). Runs as a CLI. Assessment operations are read-oriented by default; the opt-in `--s3-output` path creates/hardens an S3 report bucket and uploads generated reports. The HTML report also includes a Customer Journey Map section covering entry points on every channel, and `AssessmentEngine._compute_journey_findings()` invokes the deeper `journey/` scoring pipeline.

## Build and test

```bash
# Setup
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,test]"

# Run tests (pytest.ini enforces --cov-fail-under=65)
pytest -q

# Run without coverage gate (faster, for iterating on one file)
pytest tests/test_contact_flow_parser.py --override-ini="addopts=" -q

# Lint / format / type-check
ruff format . && ruff check . && mypy amazon_connect_assessment

# HTML report UI (Node.js 20+)
(cd frontend && npm ci && npm audit --audit-level=high && npm test && npm run check)

# CLI (console entry point: amazon-connect-assessment = cli:main)
python -m amazon_connect_assessment.cli --help   # or the installed `amazon-connect-assessment`
```

Note: both `pytest.ini` and `pyproject.toml` define pytest config; `pytest.ini` wins. Its 65% coverage floor is the enforced baseline; raise it deliberately as coverage improves.

The HTML report UI is built from `frontend/`. Its generated
`amazon_connect_assessment/templates/app/report-app.{js,css}` bundle is committed so
installing and running the Python package does not require Node.js. When changing
`frontend/src/`, its tests, build script, or dependencies, rebuild the bundle with
`npm run build` and commit it with the source. `npm run check` rebuilds the bundle
and fails when the committed output is stale.

## Architecture

The assessment runs as a pipeline orchestrated by `AssessmentEngine.run_assessment()` (`engine.py`):

1. **Discover** Connect instances via boto3.
2. **Analyze** — each `BaseAnalyzer` (`analyzers/`: instance, contact flow, queue, integration, security profile) enriches a `ConnectInstance` with fetched data.
3. **Execute checks** — every `BaseCheck` runs against a `CheckContext` and returns a `Finding`.
4. **Summarize** into an `AssessmentResult`.

`ParallelAssessmentEngine` (`parallel_engine.py`) subclasses the engine to fan out analysis + checks across a thread pool (default ~2× CPU cores). It configures boto3 clients with elevated `max_pool_connections`; `ConnectionPoolManager` exists as a utility but is not currently wired into the engine path. CLI picks parallel vs sequential; force sequential for debugging or rate-limited accounts.

Key modules:
- `models.py` — all dataclasses/enums: `Pillar`, `Severity`, `CheckStatus`, `Finding`, `ConnectInstance`, `ContactFlowGraph`, `AssessmentResult`, `Remediation`.
- `aws_client_factory.py` — centralizes AWS sessions, clients, retries, throttling, and error normalization. It uses credentials already resolved by boto3 (profile, environment, CloudShell, instance role, OIDC-assumed role, etc.) and does not perform cross-account role assumption itself. AWS service operations in the analyzers should use `AWSClientFactory.call_api_with_resilience()` or a resilient wrapper.
- `checks/` — checks grouped by domain, with larger domains split across multiple modules (security, cost, reliability, performance, operational excellence, capacity, contact-flow behavior/security, AI agent security, and MVP). `base.py` defines `BaseCheck`/`CheckContext`; `registry.py` holds the registry; `registration.py` is the single `register_all_checks(registry, pillars, skip_flow_analysis)` entry point.
- `parsers/` — contact flow JSON → directed graph (`flow_graph.py`), plus complexity scoring and pattern detection.
- `checks/flow_content.py` — shared content parsing and coverage evidence for checks that depend on readable contact flows.
- `journey/` — deeper caller journey scoring pipeline: `topology` → `super_graph` → `path_enumerator` → `journey_scorer`. Topology and graph construction share static transfer resolution in `transfer_targets.py`. Entry: `from amazon_connect_assessment.journey import run_journey_mapping`. `AssessmentEngine._compute_journey_findings()` invokes it for journey findings, while `AssessmentEngine._compute_journey_map()` builds the active HTML journey-map section.
- `report_generator.py` — produces JSON/CSV directly and the HTML report from a static shell template (`templates/html/assessment_report.html`) via single-pass `@@NAME@@` placeholder substitution (no Jinja; custom templates with Jinja syntax are rejected). The shell inlines the pre-built Cloudscape UI bundle plus one escaped JSON data island built by `_build_report_data()`.
- `report/` — additional exporters and report utilities: `asff_export.py` (AWS Security Finding Format), `findings_diff.py` (compare runs), `posture_roadmap.py`, and `s3_publisher.py`.
- `frontend/` — React and Cloudscape source for the offline HTML report. `build.mjs` bundles `src/` into the committed `templates/app/report-app.{js,css}` assets; `test/report.test.mjs` covers the browser-side data, filtering, and export helpers.
- `cost/` — `cost_estimator.py` for cost-optimization findings.

## Adding a check

1. Subclass `BaseCheck` in the appropriate `checks/<domain>_checks.py`, implement `execute(context: CheckContext) -> Finding`.
2. Add it to that module's `register_*()` function, which is already wired into `registration.py`.
3. Add the canonical record to `checks/control_registry.py` first. The executor's `pillar` and `severity` must equal the catalog defaults, and the catalog `executor_key` must equal the class's fully qualified `module.ClassName`; catalog hydration rejects mismatches. If the check requires parsed contact flow content, register it behind `skip_flow_analysis` in `registration.py` — otherwise hydration fails with a coverage mismatch under `--skip-flow-analysis`. `res-hardcoded-routing-001` is explicitly unregistered when flow analysis is skipped. Note: the report's Customer Journey Map has a separate skip check in `AssessmentEngine._compute_journey_map()`; keep CLI/config plumbing aligned if you change that behavior.
4. Add a test under `tests/` (suite uses `moto` to mock AWS).
5. After adding or updating a check (including its name, description, or finding text), regenerate the sample report with `python scripts/generate_sample_report.py`, then refresh the documentation screenshots with `python scripts/capture_screenshots.py` (needs `pip install -e ".[screenshots]"` and `playwright install chromium`). Commit the updated `examples/sample_assessment_report.html` and `docs/images/*.png` with the check change.
6. Update `docs/check-catalog.md` (row, counts, and Generative AI index if relevant) and every count in `README.md` and `docs/README.md`. See [Keeping documentation consistent](#keeping-documentation-consistent).

## Keeping documentation consistent

Documentation is part of the change, not a follow-up. Every PR that changes behavior must leave the docs true.

**Which docs to check for which change:**

| Change | Docs to review |
|---|---|
| CLI flags, defaults, help text, exit codes, env vars | `README.md` (Common tasks), `docs/user-guide.md`, `docs/configuration.md`, `docs/troubleshooting.md` |
| Config keys, search paths, precedence, validation | `docs/configuration.md`, `config/assessment_config.{yaml,json}` |
| Controls (add/remove/rename, severity, disposition, pillar, methodology) | `docs/check-catalog.md`, `README.md` and `docs/README.md` counts, sample report + screenshots |
| JSON/CSV/ASFF/HTML fields, filenames, diff output | `docs/report-formats.md`, `docs/user-guide.md` |
| IAM actions the code calls | `iam_permissions.py`, `cloudformation/AmazonConnectSelfAssessmentPolicy.yaml`, `docs/iam-policy-template.json` (kept identical by drift tests), `docs/user-guide.md#aws-access` |
| S3 publishing, file permissions, escaping/CSP, logging, data written to reports | `docs/threat-model.md`, `README.md` (Security and privacy), `docs/user-guide.md` |
| Parallelism, retries, timeouts, traversal bounds | `docs/performance-optimization.md`, `docs/configuration.md`, the bounds bullet in this file |
| Error or log message text | `docs/troubleshooting.md` (quote the exact string users will see) |
| Modules, scripts, tests, CI workflows, npm scripts | `docs/development-guide.md`, this file |
| GitHub Pages config (`_config.yml`), published paths, social card | `docs/development-guide.md#github-pages-site`, `tests/test_pages_config.py` |

**Rules:**

- Verify against the code, not memory or older docs. Quote real error strings, real defaults, and real flag names; run `--help`, `--list-checks`, or `--show-config` when they answer the question.
- Never document a protection the code does not enforce. Security and privacy claims (masking, ownership checks, encryption, file modes, rollback) must match the current code path exactly; when the code falls short, document the actual behavior and record the gap as a recommendation in `docs/threat-model.md`.
- State numbers once and precisely: say whether a limit is a default (configurable) or a fixed constant, and its scope (per phone number, per instance, per run).
- Keep the same fact identical everywhere it appears; when you change it in one doc, search the repo (`grep -rn`) for the old wording and fix every copy, including this file.
- Documents under `docs/design/` are historical. Mark anything that no longer matches the code as legacy and point to the current source of truth rather than rewriting history.
- Run `pytest tests/test_documentation_consistency.py --override-ini="addopts=" -q`. It enforces catalog counts, IAM artifacts, links and anchors, and required phrases; when a correct doc change breaks a required phrase, update the test in the same change.
- End-user docs (`README.md`, `docs/user-guide.md`) stay task-focused; put maintainer detail in `docs/development-guide.md`.

## Code conventions

- Python 3.12+. Ruff (lint + format, replaces black/isort/flake8), 100-char lines. mypy is configured with `disallow_untyped_defs`, but `ignore_errors = true` is currently set as a baseline.
- Comments only when the WHY is non-obvious.
- **Iterative algorithms only — no recursion** for graph traversal (Python stack limits). Traversal is bounded: `max_depth=50` and 200 paths per entry point (defaults, configurable via `journey_map.max_depth` and `journey_map.max_paths_per_did`), plus fixed `MAX_TOTAL_PATHS=5000` per instance and `MAX_STEPS_PER_ENTRY=100_000`.
- Security-conscious: validate user-controlled identifiers against regex before use; subprocess calls use list form, never `shell=True`; `@@NAME@@` placeholder values are HTML-escaped during report shell substitution (except the explicitly raw asset placeholders), and report data reaches the page only as the escaped JSON data island rendered as text by the Cloudscape UI (the only injected HTML is XSS-safe server-rendered markdown); any future file-serving path should resolve paths and check `is_relative_to()` before serving.

## Working style preferences

- Just do the work — implement, test, report. Don't present options for routine tasks.
- When reviewing code: find real bugs, fix them, AND verify with tests.
- Always run the Python test suite after code changes; set up the environment if deps are missing. Prefer end-to-end verification (run the pipeline with dummy data), not just unit tests.
- After changing `frontend/`, run `npm audit --audit-level=high`, `npm test`, and `npm run check`, and include the rebuilt `templates/app/` bundle.
- After creating or modifying any Python file, always run both `ruff check .` and `ruff format --check .` before reporting completion.
- Update related documentation in the same pass as code changes, following [Keeping documentation consistent](#keeping-documentation-consistent).
- Concise communication: results first, details after.
