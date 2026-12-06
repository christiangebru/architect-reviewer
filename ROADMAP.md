# ADRE roadmap

Status as of December 2026. Items marked **(fixed)** were done in the same change that added this file.

## Gaps against comparable tools

| # | Gap | Status |
|---|---|---|
| 1 | No way to declare an intended architecture; ADRE could only infer one | **(fixed)** `.adre/architecture.json` declares layers and forbidden dependencies |
| 2 | Only direct layer violations were caught, not chains (A → B → C) | **(fixed)** new indirect upward paths between declared layers are reported |
| 3 | Unused entries in `accepted.json` were never noticed | **(fixed)** stale entries are reported; `"fail_on_stale": true` makes them fail the check |
| 4 | Python and JS/TS only | **(fixed)** Java, Kotlin and Go imports are parsed and resolved. C#, Ruby, PHP remain |
| 5 | Positioning against SonarQube, import-linter, Tach, dependency-cruiser, ArchUnit was unclear | **(fixed)** README leads with the zero-config pitch and a comparison |

## Known problems

### Correctness and trust
- **(fixed) Silent truncation.** The 5,000-file limit is now configurable (`--max-files`, `ADRE_MAX_FILES`, action input `max-files`), every output reports how many files were left out, and a PR that changes a file past the limit gets `INCOMPLETE` (exit 4) instead of `PASS`.
- **Scoped baselines.** A baseline saved with `--select` is compared against a full-repository analysis, so every out-of-scope edge looks new.
- **Hard-coded exclusions.** `tests/`, `scripts/`-like folders, `examples/`, `docs/`, `migrations/` and others are skipped with no way to include or exclude paths per repository.
- **(fixed) Every finding blocks.** A `fail-on` severity threshold (`--fail-on`, `ADRE_FAIL_ON`, action input `fail-on`) turns lower-severity findings into non-failing warnings; `none` is an advisory mode.
- **English-name heuristics.** Layer roles come from folder and file names (`controllers`, `services`, …). Feature-sliced, hexagonal (`ports`/`adapters`) and non-English codebases are classified poorly or not at all.
- **Resolution blind spots.** JS workspace packages (`@org/pkg` via `node_modules` symlinks), tsconfig aliases defined in npm-package base configs, Python `importlib`/plugin loading, Java same-package references (no import needed), Go `replace` directives in `go.mod`.
- **Baseline file churn.** `baseline.json` stores timestamps, per-file hashes and the full edge list (56 KB for ADRE itself), so it changes on every save and conflicts easily.

### Product surface
- **(fixed) No license file.** Now Apache-2.0.
- **(fixed) Naming.** One name, ADRE: command `adre`, package `adre-cli` (`adre` is taken on PyPI), config directory `.adre/`.
- **Scope sprawl.** `evolution`, `stability`, `decisions`, `explain`, `history`, `git-drift`, `blame-architecture`, `report` and a 0–100 "architecture score" (70/100 for an empty project) are not part of the drift workflow and dilute it.
- **Web UI.** `adre/web.py` is 3,400 lines of inline HTML/CSS. **(fixed)** State-changing actions are token-protected POSTs behind a localhost/cross-site guard, and review results now match the CLI (shared `adre.core.review`). **(fixed)** Guided workflow: a dashboard checklist and "Accept with reason" on findings. **(fixed)** Visual rules editor for `.adre/architecture.json`. Still open: templates instead of inline HTML.
- **(fixed) No releases.** Published on PyPI as `adre-cli` (v0.1.0 to v0.3.0) with tagged GitHub releases and a moving `v0` action tag.
- **(fixed) CI feedback is check-only.** The action now keeps one PR comment, updated on every push, explaining each finding and how to fix or accept it.
- **CI cost.** The parse cache is local only, so every CI run parses the head tree and the base tree from scratch.

## Toward a YC-ready product

### 1. Make adoption a two-minute job
- **(partly done)** `adre init` writes the workflow and no baseline is needed (the architecture is learned from the base branch), so setup is one command and a push. Still open:
- **GitHub App** that installs in one click, opens a "Save architecture baseline" PR automatically, and posts a single sticky PR comment (with a diagram of the violated path) instead of a failing check on day one.
- **Advisory mode first:** comment without blocking for the first N PRs, then let the team turn on blocking.
- **Release engineering:** license (Apache-2.0 or MIT), semver tags, changelog, PyPI release, marketplace listing, pinned action versions.

### 2. Own the "guardrails for AI-written code" story
- **Agent integration:** an MCP server and Claude Code / Cursor hooks so coding agents query the learned architecture *before* writing code ("may `controllers/x` import `repositories/y`?") and get the same verdict CI will give.
- **Export the learned architecture** as agent rules (`CLAUDE.md`, `AGENTS.md`, `.cursor/rules`) so agents follow it without running ADRE.
- **LLM layer on top of deterministic findings:** plain-language explanation of why a finding matters and a suggested patch (route the call through the service). Findings stay deterministic; the LLM only explains and fixes.

### 3. Team and organization value (the paid tier)
- **Hosted dashboard:** drift over time per repository, accepted exceptions and their age, hotspots, owners (CODEOWNERS), trend alerts to Slack.
- **Org-wide policy:** shared declared rules across repositories, exception approval workflow, audit log of accepted crossings.
- **Monorepos:** several projects per repository, cross-package boundaries, `nx`/`turbo`/workspace awareness.

### 4. Breadth and accuracy
- **Languages:** C#, Ruby, PHP, Rust, Swift; tree-sitter instead of regex for JS/TS/Java/Kotlin/Go.
- **Architecture styles:** hexagonal (ports/adapters), feature slices, modular monolith "module may only use another module's public API", service boundaries in microservice monorepos.
- **Benchmark:** precision/recall on a public corpus of 100+ repositories with labelled PRs, published and tracked in CI. This is the core trust metric and the strongest sales asset.

### 5. Business
- **Wedge:** free open-source action for public repos; paid app for private repos and teams (per active contributor), enterprise self-hosted.
- **Design partners:** 5–10 teams with layered backends that merge many AI-assisted PRs; measure blocked-drift rate and false-positive rate.
- **Positioning:** SonarQube (since late 2025) and vFunction validate the category but require declared rules or runtime agents. ADRE's angle is zero-config, PR-time, deterministic, and agent-aware.
