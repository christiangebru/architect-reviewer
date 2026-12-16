# Changelog

All notable changes to ADRE are listed here. Versions follow [Semantic Versioning](https://semver.org/); while the version is 0.x, minor releases may change behavior.

The package version (`adre --version`) is separate from the analyzer version shown next to it. The analyzer version changes whenever analysis results can change; re-save baselines used with `adre review` after it changes (`adre pr-review` analyzes both trees with the same version, so it is unaffected).

## [0.6.0] - 2026-12-16

A dependency map that is easy to read, an all-files graph beside it, and fixes that make ADRE work on Windows.

### A simpler dependency map
- **Explore → Map** replaces the graph. It starts with a few boxes (your layers, or your main folders) instead of every file at once. Click a box to look inside, down to a single file with what uses it on the left and what it uses on the right. The path at the top and the browser's Back button take you back.
- **All files**, next to Map, draws every file and import at once, like the earlier graph: one box per layer or folder. Scroll to zoom, drag to move, point at a file to light up its connections, and click a file or line for details. **Only problems** hides the rest.
- Only the main arrows are drawn on the map; pointing at a box shows all of its arrows, with the number of imports, and says in words what it uses and what uses it.
- Imports to look at (new drift, broken layering, circular imports) and files with other problems are listed above the map.
- The map no longer loads a graph library from the internet, so the whole web UI works offline.

### Windows
- The install steps now make the `adre` command work in a new terminal; before, they never told Windows where to find it. The README also lists what to do for the usual errors.
- `python -m adre` works as well as `adre`.
- The "commit and push" command the web UI shows now runs in Windows PowerShell.
- File paths are written with `/` on Windows too, so folders, renames and baselines match those from macOS, Linux and the GitHub check. If you saved a baseline on Windows with an earlier version, save it again with `adre baseline`.
- File names and code with accents or symbols no longer break reading from Git, and **Reveal in File Manager** no longer reports an error after opening the folder.

## [0.5.0] - 2026-12-09

A redesigned web UI: one project page that answers first, a four-item menu, plain wording, a readable dependency graph and code snippets for findings. The stylesheet now ships with ADRE, so the UI works offline (except the graph library).

### Web UI: answer first
- **One project page.** Opening a project (the Review tab; `/dashboard` and `/review` are now the same page) starts with a large status: "Your changes keep the architecture" or "1 change breaks your architecture". Each finding says what happened, why it matters and how to fix it, with **Open in editor**, **Show code** and **Accept with reason**. Below come a slim setup bar (next step and its button), a picture of your layers with the ones a finding touches outlined, and the whole-project numbers (health score, problems that already exist, risky files, what was analyzed) folded under **Whole-project details**.
- **Simpler menu.** Four items: Projects, Review, Rules, Explore. Graph, Decisions, History (evolution) and Stability are tabs inside Explore. The project name and "checked 5 minutes ago" replace the raw timestamp in the header, and the menu fits on a phone.
- Without a saved baseline outside git, the page now asks you to save one (status 200) instead of returning 404.

### Dependency graph and code snippets
- **A graph you can read.** Layered projects are drawn one layer per row, top to bottom, so an import that skips or climbs a layer stands out; other projects are grouped by folder. The layout is fixed (no random shuffling between visits), and labels stay unique (`core/__init__.py`, not five `__init__.py`).
- **Accurate lines.** Only imports ADRE resolved to project files are drawn (the old fallback that drew outside packages as nodes is gone). New drift is red, imports that break the layering orange, circular imports amber (found from the graph itself, closing edge included), and imports used only for type checking or inside a function dashed.
- **Details on click.** Clicking a file shows its layer, what it imports and what imports it, and its findings; clicking a line shows the import in its code. Search for a file, show only problems, hide type-only imports, and open files in your editor from the panel.
- **Code snippets for findings.** Each finding now shows its code right away: line numbers, light syntax colouring for all supported languages, the offending import highlighted with a note under it ("Layer skipped: imports … · added in this change"), and lines your change added marked with `+` (compared with the last commit, or with the base branch on Review a branch).

### Web UI: plain language and offline
- **Plain wording.** Explore pages have plain titles and one-line explanations ("What to fix first", "How this project is built", "How the structure changed over time", "Stability"); jargon like "governance signal", "blast radius" and "Repeat Offenders" is gone, finding titles match the PR comment ("Layer skipped"), and the overview no longer says "detected as a insufficient".
- **One score.** Health (0–100) is the only score. Stability and swings between commits are shown as words (Steady / Some churn / Unsteady).
- **Works offline.** The stylesheet ships with the package (`adre/static/adre.css`, built by `scripts/build-css.sh`) instead of loading Tailwind from a CDN. Only the Graph tab still loads its graph library from the internet.
- Readable dates ("checked 5 minutes ago", `2026-12-07 20:41`), `~/` paths, higher-contrast grey text, and "Check again" instead of "Reanalyze".

## [0.4.0] - 2026-12-07

Start from the web UI: `adre` opens your browser with the projects on your computer listed.

### Start from the web UI
- **`adre` opens the web UI.** Typed on its own in a terminal, `adre` starts the web UI and opens your browser: on the current project when you are inside one, otherwise on the project list. `adre --help` (or `adre` with its output piped) still prints the command list.
- **Projects on this computer.** The home page lists git repositories with source code found in your home folder and the usual project folders (`~/Projects`, `~/code`, `~/Developer`, `~/src`, ...), each with a one-click **Open** button. On macOS, Desktop, Documents and Downloads are not searched automatically (that would trigger a system permission prompt); use **Choose a folder** for projects there.
- **Add the GitHub check in one click.** The project's checklist has an **Add the GitHub check** button that writes `.github/workflows/architecture.yml` (like `adre init`) and then shows the `git` command to commit and push it.

## [0.3.0] - 2026-12-06

Setup is one command and a push: no baseline is needed, `adre init` adds the pull-request check, and `adre ui` opens the web UI on your project.

### Simpler setup
- **No baseline needed.** Without a committed `.adre/baseline.json`, pull-request reviews learn the architecture from the base branch, and `adre review` / the web review learn it from the last commit (reviewing uncommitted changes). A committed baseline still takes precedence and pins the architecture. `BASELINE_REQUIRED` now only appears for a missing `--against` file or when the base branch cannot be analyzed.
- **`adre init`** shows the architecture ADRE sees and writes `.github/workflows/architecture.yml` (with `pull-requests: write`, `fail-on: high`, and `path:` for subfolder projects); `--baseline` also pins the architecture, `--force` replaces an existing workflow.
- **`adre ui`** (and `adre web`) opens the browser on the current project's dashboard and picks a free port when 8000 is taken; `--no-browser` and `--port` are available.
- **The web UI is part of the default install**: `pip install adre-cli`. `adre-cli[web]` still works.
- `adre` with no command prints a short getting-started list; `analyze`, `baseline`, `review` and `report` default to the current folder.
- The dashboard checklist follows the new flow: review, review a branch, add the GitHub check, optionally pin a baseline.
- The web UI's project list is stored per user (`~/.config/adre/`, or `ADRE_HOME`) instead of in the folder `adre web` was started from, projects whose folder no longer exists are hidden, and the old list is imported once. The UI serves a favicon and the server no longer prints a log line per request.

## [0.2.0] - 2026-12-06

Trust and adoption: large repositories are never reviewed partially without saying so, teams choose which severities fail the check, pull requests get one plain-language comment, and the web UI covers the whole workflow.

### PR comment
- The action keeps one comment on the pull request, updated in place on every push (found by a hidden marker). Each finding gets a plain-language explanation (what happened, why it matters, how to fix it) and a ready-to-paste `.adre/accepted.json` entry; warnings, accepted and stale exceptions are folded into collapsible sections. Clean PRs get no comment; fixed PRs see it flip to passed.
- Needs `permissions: pull-requests: write`. Without it, or on fork PRs, the comment is skipped with a warning and never changes the check result. New action inputs `comment` (default `true`) and `github-token`; CLI flags `--comment` and `--comment-file`.

### Severity threshold
- New `fail-on` setting: `--fail-on critical|high|medium|low|none` on `review`, `pr-review`, `pr-check` and `web`, the `ADRE_FAIL_ON` environment variable, or the action's `fail-on` input. Default `low` keeps today's behavior (every finding fails).
- Findings below the threshold are reported as warnings: a "Warnings" section in the check summary, `::warning` annotations, SARIF results with level `note`, `warnings` in JSON, a new `warning-count` action output, and a "Pass with warnings" verdict in the web UI. `none` reports everything and fails on nothing.

### Large repositories
- The source-file limit (default 5,000) is configurable with `--max-files N` on every analysis command, the `ADRE_MAX_FILES` environment variable, or the action's `max-files` input (`0` = no limit).
- When the limit cuts a project short, the CLI, PR check summary, workflow annotations, SARIF (`invocations[].toolExecutionNotifications`), JSON (`truncation`) and web review pages all say how many files were left out.
- New PR status `INCOMPLETE` (exit 4): a pull request that changes a source file past the limit no longer passes silently; the check lists the unreviewed files.

### Web UI
- **Accept with reason** on each drift finding (working-tree and branch review) writes the narrowest matching entry to `.adre/accepted.json`, with the reason you give. Existing settings and entries are kept, duplicates are skipped, and an invalid file is never overwritten.
- **Get started** checklist on the dashboard: save the baseline, commit it, review your changes, review a branch, and add the GitHub Action (with a ready-to-copy workflow). Steps tick off from the repository state, and the checklist disappears once everything is set up.
- **Rules** page: a visual editor for `.adre/architecture.json`. It drafts layers from the inferred architecture, supports reordering, strict layering and forbidden dependencies, and previews the files each layer claims, unassigned files, and current dependencies that would break the rules. Invalid rules are never written.

## [0.1.0] - 2026-12-06

First public release.

### Drift review
- Learns layers, dependency directions, persistence boundaries and cycles from the code and saves them as `.adre/baseline.json`.
- `adre pr-review` compares the pull request head with its base commit (renames detected with `git diff -M`) and reports only drift the pull request adds: layer skips, reversed dependencies, unexpected cross-layer dependencies, repository bypasses and new import cycles.
- Cycles are tracked as groups of files that import each other at load time; type-only (`TYPE_CHECKING`, `import type`) and function-local imports do not count.
- Optional declared architecture in `.adre/architecture.json`: ordered layers, strict mode and forbidden dependencies, including indirect (chain) violations. Read from the base commit in pull requests.
- Accepted exceptions with reasons in `.adre/accepted.json`, with stale-entry detection and optional `fail_on_stale`.

### Languages
- Python, JavaScript/TypeScript (multi-line imports, tsconfig/jsconfig `baseUrl` and `paths`), Java, Kotlin and Go.

### Integrations
- GitHub Action (`uses: christiangebru/architect-reviewer@v0.1.0`) with job summary, inline annotations and step outputs.
- `--format json` and `--sarif PATH` output for other CI systems and GitHub code scanning.
- Installable package `adre-cli` with the `adre` command; the CLI has no dependencies. Optional local web UI with `pip install "adre-cli[web]"` and `adre web`.

### Web UI
- Review results match `adre review` (shared `adre.core.review`): declared rules, accepted exceptions and stale entries are shown.
- New **Review a branch** page runs the pull-request review for the checked-out branch.
- Local-only guard (Host check, fetch-metadata check) and token-protected POST forms for every state-changing action.

### Changed before release
- Config directory renamed from `.architect/` to `.adre/`, and the command from `architect` to `adre`.
