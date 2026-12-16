# ADRE — Architecture Drift Review Engine

ADRE learns how your code is layered and catches changes that break it, on your machine and on every GitHub pull request.

## Get started

You need Python 3.9 or newer. Open a terminal and copy these lines one at a time.

**1. Install (one time)**

macOS / Linux:

```bash
python3 -m venv ~/.adre && ~/.adre/bin/pip install adre-cli
echo 'export PATH="$HOME/.adre/bin:$PATH"' >> ~/.zshrc   # use ~/.bashrc if your shell is bash
```

Windows (in **PowerShell**, not Command Prompt):

```powershell
py -m venv "$HOME\.adre"
& "$HOME\.adre\Scripts\python" -m pip install adre-cli
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$HOME\.adre\Scripts", "User")
```

The last line lets Windows find the `adre` command.

Then close the terminal and open a new one.

**2. Start**

```bash
adre
```

Your browser opens ADRE with a list of the projects on your computer: click **Open** next to one. Not listed? Click **Choose a folder**.

Run `adre` inside a project folder and it opens that project straight away. To add the automatic check to your GitHub pull requests, click **Add the GitHub check** on the project's page, then commit and push the file it adds.

**Other commands**

| Command | What it does |
|---|---|
| `adre` | Opens ADRE in your browser (Ctrl+C in the terminal stops it) |
| `adre --help` | Shows the menu of commands |
| `adre review` | Checks your uncommitted changes in the terminal |
| `adre init` | Adds the automatic check to GitHub pull requests (one time per project; then commit and push the file it creates) |

**Update later:** `~/.adre/bin/pip install --upgrade adre-cli` (Windows: `& "$HOME\.adre\Scripts\python" -m pip install --upgrade adre-cli`).

**Problems on Windows?**

| PowerShell says | Do this |
|---|---|
| `py` is not recognized | Install Python from [python.org](https://www.python.org/downloads/), open a new PowerShell and repeat step 1 |
| `adre` is not recognized | Close **all** terminal windows (and VS Code, if you use its terminal) and open a new one. Still not? Start it with `& "$HOME\.adre\Scripts\python" -m adre` |
| Access is denied, or the app was blocked | Start it with `& "$HOME\.adre\Scripts\python" -m adre` |

---

**Zero-config architecture guardrails for pull requests.** ADRE learns the architecture your repository already follows, then fails a pull request only when *that pull request* breaks it: a controller reaching past the service layer into a repository, a reversed dependency, direct database access outside the persistence layer, a new import cycle.

- **No rules to write, nothing to save.** Layers and dependency directions are learned from your main branch on every pull request. You can commit a baseline to pin them, but you don't have to. If you do want rules, declare them in `.adre/architecture.json`, and they are enforced even where inference finds nothing.
- **Only new drift.** The PR head is compared with its base commit, renames included, so existing debt and unrelated files never fail a PR.
- **Deterministic and explained.** Every finding names the changed import, the established path it breaks, the evidence and a confidence. No LLM in the loop.
- **Built for CI.** One GitHub Action step, annotations on the offending line, SARIF for code scanning, JSON for everything else. The analysis engine has no dependencies, so the Action needs no install step.
- **Python, JavaScript/TypeScript, Java, Kotlin and Go.**

## Add ADRE to GitHub pull requests

```
cd your-project
adre init        # shows the architecture ADRE sees and adds the pull-request check
git add .github/workflows/architecture.yml && git commit -m "Add ADRE" && git push
```

That's all. Every pull request now gets a check that fails on new architecture drift and one comment explaining each finding and how to fix it.

### How it compares

| | Rules required | Gates PRs on new drift only | Indirect (chain) violations | Languages |
|---|---|---|---|---|
| **ADRE** | No (optional declared rules) | Yes, against the base commit | Yes, for declared layers | Python, JS/TS, Java, Kotlin, Go |
| SonarQube architecture (2025+) | Yes, intended architecture | Through quality gates | Not documented | Java, C#, JS/TS, Python |
| import-linter | Yes, contracts | No (whole-repo check, ignore list) | Yes | Python |
| Tach | Yes, module config | No (whole-repo check) | Not documented | Python |
| dependency-cruiser | Yes, rules | With a known-violations baseline | Via rules | JS/TS |
| ArchUnit | Yes, tests in code | With frozen violation stores | Via rules | Java/JVM |

ADRE is the option for teams that want guardrails on day one without writing an architecture spec first, and that review many AI-assisted pull requests. See [ROADMAP.md](ROADMAP.md) for what is next.

---

## Core workflow

```
Repository
    → parse and graph
    → ArchitectureBaseline
    → save accepted baseline
    → review later changes / pull requests
    → evidence-backed drift
```

If a repository establishes:

`Controller → Service → Repository → Database`

and a change introduces:

`Controller → Database`

the reviewer reports architectural drift with the changed edge, the established path, evidence, and confidence.

---

## Supported languages

- Python (AST)
- JavaScript / TypeScript (import analysis, including multi-line imports, `tsconfig.json` / `jsconfig.json` `baseUrl` and `paths` aliases, and ESM `./x.js` imports of `x.ts` sources)
- Java and Kotlin (`package`/`import` analysis: fully qualified, static and wildcard imports, Kotlin aliases and top-level functions; JPA, Hibernate, JDBC, Spring Data and similar imports count as database access)
- Go (import paths inside the module from the nearest `go.mod`; an import depends on every non-test file of that package; `database/sql`, GORM, pgx, sqlx and similar count as database access)

Python `from package import module` resolves to the submodule file, including namespace packages without `__init__.py`.

Unsupported languages are counted and skipped. Repository source is never executed.

---

## Install

```
pip install adre-cli
```

This includes the web UI. The analysis engine itself uses only the Python standard library, which is why the GitHub Action needs no install step.

To install an unreleased version from GitHub: `pip install "git+https://github.com/christiangebru/architect-reviewer@main"`.

This installs the `adre` command (the package is `adre-cli` because `adre` is taken on PyPI). From a source checkout, `./bin/adre` runs the same CLI without installing anything.

## CLI

Analyze current code (does not save a baseline):

```
adre analyze ./my-repository
adre analyze ./my-repository --select src/controllers
```

Set up a repository (prints the architecture, writes `.github/workflows/architecture.yml`; `--baseline` also pins today's architecture):

```
adre init
```

Check your uncommitted changes. Without a saved baseline, ADRE learns the architecture from the last commit; with one, it compares against the baseline:

```
adre review
adre review ./my-repository --against .adre/baseline.json
```

Optionally pin today's architecture, so that drift merged later cannot quietly become the new normal:

```
adre baseline
```

This writes `.adre/baseline.json`. Commit that file on the default branch. A committed baseline is also required outside git.

Open the web UI (opens your browser on this project's dashboard; picks a free port if 8000 is taken; binds to 127.0.0.1):

```
adre ui
adre ui ./my-repository --port 9000 --no-browser
```

`adre web` is the same command.

The web UI gives the same answers as the CLI: **Review against baseline** runs exactly what `adre review` runs (baseline, declared rules, accepted and stale exceptions), and **Review a branch** runs the same pull-request review as the GitHub Action for the checked-out branch against a base you choose. On either page, **Accept with reason** records an intentional crossing in `.adre/accepted.json` (commit it so CI accepts it too). New repositories get a **Get started** checklist on the dashboard: review your changes, review a branch, add the GitHub check, and optionally pin the architecture with a baseline. The **Rules** page edits `.adre/architecture.json` visually: it starts from the layers ADRE found, lets you reorder, rename and add layers, turn on strict layering and add forbidden dependencies, and previews which files each layer claims and which current dependencies would break the rules before you save.

It only answers on localhost. Requests with another `Host` header or that the browser marks as cross-site are refused, and every action that changes something (saving a baseline, cloning or registering a repository, pinning, opening your editor) is a POST carrying a per-process token, so other websites cannot trigger them. Binding to another interface with `--host` prints a warning.

Review a pull request (current checkout is HEAD):

```
adre pr-review <base-sha-or-branch> HEAD
adre pr-check origin/main HEAD
```

Statuses:

- `PASS` (exit 0) — no new drift
- `DRIFT` (exit 2) — new architectural drift in the PR
- `INCOMPLETE` (exit 4) — the PR changes a source file that was not analyzed because the project has more source files than the file limit (see below)
- `BASELINE_REQUIRED` (exit 3) — the `--against` baseline file does not exist, or there is no saved baseline and the base branch could not be analyzed
- `BASELINE_INVALID` (exit 1) — baseline could not be loaded
- `ERROR` (exit 1) — git or analysis failure

**Which findings fail.** By default every finding fails the review. Set a threshold with `--fail-on critical|high|medium|low|none` (on `review`, `pr-review`, `pr-check` and `web`), the `ADRE_FAIL_ON` environment variable, or the action's `fail-on` input. Findings below it are still reported, as warnings (job summary, `::warning` annotations, SARIF level `note`, `warnings` in JSON), but do not fail. Severities: a new cycle is `critical`; layer skips, reversed layer dependencies, repository bypasses and declared-rule violations are `high`; an unexpected (inferred) dependency is `medium`. `--fail-on high` therefore keeps every proven violation blocking and turns inferred findings into warnings; `none` is an advisory mode for the first weeks of adoption.

**File limit.** ADRE analyzes at most 5,000 source files by default, in a stable (sorted) order. When a project has more, every output says how many files were left out, and a pull request that changes one of them gets `INCOMPLETE` instead of `PASS`. Raise the limit with `--max-files N` (any command), the `ADRE_MAX_FILES` environment variable, or the action's `max-files` input; `0` means no limit.

`pr-review` uses `.adre/baseline.json` from the base commit as the accepted architecture model (layers, directions, established paths) when one is committed, and otherwise learns that model from the base commit itself. It always analyzes the base commit in a throwaway clone to decide what is new. Only dependencies, cycles, and database imports that the PR adds relative to the base tree are reported. As a result:

- problems that already exist on the base branch are not blamed on the PR, even if they were merged after the baseline was saved
- renamed or moved files (detected by `git diff -M`) do not count as new dependencies

If the base tree cannot be analyzed, the review falls back to comparing against the saved baseline's own edges and says so in the output.

---

## GitHub Actions

ADRE ships as a GitHub Action. Add it to any repository:

```yaml
name: Architecture
on:
  pull_request:

permissions:
  contents: read
  pull-requests: write   # lets ADRE keep one explanatory comment on the PR

jobs:
  drift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # the base commit and merge base must exist
      - uses: christiangebru/architect-reviewer@v0.5.0  # or @v0 for the latest 0.x, or a commit SHA
        with:
          path: .                 # project directory inside the repository
```

The action compares the checked-out PR tree with the base commit, using `.adre/baseline.json` from the base commit as the accepted architecture if one is committed (otherwise the architecture learned from the base commit), and fails the job on new drift. It writes the check summary to the job summary, adds an inline annotation on each finding (repository-relative paths, so projects in subdirectories work), and sets outputs `status`, `drift-count`, `warning-count`, `accepted-count` and `sarif-file`.

| Input | Default | |
|---|---|---|
| `path` | `.` | Project directory to analyze |
| `base` | PR base SHA | Base commit or ref |
| `head` | `github.sha` | Checked-out commit |
| `baseline` | base commit's `.adre/baseline.json` | Baseline file |
| `sarif-file` | (none) | Also write SARIF 2.1.0 here |
| `max-files` | `5000` | Most source files to analyze; `0` = no limit |
| `comment` | `true` | Keep one ADRE comment on the PR, updated on every push; `false` to turn off |
| `fail-on` | `low` | Lowest severity that fails: `critical`, `high`, `medium`, `low`, or `none` (report only) |
| `python-version` | `3.12` | Python used to run ADRE |
| `setup-python` | `true` | `false` uses the runner's Python |

**PR comment.** With `pull-requests: write`, the action keeps a single comment on the pull request and edits it on every push instead of adding new ones. Each finding is explained in plain language (what happened, why it matters, how to fix it) with a ready-to-paste `.adre/accepted.json` entry for intentional crossings; warnings, accepted and stale exceptions are folded away. A clean PR gets no comment; a PR whose findings were fixed sees the comment flip to passed. Without the permission, or on pull requests from forks (read-only token), the comment is skipped with a warning and the check result is unchanged. Outside the action: `adre pr-review … --comment` (uses `GITHUB_TOKEN`) or `--comment-file comment.md` to get the markdown.

To show findings in GitHub code scanning, write SARIF and upload it even when the check fails (needs `security-events: write`; private repositories need GitHub Advanced Security):

```yaml
      - uses: christiangebru/architect-reviewer@v0.5.0
        id: adre
        with:
          sarif-file: adre.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always() && steps.adre.outputs.sarif-file != ''
        with:
          sarif_file: adre.sarif
          category: adre
```

No baseline is needed: without one, the action learns the architecture from the base branch of each pull request. To pin today's architecture instead, commit a baseline on the default branch:

```
adre baseline
git add .adre/baseline.json
git commit -m "Save architecture baseline"
```

`.adre/baseline.json` and `.adre/accepted.json` are meant to be committed. `.adre/parse-cache.json` stays local and is gitignored.

`pr-review` analyzes the current checkout. In CI that is the pull request merge commit (`github.sha`). Locally, check out the PR head first.

Machine-readable output for other CI systems:

```
adre pr-review origin/main HEAD --format json
adre pr-review origin/main HEAD --sarif adre.sarif
```

---

## What counts as drift

Drift is a **new** relationship that contradicts the accepted ArchitectureBaseline.

Typical drift:

- a presentation module skipping an established service/repository path
- a module reversing an established dependency direction
- a new circular dependency: a file joining a group of files that import each other at load time, or two such groups merging
- direct database access after a repository/persistence boundary was established

Not drift:

- problems that already exist in the saved baseline
- documentation, config, or test-only changes
- imports of standard library or third-party packages
- utility/shared imports that are not established layer boundaries
- a repository that never demonstrated a layered architecture in the first place

---

## Accepting an intentional crossing

Record intentional exceptions in `.adre/accepted.json` instead of re-saving the whole baseline:

```json
{
  "accepted": [
    {
      "from": "controllers/admin_controller.py",
      "to": "repositories/*",
      "type": "layer_skip",
      "reason": "Admin bulk export reads repositories directly (ARCH-12)."
    }
  ]
}
```

- `from` and `to` are glob patterns over project-relative paths (`*` also matches `/`). `to` defaults to `*`.
- For `repository_bypass`, `to` matches the database module, e.g. `sqlite3`. For `cycle`, `from` must match every file that joined the cycle group and `to` matches any file in it.
- `type` is optional: one of `layer_skip`, `layer_violation`, `unexpected_dependency`, `repository_bypass`, `cycle`, or a list.
- `reason` is required.
- Entries that no longer match any dependency, database import or cycle group are listed as **stale** in `review` and in the PR check. Add `"fail_on_stale": true` next to `"accepted"` to make stale entries fail the check, so old exceptions cannot quietly hide a future regression.

`review` and `pr-review` read the file from the checked-out tree, so a pull request can accept its own crossing. That change is part of the PR diff, the check summary lists every accepted finding with its reason, and it calls out PRs that edit `accepted.json`. Protect `.adre/` with CODEOWNERS if exceptions need a specific reviewer. An invalid file fails the check rather than being ignored.

## Declaring the intended architecture

Inference needs repeated structure to work. To state the architecture you want, add `.adre/architecture.json`:

```json
{
  "layers": [
    {"name": "presentation", "paths": ["src/controllers/*", "src/routes/*"]},
    {"name": "application", "paths": ["src/services/*"]},
    {"name": "data", "paths": ["src/repositories/*"]}
  ],
  "strict": false,
  "forbidden": [
    {"from": "src/services/*", "to": "src/vendor_sdk/*", "reason": "Call vendors through the gateway."}
  ]
}
```

- Layers are listed top to bottom. A layer may import layers below it, never one above it, **directly or through a chain of other modules** (`indirect_violation`). With `"strict": true` a layer may only import the next layer down.
- `forbidden` rules ban specific dependencies. Paths are glob patterns over project-relative paths; a file belongs to the first layer that matches it.
- Declared rules work with or without a saved baseline. Without one, `review` checks every current dependency and `pr-review` checks what the PR adds.
- `pr-review` reads the rules from the **base commit**, so a pull request cannot loosen the rules it is checked against; a PR that edits them gets a note that the change applies after merge. Exceptions for a single PR still go in `accepted.json`.
- Declared findings replace inferred findings for the same import.

---

## Incremental analysis

Unchanged files are reused from `.adre/parse-cache.json` by content hash. Changed and added files are reparsed. The accepted baseline and the parse cache are separate files. `analyze` never overwrites the accepted baseline.

---

## Limitations

- Architecture is inferred from observed structure, not from preferred styles such as MVC or DDD.
- Framework apps that use an ORM from routes/views are not assumed to have a repository boundary.
- Generic folder names such as `core`, `lib`, `app`, and `src` are not treated as architecture layers by themselves.
- Test, example, vendor, generated, migration, and docs directories are skipped so they do not distort the baseline.
- Layer roles come from folder and file names. An ambiguous folder (`queries`, `commands`, `models`, `schemas`, `entities`, `handlers`, `interfaces`) inside a layer folder with a different role takes that outer role: `app/db/queries/` is data, `app/api/schemas/` is presentation. On its own, `queries/` is still application.
- Database access means importing a driver or ORM package. Relative imports and imports that resolve to a project file (a local `pg.py`) are not database access.
- GitHub annotations include a line number only when the parser recorded one. Missing lines are not invented.
- Incremental reuse is parse-level; the graph and findings are still rebuilt from the mixed index.
- C#, Ruby, PHP, Rust and Swift are not parsed yet. Java same-package references need no import, so they are not visible. Go `replace` directives are not followed.
- Indirect violations are checked for declared layers only, and are skipped when a single comparison adds more than 500 new dependencies.
- Only relative `extends` in `tsconfig.json` are followed; aliases defined in an npm-package base config are not resolved. Workspace package names (`@org/pkg` resolved through `node_modules` symlinks) are not resolved either.
- Changing the analyzer version changes which edges are detected. `pr-review` analyzes both trees with the same version, so this is safe there; re-save the baseline before using `review` against an older baseline.
- There is no LLM layer. Findings are deterministic and evidence-backed.
- Cycles are detected on the import-time graph only. Imports inside `if TYPE_CHECKING:`, TypeScript `import type` / all-`type` named imports, function-local imports, and dynamic `import()` still count as dependencies for layer drift, but cannot form a cycle.
- Cycles are tracked as groups of files that import each other (strongly connected components). A new import between files already in the same group is not new drift; a file joining a group is.
- Intentional load-time cycles, such as the Flask pattern of importing routes at the bottom of a package `__init__.py`, are still reported. If they already exist in the baseline or on the base branch they are not new PR drift.

---

## Development

The CLI and engine use only the Python standard library (3.9+). All code lives in the `adre` package; FastAPI and Uvicorn are only needed for the optional web UI (`adre/web.py`, extra `web`).

```
pip install -e .      # same as: pip install -r requirements.txt
python3 -m unittest discover
```

Web UI tests are skipped when FastAPI is not installed. CI runs the suite on Python 3.9 and 3.12, and this repository checks its own pull requests with its own action against its committed baseline.

---

## Status

Active product. The architecture baseline and PR review path are the source of truth for drift.

---

## License

Apache License 2.0. See [LICENSE](LICENSE).
