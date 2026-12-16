# Agent Instructions

**Read [`DEVELOPMENT.md`](DEVELOPMENT.md) before changing anything.** It is the single source of truth for building, testing,
the changelog and the documentation. This file only lists the rules agents break most often and the agent-specific ones; where it
seems to disagree with `DEVELOPMENT.md`, `DEVELOPMENT.md` wins.

## Rules That Are Easy to Miss

* **No code in Markdown.** Never write code into `docs/docs/**/*.md` or `README.md`. Put it in a region of an example test and
  include it with `--8<-- "File.kt:region-id"` ([Documentation](DEVELOPMENT.md#documentation)). This includes YAML excerpts.
* **Changelog.** Every user-visible change gets a `CHANGELOG.md` entry under `## NEXT`, breaking ones marked `(**breaking**)`
  ([Changelog](DEVELOPMENT.md#changelog)). Edit the root file, never `docs/docs/CHANGELOG.md` (a generated copy). Keep entries
  concise: the migration guide explains breaking changes, the changelog only lists them. When they disagree, the code decides.
* **Wire format.** A change of `AttestationChallenge`'s shape or semantics needs a new version
  ([Changing the Wire Format](DEVELOPMENT.md#changing-the-wire-format)). Clients in the field do not update themselves.
* **Defaults are API.** Changing a default can make a back-end accept attestations it used to reject, or the reverse. Never change
  one in passing.
* **`internal` constructors taking Java types and `internal` functions with a `@JvmName` are public API** for Java callers ([Common
  Code and Java Callers](DEVELOPMENT.md#common-code-and-java-callers)). Don't remove or rename them because nothing in Kotlin uses
  them.
* **No JVM-only extensions on common classes.** Members with Java types come from an `expect` supertype, so that callers need no
  import.
* **No `runCatching`** in examples or docs; use KmmResult's `catching { }` / `catchingUnwrapped { }`.
* **Tests** use `matrixSuite`.
* **Annotations** in example code: `/* (n)! */` at the start of the line, and the annotated line indented four spaces less than its
  code requires ([Documentation Examples](DEVELOPMENT.md#documentation-examples)).
* **Migration guide:** legacy snippets live only in `docs/migration-legacy` (pinned to 1.2.0, no `mavenLocal()`); tab pairs are
  equivalent; no assertions there.

## Verifying Your Change

Run the cheapest checks that cover what you touched:

| Touched | Run |
| --- | --- |
| _Warden Supreme_ verifier or common | `./gradlew :supreme-verifier:jvmTest :supreme-common:jvmTest` |
| _Warden makoto_ | `./gradlew :makoto:jvmTest` |
| _Warden roboto_ | `./gradlew :roboto:jvmTest` |
| Example code or regions | the module's tests with `--tests 'examples.*'`, and `python3 -I docs/tools/check_docs_snippets.py` |
| Manual pages | the snippet checker, then `mkdocs build --strict` in `docs/` (after one `./gradlew mkDocsPrepare`) |
| `docs/migration-legacy` | `./gradlew migrationLegacyExamples` |

* Without the private test data, set `NO_PRIVATE_TEST_DATA=true`.
* Never put docs tasks and full test tasks in one Gradle invocation: the docs tasks filter the tests that run.
* iOS simulator and Android device runs are slow. Run them only when you changed platform-specific code.

## Working in This Repository

* Don't commit, push or publish unless asked. Never push to `main` or `development` directly.
* Never commit, quote or upload debug statements or other attestation data from real devices. They contain personal data.
* Leave untracked files you didn't create alone (local configuration, planning notes, collected data).
* `dependencies/` holds Git submodules that the build patches. They show up as modified; leave them that way.
