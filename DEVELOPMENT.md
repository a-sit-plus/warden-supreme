# Development

This document is the single source of truth for working on _Warden Supreme_: how to build and test it, what goes into the
changelog, and how we write documentation. [`AGENTS.md`](AGENTS.md) and [`CLAUDE.md`](CLAUDE.md) refer to it.

## Building

* Build tool: Gradle
* Android build tools are required
* An Apple host is required for Apple targets and tests

Then:

* Clone recursively
* The test suite contains test data that sadly cannot be made public. Hence:
    * Either add a file `supreme/common/src/jvmTest/resources/DebugStatements.csv` with collected debug statements
    * Or set the environment variable `NO_PRIVATE_TEST_DATA` to `true`
* To publish locally: `publishAllpublicationsToMavenLocal`
* See [Project Structure](docs/docs/integration/structure.md) for which module does what

**Never commit, quote or upload private test data.** Debug statements contain personal data and the configuration of real
services.

## Changing the Wire Format

If you change behaviour in a breaking way or `AttestationChallenge` changes shape:

* Bump `AttestationChallenge.CURRENT_VERSION`
* Add a factory method for the new version to `AttestationChallenge`'s companion. Each factory emits exactly its own version
* Add a matching `ChallengeVersion` entry in the verifier
* Keep the older factories, since deployments pick the version by the oldest client they must support
* Update [Challenge Versions and Client Compatibility](docs/docs/integration/supreme.md#challenge-versions-and-client-compatibility)
  and the table in the [migration guide](docs/docs/migration.md#challenge-versions)

## Common Code and Java Callers

_Warden makoto_ and the _Supreme_ verifier target only the JVM, but their `commonMain` must not use JVM API. The compiler enforces this
only if there is a second target, so CI adds one:

```shell
./gradlew -Pwarden.checkCommonCode=true :makoto:compileCommonMainKotlinMetadata :supreme-verifier:compileCommonMainKotlinMetadata
```

Back-ends on the JVM pass Java types to common classes: JCA keys and certificates, `java.time`, `BigInteger`. There are two ways to add
such API without turning it into extensions:

* **Functions and properties** come from a supertype. A common class inherits from an `expect sealed class` or
  `expect sealed interface`, which is empty in common code and on iOS. The `actual` one on the JVM has the members. Kotlin and Java
  find them on the class itself, without imports. This also works for interfaces and companion objects, whose `invoke` replaces a
  constructor for Kotlin callers. See `JavaApi.kt` in _Warden roboto_, _Warden makoto_ and the _Supreme_ verifier, and
  `AttestationConfigurationYaml.kt` in `supreme-common`.
* **Constructors** cannot be inherited. `JavaInterop.kt` declares placeholders for Java types, which are type aliases of the real ones
  on the JVM. Constructors taking them are `internal`: Java can call these, Kotlin does not see them.

Members with an explicit `@JvmName` may be `internal` as well, to offer something to Java callers only. Their Kotlin name is the Java
name with the suffix `ForJava`. Names follow one rule: **a method that blocks where Kotlin has a suspending function is called
`…Blocking`**, in Java and in Kotlin. Everything else keeps its Kotlin name, including methods that return a `CompletableFuture`. 1.2 had
blocking methods without the suffix. They are deprecated, and a future release hides them from Java.

Some cases need more care:

* The JVM cannot tell a `List` of JCA certificates from a `List` of _Signum_ certificates. If both overloads have the same parameter
  order, the JCA one takes a `Collection`. Existing calls passing a list still compile.
* Interfaces support neither `@JvmName` nor `@JvmOverloads`, so the previous point is the only way to keep such overloads apart there.
* A static method of an interface must be a public `@JvmStatic` member of its companion object, declared in common code. That is why
  the placeholder `JavaClock` of the _Supreme_ verifier is public. Don't make others public without such a reason.

Kotlin code never uses the API meant for Java only, so it needs tests in Java: `RobotoFromJava`, `MakotoFromJava`, `JavaInteropTest`, and
`SupremeConfigurationFromJava`. `JavaTypesFromKotlinTest`, `MakotoJavaTypesTest` and `SupremeJavaTypesTest` live in packages of their
own, so they stop compiling if Kotlin callers suddenly need an import.

## Changelog

* Every user-visible change gets an entry in `CHANGELOG.md` under `## NEXT`. Breaking changes are marked `(**breaking**)`.
* Edit the root file. `docs/docs/CHANGELOG.md` is a generated copy.
* Be complete, but concise: say what changed and what to use instead. Why and how belongs into the
  [migration guide](docs/docs/migration.md) or the manual.
* A change of a default or of runtime behaviour is a breaking change, even if everything compiles.

## Documentation

The manual is an [MkDocs Material](https://squidfunk.github.io/mkdocs-material/) site in `docs/`, published to
<https://a-sit-plus.github.io/warden-supreme/> together with the Dokka API docs.

### The Golden Rule: No Code in Markdown

**Code never appears verbatim in the manual or the README.** Every code block is included from a named region of a compiled
source, so an API change that breaks an example breaks the build instead of silently rotting the docs.

* A fence in `README.md` or `docs/docs/**/*.md` contains nothing but `--8<--` include lines:

  ````markdown
  ```kotlin
  --8<-- "Readme-Verifier-min.kt:minimal-verifier"
  ```
  ````

* The include path is relative to one of the directories under `pymdownx.snippets` → `base_path` in `docs/mkdocs.yml`. The
  region id follows the colon.
* This includes configuration excerpts: a YAML snippet is loaded by a test, like any other example.
* No Gradle or Maven dependency fences either. Coordinates go inline or into a table, without a version number that drifts.
* Exempt are shell commands (`bash`, `shell`) and excerpts of plists and entitlements (`xml`), because nothing in this build
  could run them. `CHANGELOG.md` is exempt as well; it is not a manual page.

### Documentation Examples

| Directory | Holds | Checked by |
| --- | --- | --- |
| `supreme/verifier/src/jvmTest/kotlin/examples` | Back-end, configuration, the current side of the migration guide | `:supreme-verifier:jvmTest` |
| `supreme/verifier/src/jvmTest/java/examples/javaapi` | Java back-ends | `:supreme-verifier:jvmTest` |
| `supreme/config-spring/src/test` | Spring Boot and Spring Web | `:config-spring:test` |
| `serverside/roboto/src/commonTest/kotlin/examples` | Multiplatform verification | `:roboto:jvmTest` |
| `utils/generator/src/test/kotlin/examples` | Attestation generator | `:generator:test` |
| `supreme/client/src/commonTest/kotlin/examples` | Kotlin clients, compile-only: attesting a key needs a real device | `:supreme-client:compileAndroidDeviceTest` |
| `iosTest/WardenTest/WardenTest/DocsExamples.swift` | Swift client, compile-only for the same reason | building the demo app (`ios-demo.yml`), not part of the docs build |
| `docs/migration-legacy` | The old side of the migration guide | `migrationLegacyExamples` |

* **Package:** Kotlin examples live in `examples.docs` or below. The docs tasks only run tests whose name starts with
  `examples.`
* **Regions:** mark the shown part with `// --8<-- [start:<id>]` and `// --8<-- [end:<id>]` (`#` instead of `//` inside YAML). Ids
  are globally unique and say what they show (`config-fixed-clock`, `swift-pinning`, `migration-…`, `legacy-…`).
* **What goes inside a region:** only what a reader should copy. Fixtures stay above the region, assertions below it.
* **Every example that can run asserts its documented behaviour**, so a passing test means the manual is right.
* **Annotations:** write them as a `/* (n)! */` comment at the **start** of the line, never at its end (`# (n)` at the end of
  the line in YAML, which has no other way). The page follows the fence with a numbered list of as many items as there are
  markers.
* **Annotation indentation:** a rendered marker takes four columns. So an annotated line is indented **four spaces less** in
  the source than its code requires. Don't let the IDE reformat examples.
* **Listing all annotations:** readers can open only one annotation at a time. Wrap the fence and its list in
  `{% call annotated() %}` and `{% endcall %}` to repeat the list in a collapsed box below the code. The box states the number of
  annotations.
    * Use it where the annotations are worth reading in one go: they explain a sequence, serve as a lookup table, or are too long
      for a popup.
    * Don't use it for four or fewer annotations, or for annotations that only label steps.
    * Comparison tabs are the exception: use it there, whatever the number, if the annotations explain how the two versions differ beyond
      what the code shows. Then both tabs get a box.
    * Both tags start at column 0, even if the fence is indented. The page needs
      `{% from 'annotations.jinja' import annotated %}` at the top. The macro lives in `docs/macros`.
* **Generated examples:** `ConfigGen.kt`, `GeneratorConfigGen.kt` and `DebugStatements.kt` write to `docs/docs/examples`, which is
  not checked in. Pages include these files as a whole.
* Never change an existing region to suit a new page in a way that breaks the page using it. Add a new region. Delete
  regions no page uses anymore.

### Migration Guide

`docs/docs/migration.md` compares the last 1.x release with the current API in content tabs: `=== "Warden Supreme 1.2"` first, then
`=== "Warden Supreme 2.0"`.

* Legacy examples live in the standalone build `docs/migration-legacy` (region ids `legacy-…`). It resolves the released
  _Warden Supreme_ 1.2.0 from Maven Central. It must never include the root build or use `mavenLocal()`. `LegacyGuardTest` fails if
  the build accidentally resolves current sources; never weaken it.
* Both tabs of a pair do the same with the same data, and look alike. No assertions in either tab. The example files on both
  sides mirror each other, so change them together.
* The guide has two audiences: people, and the coding assistants they hand the migration to. So it states everything
  outright: the fate of every old name (**Breaks**, **Deprecated**, **Compiles**) and every behaviour change the compiler does not
  catch. It never relies on an IDE quick fix. Keep the folded box "For LLMs and agents" in step when the structure
  of the page changes.

### Release Announcement

`docs/docs/announce.md` introduces the latest major release. It is not part of the navigation; the banner on every other page
links to it. The banner is configured in `docs/mkdocs.yml` under `extra.announcement`. Change its text for each release, so that
readers who dismissed the previous banner see the new one, or remove the block to switch the banner off.

### Gradle Tasks

| Task | What it does |
| --- | --- |
| `checkDocsSnippets` | Runs `docs/tools/check_docs_snippets.py`: fails on verbatim code, unknown, ambiguous or unused regions, annotation lists that do not match, and links named "here". |
| `migrationLegacyExamples` | Builds and tests `docs/migration-legacy`. |
| `mkDocsPrepare` | Both of the above, runs all examples, and generates the API docs, SBOM pages, JSON schemas and example files. |
| `mkDocsBuild` | `mkDocsPrepare` plus `mkdocs build --strict`. |
| `mkDocsSite` | `mkDocsBuild` plus social cards, for publishing. This is what CI runs. |

The docs tasks restrict the test tasks they depend on to `examples.*`. Don't combine them with a full test run in one Gradle
invocation.

### Building the Manual Locally

`mkdocs` must be on the `PATH` of the Gradle daemon:

```shell
python3 -m venv ~/.venvs/mkdocs && source ~/.venvs/mkdocs/bin/activate
pip install 'mkdocs-material[imaging]==9.5.40' mkdocs-macros-plugin==1.3.7 mkdocs-open-in-new-tab
brew install cairo freetype libffi libjpeg libpng zlib   # for social cards
export DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib
./gradlew mkDocsBuild
(cd docs && mkdocs serve)      # live preview, after one mkDocsPrepare
```

For text-only changes, after one `mkDocsPrepare`, running `python3 -I docs/tools/check_docs_snippets.py` and
`mkdocs build --strict` in `docs/` is enough.

Pages are Jinja templates. `{{ links.… }}` inserts a link from `extra.links` in `docs/mkdocs.yml`; any other
double braces need escaping.

### Writing Style

The manual should read as one voice. Before editing a page, read it and one or two neighbouring pages. Older pages do not
follow every rule below yet. When you touch a section, bring it in line.

The voice is that of the people who built _Warden Supreme_, explaining it to a colleague: "we" for the authors, "you" for the
reader. It is opinionated where we have an opinion, and it says why. The base is plain prose, neither a specification nor
a show.

* **Tone:** direct and confident. Short paragraphs (1–4 sentences), one idea each, active voice ("the verifier checks the
  nonce", not "the nonce is checked").
* **Wit is rare and earned.** A wry remark belongs where a vendor's creativity or a design choice earns it, about one per
  section at most. Wit never obscures a fact, never replaces an explanation, and never makes an unbacked claim. Emoji and
  "magic" are out.
* **No stock phrases.** Formulaic emphasis reads as filler: "and nothing else", "the very same", "exactly" where nothing is
  measured, "for good", staccato triplets ("Record it, replay it, fix it."). Say the fact plainly instead.
* **Contractions** belong to asides, imperatives and punchlines ("Don't log nonces"). Explanations and statements of fact
  spell them out ("does not", "cannot").
* **Lead with the point.** A section opens with what the reader gets or can do, then shows how. Explain the reasoning behind
  design decisions and trade-offs.
* **Be honest about limits.** Name what a platform cannot do and what _Warden Supreme_ does about it. Never promise more
  security than a check provides.
* **Warnings** carry a descriptive title that states the pitfall (`!!! warning "Not every device can do this"`), not the bare
  admonition type. The body says what goes wrong and what to do instead. Bold marks the one thing a reader must not miss,
  at most once per paragraph. Exclamation marks are rare.
* **Annotations** say what a line does and why, in one or two sentences. They do not repeat the code in words.
* **Avoid:** "simply", "just" as a minimizer, "straightforward", "it is possible to", "note that", "as can be seen", "utilize",
  "in order to", and "here" as link text: a link names its target. No dates and no "currently", except for field
  observations that would be misleading without one ("as of July 2026, the Pixel 6 …").
* **Spelling:** British English with Oxford `-ize` (initialize, serialization; but behaviour, colour, analyse). Never respell
  identifiers, product names or titles.
* **Names:** _Warden Supreme_ in full. Module names in italics in prose: _Warden makoto_, _Warden roboto_, or _makoto_ and _roboto_
  where the context is clear. _Signum_ in italics. WARDEN and WARDEN-roboto, in capitals, are the legacy projects. Identifiers
  always in backticks.
* **Terminology:** as defined in the [glossary](docs/docs/glossary.md). An *attestation statement* is what the platform produces,
  an *attestation proof* is what the client sends, and an *attestation object* is specific to App Attest.
* **Headings** in Title Case. Renaming a heading changes its anchor, so check incoming links.
* **Admonitions:** `tip` (pointers, recommended practice), `note`, `info` (background), `warning` (pitfalls, platform limits),
  `danger` (a mistake breaks security), `bug` (platform bugs), `example`, and `abstract` (folded reference material). `inline end`
  variants sit directly before the block they accompany. Past three sentences, split the body into paragraphs or a list.
* **Folded reference material:** exhaustive tables that a reader looks things up in go into a collapsed `??? abstract`. Its title
  says what is inside, and a short visible summary precedes it.
* **Links:** relative Markdown links between pages, and `dokka/<module>/`-relative links into the API docs. Both must resolve
  under `--strict`.
* **Present tense** for current behaviour; past tense only for legacy behaviour.
* A page may open with one lead paragraph, marked `{ .ws-lead }`, set slightly larger.

### Checklist for a Pull Request

* [ ] `CHANGELOG.md` has an entry under `## NEXT` for every user-visible change.
* [ ] New or changed API has KDoc.
* [ ] Affected manual pages are updated; new code in the manual comes from example regions.
* [ ] The tests of every touched module and `./gradlew checkDocsSnippets` pass.
* [ ] Breaking changes are covered in the migration guide.
