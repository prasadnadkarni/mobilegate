# Contributing to MobileGate

Read `CLAUDE.md` first. It's the project's actual constitution — hard
constraints that override anything below if the two ever conflict.

## The precision bar is the whole point

This tool's product promise is "a clean APK produces zero blocking
findings." A blocking rule that fires on a clean app is treated as a
worse failure than one that misses a real issue: the false positive
gets the tool disabled entirely, the miss is caught by the human review
this gate sits alongside. That tradeoff governs every PR review here,
not just new-rule PRs.

**No rule enters the blocking tier until it passes the full
negative-fixture suite with zero false positives.** If a candidate rule
can't hit that, it ships as a warning until it can — that's not a
consolation prize, it's the correct outcome. Passing the negative suite
is the harder, more important requirement; "clean APK → PASS" is the
product.

## Before proposing a new rule or signal

1. Check whether it needs DEX bytecode/method-body analysis or
   `lib/*.so` ELF parsing. If it does, it's out of scope until there's a
   deliberate decision to add that capability generally — see the
   README's "Scope limits" section and the "NOT implemented" comments
   in `rules/MG-002-cleartext-transport.yaml` and
   `rules/MG-003-plaintext-storage.yaml` for the reasoning already
   worked through on this exact question, twice.
2. Write both positive fixtures (a minimal case that should fire) and
   negative fixtures (clean-but-tricky cases that should not) before
   writing the detection logic. The negative fixtures are the actual
   spec.
3. Document what the signal does *not* cover in the rule's own YAML
   header, in the same style as the existing five rules. A rule with no
   documented scope boundary reads as "we didn't think about this,"
   even when the boundary was in fact considered.

## Test fixtures

**Synthetic and self-authored only.** Never use findings, binaries, or
data from any real client engagement, even anonymized — this is a
confidentiality exposure and does not belong anywhere near a public
repo. The real-APK fixtures under `testdata/real/` are small,
actively-maintained, open-source F-Droid apps, fetched on demand and
never committed (see `testdata/real/README.md`) — they exist for
parser-oracle verification and corpus-scale precision measurement, not
as a substitute for hand-authored positive/negative rule fixtures.

**MG-001's own fixtures will trip GitHub push protection, by design.**
`internal/engine/mg001_fixtures_test.go` and `secrets_test.go` contain
strings deliberately shaped to match real provider key formats
(`sk_live_…`, `AKIA…`, `AIzaSy…`) — a secret-detection tool whose test
data doesn't look like a secret isn't testing anything real. If a push
of these files gets blocked, the correct fix is to allowlist that
specific detection via the URL GitHub provides (confirming it's a known
test fixture, which it is), **not** to alter the fixture string to
dodge the scanner. Every other test fixture in this repo (DEX/ARSC pool
tests, hash/baseline determinism tests, etc.) does not need to look
like a credential and should not — those were deliberately de-fanged
during initial publication specifically so contributors forking the
repo don't hit push protection on a string that never needed that
shape. If you're adding a fixture and it doesn't need a
provider-key-like format to test what it's testing, don't give it one.

**`.gitleaks.toml` at the repo root allowlists the known fixture
locations** (`internal/engine/mg001_fixtures_test.go`,
`internal/engine/secrets_test.go`, `testdata/`) so the gitleaks CLI —
and any gitleaks-based CI step — doesn't flag MobileGate's own
deliberately-planted synthetic credentials. A new fixture file with a
provider-key-like string in a location not already covered needs a
path added there too; keep the addition scoped to that exact new
path, not a broad glob, so a real secret elsewhere in the repo still
gets caught. **This does not disable GitHub's own push protection** —
that's a separate scanner with its own allowlisting mechanism ("Allow
secret" in the GitHub UI, per detection, when it fires, per the
paragraph above). `.gitleaks.toml` only affects the gitleaks CLI.

## Build and test

```sh
go build -o mobilegate ./cmd/mobilegate
go test ./...                    # unit + fixture suites, no external tools needed
make fetch-testdata               # pulls the two pinned dev-verification APKs
make oracle                       # cross-checks parsers against aapt2/apkanalyzer/dexdump
```

`make oracle` requires Android SDK cmdline-tools/build-tools on `PATH`
or via `$ANDROID_HOME`/`$ANDROID_SDK_ROOT`. It's development-only —
gated behind the `oracle` build tag so it never compiles into the
shipped binary and never runs in CI. If you touch a parser
(`pkg/parser/*`), run it; if you add a new hand-rolled parser, add an
oracle for it and mutation-test it (temporarily break the parser in an
obvious way, confirm the oracle fails with a precise diff, revert) —
see `tools/oracle/README.md` for five worked examples of exactly this.

Before sending a PR:

```sh
gofmt -l -w .
go build ./... && go build -tags oracle ./...
go vet ./... && go vet -tags oracle ./...
go test ./...
```

**Pushing changes to `.github/workflows/*.yml` needs a token with the
`workflow` OAuth scope.** A `gh auth login` session (or a PAT) without
it gets rejected with `refusing to allow an OAuth App to create or
update workflow ... without workflow scope` — not obvious the first
time you hit it. Fix: `gh auth refresh -s workflow`.

## Cutting a release

Pushing a `v*` tag triggers `.github/workflows/release.yml`, which runs
goreleaser: cross-compiled binaries, the Homebrew tap
(`prasadnadkarni/homebrew-tap`), and the multi-arch `ghcr.io` image all
update automatically from `.goreleaser.yml`. **The README's and this
file's pinned `prasadnadkarni/mobilegate@vX.Y.Z` references do not** —
every `uses: prasadnadkarni/mobilegate@vX.Y.Z` line (and the `version`
input's example, and the inputs table's example) is hand-written prose,
not generated from the tag.

This slipped through three times before it was worth automating: an
unbumped reference doesn't break the release, doesn't fail a normal CI
run, and doesn't error for anyone who copies the example — it just
quietly hands new adopters an older action version than the one
actually being documented right below it (e.g. the SARIF section
documents `sarif-file`, which didn't exist in early tags; someone who
copies a stale pin from higher up the page gets a working but
confusingly incomplete setup, with no error to point at the mismatch).
Relying on remembering to grep before tagging is what failed three
times, so it isn't the mechanism anymore.

**`release.yml` now enforces this itself, before goreleaser runs.** A
"Verify README/CONTRIBUTING action pins" step extracts every
`prasadnadkarni/mobilegate@vX.Y.Z` reference from `README.md` and
`CONTRIBUTING.md` and fails the release outright if any doesn't match
the tag that was just pushed — including a self-check that it found at
least one reference at all, so a change to the reference format itself
can't silently disable the check. Bump the references as part of the
same commit you're about to tag (not after); if you forget, the release
fails immediately with the exact file and line to fix, rather than
publishing successfully with a stale README.

`CITATION.cff`'s `version` and `date-released` fields are the same
kind of hand-written prose, and a separate "Verify CITATION.cff
version matches this tag and date-released isn't in the future" step
checks them: `version` must equal the tag being pushed, and
`date-released` must not be later than today (UTC) — it doesn't have
to be *exactly* today, so preparing the release a day before you
actually tag it doesn't fail the check. Bump both in the same commit
as the tag.

`CITATION.cff`'s `identifiers` entry and the DOI badge in `README.md`
point at Zenodo's **concept DOI** (`10.5281/zenodo.21501144`), not the
version DOI Zenodo mints for each individual release
(`10.5281/zenodo.21501145` for `v0.4.4`). This is deliberate, not an
oversight to "fix" on the next release: the concept DOI always
resolves to whichever version is latest, so it never goes stale and
never needs bumping per tag — unlike the action pins and CITATION.cff
version/date-released above. Do not swap it for a version DOI on a
future release; that would reintroduce exactly the staleness problem
this section exists to prevent.

**`CHANGELOG.md` needs a new dated section per release, moved out of
`## [Unreleased]`.** Before tagging: rename `## [Unreleased]`'s
contents to `## [vX.Y.Z] - YYYY-MM-DD` (today's date, matching
`CITATION.cff`'s `date-released`), then add a fresh empty
`## [Unreleased]` above it for whatever lands next. A "Verify
CHANGELOG.md has an entry for this tag" step in `release.yml` enforces
this the same way as the checks above: it fails the release if
`CHANGELOG.md` has no `## [vX.Y.Z] - ` heading for the tag being
pushed, or if that heading's date is invalid or in the future.

## Scope discipline

If a change isn't part of what you're actually fixing, don't make it —
ask first. Concretely, resist: adding iOS scaffolding of any kind,
adding a config option not already reflected in `.mobilegate.yml`'s
documented schema, adding a fifth blocking rule without the fixture
work above, or "while I'm in here" refactors bundled into an unrelated
fix. Small, reviewable, single-purpose PRs.

## Commit messages

Explain the *why*, not just the *what* — especially for anything that
narrows or widens a rule's scope. "Tighten `private-key-header` to
require an actual key body" is a good subject line; the body should say
what false positive prompted it. Future readers (including future you)
will be relitigating these scope decisions off the code alone unless
the reasoning is in the history.

## License

By contributing, you agree your contribution is licensed under this
project's Apache License 2.0 (see `LICENSE`) — no separate CLA.
