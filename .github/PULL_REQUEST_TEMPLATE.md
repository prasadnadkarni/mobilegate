## What does this change, and why?

## Checklist

- [ ] Tests added/updated — `go test ./...` passes
- [ ] If this adds or changes a **blocking** rule: it passes the full
      negative-fixture suite with zero false positives (a rule that can't
      clear this ships as a warning, not a blocker — see `CONTRIBUTING.md`)
- [ ] Test fixtures are synthetic and self-authored — no real client/app
      data, not even anonymized (see `CONTRIBUTING.md`)
- [ ] Docs updated if behavior changed: rule YAML header, `DESIGN.md`, `README.md`
- [ ] `CHANGELOG.md` entry added under `## [Unreleased]`, if this is user-facing
- [ ] `gofmt -l -w .`, `go vet ./...`, and `go build ./... && go build -tags oracle ./...` are clean
