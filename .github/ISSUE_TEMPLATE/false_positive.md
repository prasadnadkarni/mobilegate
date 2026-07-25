---
name: False positive
about: A rule fired when it shouldn't have — the highest-severity bug class for a precision-first gate
title: "False positive: MG-0XX flags ..."
labels: false-positive, bug
---

MobileGate's entire premise is "a clean APK produces zero blocking
findings." A false positive isn't a minor bug — it's that promise
breaking — and it gets treated that way in triage. Thanks for reporting it.

**Rule ID** (e.g. `MG-001`):

**MobileGate version** (`mobilegate -version`):

**`finding_hash`** (from `-json`/`-sarif` output):

**Why the flagged condition is actually safe or intended:**

**Minimal manifest/config snippet that reproduces it** — the smallest
fragment that still fires, not the whole APK. A single manifest entry, one
`network_security_config.xml` block, or one string is usually enough. Must
be synthetic — do not paste real app/client content, see `CONTRIBUTING.md`.

```xml

```

**Full finding output** (`-json` or `-sarif`), if you have it:
