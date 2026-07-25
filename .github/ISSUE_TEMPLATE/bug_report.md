---
name: Bug report
about: Something is wrong with a scan, install, or output — not a specific finding you think is wrong
title: ""
labels: bug
---

If this is about **one specific finding firing when it shouldn't**, use the
**False positive** template instead — for a precision-first gate, that's a
different and higher-priority bug class.

**MobileGate version** (`mobilegate -version`):

**Install method:** Homebrew / Docker / release binary / `go install` / built from source

**Command run:**

```
mobilegate ...
```

**Expected gate decision:** PASS / BLOCKED
**Actual gate decision:** PASS / BLOCKED

**JSON or SARIF output** (`-json` / `-sarif out.sarif`), if relevant — paste or attach:

**If this is about one specific finding, its `finding_hash`** (from the JSON/SARIF output):

**APK context, if you can share it:** package name, rough size, where it's
from. Don't attach a real client/production APK or anything you don't have
the right to share — see `CONTRIBUTING.md`. A minimal repro (a stripped
manifest, one asset) is usually more useful than the real APK anyway.

**What happened:**
