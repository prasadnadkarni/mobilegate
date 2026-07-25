---
name: New rule / promote a rule to blocking
about: Propose a new detection rule, or promoting an existing warning-tier rule (e.g. MG-004) to blocking
title: ""
labels: rule-proposal
---

Before filing: read `CONTRIBUTING.md`'s "Before proposing a new rule or
signal" and `DESIGN.md`'s "Scope limits" section. A lot of intuitive rule
ideas (WebView misconfiguration, `MODE_WORLD_READABLE`, an accept-all
`TrustManager`) need DEX bytecode or method-body analysis, which is out of
scope until there's a deliberate decision to add that capability generally
— see below before assuming this is just unimplemented.

If this is about **promoting MG-004 to blocking**: that's already been
investigated and deliberately rejected — a 12-app real-corpus run found
every app firing, and a follow-up into the narrowest defensible blocking
subset (first-party service/provider findings only) still narrowed to
roughly 3-5 real findings concentrated in one app. See `DESIGN.md`'s
"MG-004: why it isn't blocking". Reopening this needs a **genuinely new
input** — e.g. a materially wider corpus with different results — not a
re-read of the same reasoning. Say what's new before filing.

**What should the rule detect?**

**Is this detectable from data MobileGate already parses** (manifest,
`resources.arsc`/DEX string pool, `network_security_config.xml`), or does
it need DEX bytecode / method-body / `lib/*.so` analysis? If the latter,
this is out of scope — see above.

**The bar to enter the blocking tier is zero false positives on the full
negative-fixture suite** ("Positive fixture detects it AND every negative
fixture stays clean. Both, or it ships as a warning instead of a blocker" —
`CLAUDE.md`). What are the tricky-but-clean cases that could trip this rule?

**Positive fixture(s)** — minimal case(s) that should fire:

**Negative fixture(s)** — clean-but-tricky case(s) that should NOT fire
(this is the harder, more important half):
