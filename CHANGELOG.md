# Changelog — ADTE (Autonomous Detection & Triage Engine)

Notable development, newest first. Dates are commit dates; hashes are on `main`.
Reconstructed from git history and cross-checked against `Handoff.md`.

---

## 2027-01-01 — A wrong-typed Claude reply falls back to the template

The reply check looked for the five keys but not their types, so a wrong type reached the API, stayed
cached for 24 hours and could blank the results page.

- **Reply check:** a wrong-typed field, or a blank narrative, now gives the template and is not cached.
  The log names the field, never its value. Bad `nist_phases` entries are still dropped, as before.
- **Tests:** the deadline test now checks that the call returns on time, and the 25 s deadline is pinned.
- **Text:** corrected the login-hour description and two timeout comments, and stated that the hosted
  demo has no Claude key and how long Anthropic keeps data sent with one.

## 2026-12-31 — A failed VirusTotal hash lookup is "not checked", not clean

A rate-limited, failed or over-quota hash lookup used to score like a clean scan and stay cached
for an hour. Waiver #5 in `docs/DECISIONS.md` has the decisions and the before/after scores.

- **Lookup:** failures are never cached, and a call that was never sent costs no quota.
- **Verdict:** an unchecked file adds no points and no confidence, and the reason says why. A low-risk
  alert with an unchecked file is held for review instead of auto-closed. A hash past the limit of 5 per
  alert counts as unchecked too.
- **Order:** file hashes are looked up before IPs, because files have no other source. Cost: a new IP in
  the same alert can lack VirusTotal's answer for up to 1 hour.
- **Unchanged:** weights, thresholds, sample mode, and the output of all eight examples.

## 2026-12-30 — Claude narrative moved to `claude-opus-5-6`

The optional `use_llm` narrative called Claude Opus 4.5, which Anthropic retires on
2027-01-22. Verdicts and scores are unaffected: they are computed before this call.

- **Model and request:** `claude-opus-5-6`, effort `low`, `max_tokens` 4096 (it now covers
  thinking too), `anthropic>=0.97,<1.0`.
- **Reply handling:** text is picked by block type, because a thinking block can come first.
  A refused or cut-off reply uses the template. An unusable reply logs the reason, not its text.
- **Bounded wait:** 12 s per attempt, one retry, 25 s in total, then the template.
- **Tests:** the suite clears `ANTHROPIC_API_KEY` before each test. Two tests would make real Claude
  calls whenever `.env` holds a real key.

## 2026-08-19 → 08-20 — Recruiter-facing UI polish (phases 1–5)

Deliberate design pass over the live demo so it reads as engineered, not scaffolded.

- **Design-token foundation** + a 4th Quick Load scenario. (`9b602c7`)
- **Polish phases 2–5** — shared primitives (InlineLink / EmptyState / Banner /
  RiskCell / ViewIntro + `useTheme()`/`cssVar()`); **theme persistence**
  (`adte_theme` localStorage + OS-preference fallback, pre-render bootstrap);
  **stale-chart-theme bug fixed** (theme in chart effect deps, colors via
  `cssVar`); 3-section nav restructure (**CONSOLE / ANALYSIS / SYSTEM**); Audit
  view rebuilt (verdict pill-filters replace the `<select>`); mobile drawer JSX;
  full motion audit (staggers removed, MITRE flash 1.6 s → 350 ms). Dead code
  removed (`IpRepView`, `QueryBar`, `llmProvider`, stray "GPT" string).
  **+593 / −612** across `frontend/src/app.jsx` + `overview.jsx`. (`397e8bb`)
- Bundle **300.3 → 296.3 kb**; **confirmed live on Railway** (WEIGHT MODEL /
  "Nine views" / `adte_theme` markers in served bundle; `/health` 200; unauth
  `POST /api/triage` → 401).
- **Test suite: 766 green** — unchanged by this pass (neither commit touches a
  test file; the 766 floor was set the day before, in `484cca7`).
- Phase 6 remaining items are human-only (visual once-over dark+light, phone
  drawer, keyboard-tab pass).

## 2026-08-17 → 08-18 — Live Microsoft Sentinel integration (milestone A1)

ADTE now ingests **real** Microsoft Sentinel incidents, not just Sentinel-format
JSON. This closes the "mock → real enterprise SIEM" gap end-to-end.

- **Live Sentinel adapter** — `adte/adapters/sentinel.py` (**635 LOC**) pulling
  incidents via the **Log Analytics Query API**; wired into the CLI
  (`--source sentinel`) and the server. Ships with a **630-line adapter test
  suite** and a Sentinel incidents fixture. (`d87350d`)
- **Live wire contract locked** — sanitized real-capture fixture
  (`tests/fixtures/sentinel_live_capture.json`) + pin tests so the adapter is
  held to the shape the real API actually returns. (`312cc5e`)
- **OAuth token scope fixed** to `api.loganalytics.io` (a mocked-HTTP suite had
  masked a wrong hardcoded audience — caught only by smoking live). (`666e755`)
- **Verified end-to-end against a real Azure Sentinel workspace** — pulled real
  incident #1 through the live adapter (SENTINEL LIVE banner, verdict **39
  MEDIUM**). Integration is code-complete and live-proven.
- **Security:** raised gunicorn floor to **23.0** (CVE-2024-6827). (`9af29ce`)
- **Docs:** full accuracy-audit sweep for the milestone. (`484cca7`)
- **Nine durable operational lessons** from the live-Azure session — Connected ≠
  data; the client-secret Value-shown-once gotcha;
  smoke-live-before-claiming-an-adapter-works. (`0513346`) The "Cloud Shell
  `az rest` beats driving the portal" lesson landed with the docs sweep.
  (`484cca7`)

## 2026-07-21 — Live-demo hardening (context)

- Dedicated **recruiter passkey**, isolated from the analyst key, shown inline in
  the triage auth prompt. (`ae903e3`, `c122852`, `7abc700`)
- First-visit **Overview landing page**; `#overview` fragment forces it.
  (`c0c2e85`, `a7f2df8`)
- README leads with the **live Railway deployment** + documents the public /
  passkey access split. (`8e477f0`, `74da21b`)
- Visitor-facing "mock" renamed to "synthetic"; CORS hardening against
  placeholder/malformed origins. (`fb78915`, `495d315`)

---

## State as of 2026-08-20

- **766 tests green**; Railway healthy — `/health` 200 and the served `bundle.js`
  byte-identical (303,434 B) to the local build. Last code-bearing commit is
  `397e8bb`; everything after it is docs.
- **Live Sentinel adapter code-complete and live-proven** against a real Azure
  Sentinel workspace; remaining Sentinel items are account-side configuration,
  not code.
- Open engine work: **Workstream B** — engine signal fixes F1(b) / F2.
