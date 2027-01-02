# Decision Policy

This document explains the scoring model, signal weights, verdict thresholds, and confidence formula used by the ADTE triage engine.

## Signal Weights

The five **core** signal weights sum to **100**, mapping directly to a 0-100 risk scale. A sixth signal, **cluster context**, is additive-only: it adds up to **+15** on top of the core score when the alert belongs to a correlated case (final score capped at 100) and is deliberately excluded from the sum-to-100 invariant — `SIGNAL_WEIGHTS` in `decision_policy.py` has 6 entries totaling 115, with the core five still summing to 100. Each weight reflects real-world SOC experience and MITRE ATT&CK frequency data.

| Signal | Weight | MITRE ATT&CK | Rationale |
|--------|--------|---------------|-----------|
| **Impossible Travel** | 30 | T1078 (Valid Accounts) | Strongest single indicator. A physically implausible location change (>800 km/h) almost always means stolen credentials or a VPN/proxy anomaly. Hard to produce accidentally and correlates strongly with initial-access TTPs. |
| **MFA Fatigue** | 25 | T1621 (MFA Request Generation) | Rapid-fire MFA push denials followed by a single approval are a well-documented social-engineering technique. Slightly below impossible travel because a small number of accidental denials can occur during legitimate re-auth flows. |
| **IP Reputation** | 20 | T1090 (Proxy), T1573 (Encrypted Channel) | A match against threat-intel feeds (C2, Tor exit, scanner) is strong context but never dispositive on its own — shared infrastructure and NAT can cause false positives. |
| **Device Novelty** | 15 | T1200 (Hardware Additions) | A sign-in from an unrecognised device is a moderate signal. Lower weight because users legitimately acquire new devices, but combined with other signals it shifts confidence meaningfully. |
| **Login Hour Anomaly** | 10 | T1078 (Valid Accounts) | Activity outside the user's historical working hours is the weakest standalone signal. Many legitimate reasons exist (travel, on-call) but it adds supporting evidence when correlated with stronger indicators. |
| **Cluster Context** | +15 (additive) | *(deliberately none)* | Correlated-case context: sibling alert volume (1 → +5, 2 → +8, 3+ → +10) plus an ascending kill-chain progression across the case (+5 more), capped at 15. An aggravator only — it never reduces a score, and it is **not applicable** (absent entirely) for uncorrelated alerts. The MITRE map assigns it no technique by design: case membership is context, not itself a TTP. See the "Cluster Context as an Additive 6th Signal" section below. |

### Why These Five Core Signals?

These signals were chosen because they:

1. **Cover the most common identity-based attack patterns** observed in real-world SOC operations against enterprise identity environments (Entra ID, LDAP, etc.)
2. **Are computable from Sentinel sign-in log data** without requiring endpoint telemetry or network flow analysis
3. **Correlate with MITRE ATT&CK techniques** commonly seen in initial access and credential abuse campaigns
4. **Have clear benign/malicious thresholds** that can be expressed as deterministic rules rather than requiring probabilistic models
5. **Are independently meaningful** — each signal can fire alone and still provide actionable triage context

A sixth, **additive** signal — `cluster_context` (Phase 31) — sits outside this list: it scores the alert's correlated-case surroundings rather than the incident's own content, and is recorded in its own decision section at the end of this document.

### Why Not Other Signals?

Signals that were considered but deferred:

- **Lateral movement** — Requires cross-host correlation beyond sign-in logs
- **Data exfiltration** — Requires DLP or Cloud App Security integration
- **Endpoint anomalies** — Requires Defender for Endpoint telemetry
- **Email-based indicators** — Requires Defender for Office 365 integration
- **User and Entity Behavior Analytics (UEBA)** — Microsoft's built-in UEBA overlaps significantly; we complement rather than duplicate

## Verdict Thresholds

The risk score (0-100) maps to three categorical verdicts:

```
  0                    30                    70                   100
  ├────────────────────┼─────────────────────┼────────────────────┤
        low_risk              medium_risk           high_risk
       (< 30)               (30 - 70)               (> 70)
```

| Verdict | Range | Recommended Action |
|---------|-------|--------------------|
| `low_risk` | 0 – 29 | Auto-close as benign, update user baseline (held for review if a file hash could not be checked, Waiver #5) |
| `medium_risk` | 30 – 70 | Escalate to analyst for manual review within SLA |
| `high_risk` | 71 – 100 | Immediately disable account, revoke sessions, escalate P1 |

### Threshold Rationale

- **30 (low/medium boundary):** A score of 30 means at least one significant signal fired (impossible travel alone = 30). This threshold ensures that any single strong indicator triggers analyst review rather than auto-closure.

- **70 (medium/high boundary):** A score above 70 requires multiple corroborating signals. For example:
  - Impossible travel (30) + MFA fatigue (25) + IP reputation (20) = 75 → `high_risk`
  - A single signal alone cannot cross this threshold, preventing false-positive escalations

### Boundary Behavior

- `classify_verdict(29)` → `low_risk` (strict less-than)
- `classify_verdict(30)` → `medium_risk` (inclusive)
- `classify_verdict(70)` → `medium_risk` (inclusive)
- `classify_verdict(71)` → `high_risk` (strict greater-than)

## Confidence Scoring

Confidence represents **how certain we are that the verdict is correct**, independent of whether the verdict is high- or low-risk.

### Formula

```
confidence = round(coverage × agreement × 100)
```

Where:
- **Coverage** = `signals_evaluated / signals_total` — 5 for a solo (uncorrelated) alert; 6 when correlated-case context makes the `cluster_context` signal applicable
- **Agreement** = average per-signal confidence of fired signals (0.0 – 1.0)

### Per-Signal Confidence

Each signal method returns a confidence value based on data quality:

| Condition | Confidence | Example |
|-----------|-----------|---------|
| Strong, unambiguous data | 0.8 – 1.0 | Malicious IP with 0.95 TI confidence |
| Moderate data, clear direction | 0.5 – 0.7 | Borderline travel speed (500-800 km/h) |
| Sparse or missing data | 0.3 – 0.4 | No MFA events to evaluate |
| Contradictory signals | 0.3 – 0.5 | Device is novel but IP is clean |

### Example Calculations

**True positive (all signals fire):**
- 5/5 signals evaluated → coverage = 1.0
- Average confidence of fired signals ≈ 0.80
- Confidence = round(1.0 × 0.80 × 100) = **80%**

**False positive (no signals fire):**
- 5/5 signals evaluated → coverage = 1.0
- Average confidence of non-fired signals ≈ 0.80
- Confidence = round(1.0 × 0.80 × 100) = **80%**

**Sparse data (only 3 signals evaluable):**
- 3/5 signals evaluated → coverage = 0.6
- Average confidence ≈ 0.70
- Confidence = round(0.6 × 0.70 × 100) = **42%**

> The worked examples above assume a **solo (uncorrelated) alert**, where 5 signals are
> applicable — they remain correct as written. For a correlated alert the denominator
> becomes 6 (e.g. 4/6 evaluated → coverage ≈ 0.67), so the same alert reports a slightly
> different confidence when it carries more evidence — an accepted asymmetry (see the
> Cluster Context decision section below).

## Impossible Travel Detection

### Algorithm

1. Build comparison pairs from consecutive sign-in events (and optionally the user's `last_seen_location` → first event)
2. Compute great-circle distance using the **haversine formula**
3. Compute travel speed: `distance_km / (time_delta_minutes / 60)`
4. Classify:
   - Speed > 800 km/h → **impossible travel** (full weight)
   - Speed > 500 km/h → **borderline travel** (partial weight, linearly scaled)
   - Speed ≤ 500 km/h → **normal travel** (zero score)

### Threshold Rationale

- **800 km/h** — Exceeds the cruising speed of commercial aircraft (~900 km/h) with margin for airport transit time. A user cannot physically be in two cities 800+ km apart within minutes.
- **500 km/h** — Bullet trains and short-hop flights can legitimately achieve this speed. Borderline scores trigger analyst review without auto-escalation.

## MFA Fatigue Detection

### Algorithm

1. Collect authentication events (`type == "authentication"`) with `auth_status == "failure"`
2. Sliding window: for each denial, count subsequent denials within 10 minutes
3. If the maximum burst ≥ 3 denials:
   - Check for **fatigue capitulation**: an `auth_status == "success"` event after the denial burst
   - If capitulation detected: increase confidence by 0.2
4. Score: full weight (25) if threshold met, zero otherwise

> **Skip semantics:** events with `auth_status` of `None` (no MFA outcome — non-authentication
> events, or sign-ins where MFA was never attempted) are excluded. An incident with no
> authentication event carrying an `auth_status` skips the signal and its weight is
> redistributed proportionally to the remaining signals.

### Parameters

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| Denial threshold | 3 | Matches Microsoft's own MFA fatigue detection heuristic |
| Window size | 10 min | Attackers typically push rapidly; legitimate re-auth rarely produces 3+ denials in 10 minutes |
| Capitulation bonus | +0.2 confidence | A denial burst followed by approval is the hallmark of fatigue attack success |

## Phase 31 — Cluster Context as an Additive 6th Signal

Phase 31 promoted correlated-case (cluster) context from a display-only layer (Phase 30)
into a real engine signal, `cluster_context`. This section records the design decisions.

### Doctrine: context is an aggravator, never a mitigator

The five core signals compute the 0–100 base score exactly as before — weights
30/25/20/15/10 summing to 100, skip/redistribution math untouched. `cluster_context`
then adds up to **+15 on top**, with the final score capped at 100:

| Correlated siblings | Points |
|---------------------|--------|
| 1 | +5 |
| 2 | +8 |
| 3+ | +10 |
| Ascending kill-chain in the case | +5 more |
| **Cap** | **15** |

Signal confidence: `0.6 + 0.1 per extra sibling` (capped at 0.9), `+0.1` when a
kill-chain is detected (capped at 1.0).

### Rejected alternative: share normalization

The obvious alternative — giving cluster context a 15-point share inside a 115-point
denominator and normalising the total back to 0–100 — was **rejected because it is
non-monotonic**: weak context would *downgrade* a strong alert. Verified
counterexample: the Wazuh both-signals-skipped scenario scores 78/`high_risk` solo;
under share normalization, one correlated sibling would have dragged it to
67/`medium_risk` — more evidence producing a *lower* verdict. Under the shipped
additive design the same alert goes 78 → 83 (one sibling) → 91 (two siblings plus an
ascending kill chain, which needs at least two siblings: 78 + 8 + 5).

### Not applicable vs skipped

`cluster_context` introduces a signal state distinct from "skipped":

| | Skipped (e.g. travel/MFA with no data) | Not applicable (no correlated context) |
|---|---|---|
| Rationale entry | Present | **Absent** |
| `signal_summary` entry | Present | **Absent** |
| Confidence coverage | Reduced (counted in the denominator) | **Unaffected** (never enters the signal set) |
| Weight | Redistributed to remaining signals | Nothing to redistribute (additive) |

A solo alert therefore produces **byte-identical output** to the 5-signal engine —
proven by sha256 diff on all four bundled examples before/after the change, and pinned
permanently by golden-pin tests.

### Accepted: bounded double-counting and escalated-flag drift

Case members persist their boosted final scores, and the case layer's own bonuses
(volume, tactic breadth, kill-chain) stack on that base. This bounded double-counting
was accepted deliberately. Corollary: the case `escalated` flag
(`classify(case) != classify(worst member)`) fires slightly less often, because the
worst member's base is now itself boosted. `case_policy.py` was left untouched. To
avoid compounding the effect, the signal deliberately does **not** score sibling risk
scores or tactic breadth — the case layer already awards those.

### Queue peeks, never ingests

The read-only `peek_correlation_context()` (in `adte/store/case_store.py`) runs before
scoring in `/api/triage`, each `/api/triage/batch` element, **and** `/api/queue` — but
the queue still never *ingests* (it re-triages the same incidents on every poll and
would multiply case membership). The peek uses the same join rules as ingest (shared
event source IP or user, 60-minute ingestion-time window), excludes the incident's own
`incident_id` from sibling facts (a re-triage never boosts itself; a singleton case
yields no context), and is fail-open: any store error means no context, never a failed
triage.

### Accepted: confidence asymmetry

A correlated alert computes coverage over 6 applicable signals (e.g. 4/6) versus 3/5
for the same alert solo — slightly different confidence with more evidence. This is
intended: more applicable evidence legitimately changes how certain the engine is.

---

## Waiver #2 (2026-08-28) — Best-evidence file reputation (F1b/F2)

Two defects in the Phase 32 `file_reputation` signal, fixed together under
change-control Waiver #2. `engine.py` only; `models.py` and `adapters/` untouched.

### F2: the tiers are ratio-driven; `vt_malicious` carries no weight

The embedded-verdict branch read `if artifact.vt_malicious or ratio >= 0.5`. The flag
is an **unvalidated, caller-supplied boolean** that reaches the engine unmodified from
three separate entry points (the Wazuh adapter, `from_sentinel`, and a canonical
`/api/triage` body), so whenever it was truthy the graduated `0 < ratio < 0.5 → 20`
tier was unreachable: a 1/72 false positive scored identically to a 58/72 conviction.
That row was pinned as intended behaviour in `tests/test_file_signal.py` with the
comment `# flag wins`; it has been consciously re-pinned to 20.0.

Only the ratio decides now. The hash-lookup branch already derived `is_malicious` from
`confidence >= 0.5`, so this brings the embedded branch **into line with** the doctrine
the lookup branch already implemented — it does not invent a new one.

A `0 <= positives <= total` (and `total > 0`) sanity guard was added. A malformed
verdict is **ignored, never raised on** — this runs on the `/api/triage` request thread
over caller-controlled JSON, and the whole enrichment path is written never to raise.
The event then falls through to the floor — but NOT to a hash lookup: `enrich()`
skips that call for any non-`None` `vt_positives`, so a malformed verdict suppresses
that candidate too. Fail-closed, and pinned by
`test_malformed_verdict_also_suppresses_the_hash_lookup`. The guard also removes a
negative-confidence path: `vt_positives=-70, vt_total=70, vt_malicious=True` (the flag
is required — without it a negative ratio fell to the clean tier) previously yielded
`min(1.0, 0.5 + -1.0) = -0.5`, violating the 0.0–1.0 `SignalResult` contract and
rendering in the UI as `-50%`.

**Deliberately NOT claimed:** that Wazuh's VirusTotal integration sets `malicious=1`
for any positive detection. Nothing on disk establishes it — the integration script
lives on the lab VM, and all six VT samples in this repo are the same ratio-0.806
conviction, consistent with either hypothesis. The code-level rationale above stands
without it.

### F1b: the confirmed-malware floor is a floor, not an else-branch

The three evidence sources sat in an exclusive `if/elif` ladder, so **any** embedded
verdict — including a clean `0/72` — consumed the branch and the 15-point
confirmed-FIM floor at the end of the ladder was unreachable. A genuine
`event_risk="confirmed"` FIM alert carrying a clean scan scored **0**.

Scoring is now best-evidence: the embedded verdict, the hash lookup, and the floor are
each scored independently per event and the highest wins. Absence of a VirusTotal
record is not exoneration — it is what a novel binary looks like.

Measured effect on the canonical confirmed-FIM profile:

| | before | after |
|---|---|---|
| `file_reputation` points | 0.0 | 15.0 |
| incident `risk_score` | 33 | 48 |
| incident `confidence` | 43 | 35 |

`max()` returns the first maximum, which preserves the pre-existing precedence on a
tie: embedded > lookup > floor.

### Accepted: risk rises while confidence falls

The table above is not a typo. The floor fires at 0.4 confidence, and a fired signal
is *included* in the confidence mean where a 0-point non-fired one was excluded — so
adding weak evidence raises the score and lowers the certainty. This is the honest
reading ("we have evidence, and it is weak"), and picking a higher floor confidence to
make the two numbers move together would be inventing a number to improve optics.

### Floor rationale wording

The floor can now win *while* a scan verdict exists, so its old string
`"source flagged confirmed malware (no hash to verify)"` would be a lie in that case.
It is emitted verbatim only when the floor is the sole candidate; when it wins over a
scored verdict it reads `"...; 15-point floor applied — scan evidence did not
corroborate: <the scan's own note>"`. Arithmetically the floor only ever beats a
candidate that scored 0, so "did not corroborate" is exact, not hedging.

### Parity

All four non-file golden pins (99/83, 99/85, 5/55, 43/57) are byte-identical, proven
by `scripts/parity_probe.py` over the full serialized output. The four Wazuh malware
demo seeds are byte-identical too — none of them exercises either defect, which is
precisely why both survived Phase 32's review. Any movement in a malware hash would be
an unintended regression, not a by-design change.

The golden pins are protected from the floor by **one conjunct**: `event.type == "file"`.
Two of the four pinned examples carry `event_risk="confirmed"` on *authentication*
events. `test_auth_event_marked_confirmed_never_reaches_the_floor` pins that trap
explicitly.

### Deferred findings — surfaced by this review, deliberately NOT fixed here

Waiver #2 is scoped to F1b/F2. The pre-implementation analysis surfaced eleven further
issues in the same neighbourhood; folding them in would have made the parity argument
unfalsifiable. Each is real and each is logged here rather than silently dropped.

| # | Finding | Why deferred |
|---|---|---|
| D3 | `FileArtifact` has no `Field(ge=0)` on `vt_positives`/`vt_total` and no cross-field validator, so malformed counts are only caught engine-side | The durable fix is in `models.py`, which is change-controlled and explicitly out of this waiver's scope. The engine guard is the fail-closed stopgap |
| D4 | `vt_malicious` alone is never sufficient to enter the embedded branch — a provider conviction arriving as a bare flag with no engine counts scores **0** | Pre-existing and unchanged by this fix. Fixing it means deciding what a bare flag is worth (a 20-point floor?), which is new doctrine, not a defect repair |
| D5 | **Fixed by Waiver #5 (2026-12-31).** **A VirusTotal outage is scored as a clean scan.** `intel/aggregator.py` falls back to the mock on a `*-error` source, which returns `synthetic-no-match` at confidence 0.0 → 0 points. The IP path enforces abstention (a neutral result is excluded from the average); the hash path does not | Real doctrine violation, but it lives in the intel layer, not the engine. F1b partially mitigates it — a `confirmed` event now keeps its floor through an outage; a non-confirmed one still scores 0 |
| D6 | Tie-break between two candidates that tie on points is decided by `events[]` array order, which is attacker-influenceable | `max()` preserves today's precedence exactly. Adding a confidence-aware tie-break would move file-path confidence for reasons unrelated to F1b/F2 and no existing test would catch it |
| D7 | `malicious_labels` counts *events*, not distinct files — one file emitting both a 554 and an 87105 reports "2 malicious file(s) total" | Pre-existing, cosmetic, and untested. Note the F2 fix narrows the label set: a flagged low-ratio event no longer qualifies, which is now correct |
| D8 | **Consequence fixed by Waiver #5 (2026-12-31).** `_MAX_HASH_LOOKUPS` bounds hashes *examined*, not lookups *performed* — five embedded-VT files (zero API calls) exhaust the budget, and a sixth hash used to be dropped in silence, so the alert could auto-close. It is now reported as not checked ("lookup limit reached") and holds a `low_risk` alert | The limit and its counting are unchanged on purpose: the counting is test-pinned |
| D9 | An attacker-controlled file path renders a 40-point conviction as "skipped" in the UI — the frontend classifies via a regex over the rationale free text, so a file at `/tmp/unavailable/payload.exe` matches | Display-only, no score impact, no XSS (no `dangerouslySetInnerHTML`). The durable fix is a structural `skipped` boolean on the rationale entry instead of a regex over prose |
| D10 | Per-incident hash dedupe makes evidence order-dependent: for two events sharing a hash, whether the lookup ran at all depends on which appears first | Pre-existing in `enrich()` |
| D11 | The signal's new guard is stricter than `enrich()`'s skip guard, so a malformed embedded verdict yields neither an embedded candidate nor a lookup | **Accepted, not deferred** — fail-closed and correct. Tightening `enrich()` to match would change lookup call counts and redden two existing tests |
| D12 | **A file can still go unchecked in silence in two ways** (found 2026-12-31): an embedded verdict with impossible counts (80 of 72 engines) suppresses the lookup and is then ignored, and a hash that is not valid hex is never looked up. Neither is reported as not checked, so a `low_risk` alert with only such a file still recommends auto-close | Outside Waiver #5's scope. The first is D11 seen from the outcome. Both need malformed alert data |

D5 and D9 are the two worth scheduling; the rest are cosmetic or need their own waiver.

### What the adversarial pass changed

The review was run before merge and did not come back clean. Its own tally flagged itself
untrustworthy — 52 of 80 agents died on a session limit, and findings whose verifiers all
died were bucketed as "refuted" rather than "unverified", the exact failure the methodology
exists to prevent. Re-reading the raw findings instead of the tally surfaced this:

- **A live defect in the fix itself.** The `vt_total > 0` conjunct was absent from the
  shipped guard, so `{"vt_positives":0,"vt_total":0}` passed the `0 <= positives <= total`
  range check and divided by zero — a 500 on the request thread from caller-controlled JSON.
  784 tests were green over it, because nothing covered `0/0`.
- **Two factual errors in this document's first draft**: the claim that a malformed verdict
  "falls through to the remaining evidence" (it does not reach a hash lookup — `enrich()`
  already skipped it), and a miscount of how many new tests fail against the pre-fix engine.
- **A falsified lesson.** The first write-up blamed the F2 defect on the `0 < ratio < 0.5`
  tier never being exercised. It *was* exercised; what protected the bug was the assertion
  above it pinning `# flag wins` as intended behaviour.
- **Five test gaps** in the new code, now closed: the ratio-exactly-0.5 boundary, the
  `vt_total > 0` conjunct, the malformed-suppresses-lookup asymmetry, the floor's 0.4
  confidence, and the embedded > lookup tie-break.

The review agents also mutated `adte/engine.py` in place to test those gaps and left the
mutants behind. `engine.py` was restored from `pre-f1f2-fix` and the fix re-applied onto
clean bytes; the final diff removes only the docstring tier list and the old if/elif ladder.
See `LESSONS.md` 2026-08-28.

---

## Waiver #3 (2026-12-17) — Per-provider answers on the threat-intel result models

Additive fields on `adte/models.py`, made under David's explicit plan approval for the
Threat Intel per-provider view (PR #32). `models.py` only. `engine.py`, `adapters/` and
`decision_policy.py` are untouched. Separate from Waivers #1 and #2 so each can be rolled
back on its own.

### What changed

- New `ProviderAnswer` model: `provider`, `status` (`answered` / `error` / `rate_limited` /
  `not_configured`), `is_malicious` and `confidence` (both `None` when the provider gave no
  answer), `tags`, `detail`.
- `ThreatIntelResult` and `FileReputationResult` each gain three optional fields, every one
  with a default: `providers: list[ProviderAnswer]` (empty list), `resolution` (`live`,
  `synthetic`, `private`, `documentation`, `shared_address`, or `None`) and `failure`
  (`rate_limited`, `error`, or `None`).
- Nothing was renamed, removed or retyped, so every existing construction of either result
  stays valid.

### Why scoring cannot move

The fields exist for display. The aggregator fills `providers` and `resolution` next to its
merge math and never feeds them back into `avg_confidence`, `is_malicious`, `source` or
`tags`. The clients set `failure` on their neutral `-error` result only, and its `source`
string is unchanged, so the aggregator's `-error` filter behaves as before.
`engine.py` `_build_evidence` copies four keys per IP (`is_malicious`, `confidence`,
`source`, `tags`) and reads none of the new fields. A search of `adte/` for `.providers`,
`.resolution` and `.failure` found readers only in the aggregator and the two intel routes.

### Parity

`scripts/parity_probe.py` prints the same sha256 on all eight examples, the four identity
golden pins (99/83, 99/85, 5/55, 43/57) and the four Wazuh malware demo seeds (73), against
a clean checkout of `7d7b580` and against the working tree. Rollback is reverting PR #32; no
rollback tag was cut because the change is additive.

### Deliberately NOT done here

`FileArtifact` and the result models still have no `Field(ge=0)` bounds on the count fields
(deferred finding D3 of Waiver #2). A VirusTotal body with a negative count that does not
push confidence outside 0 to 1 still builds a live result with a negative count. The
hash-lookup client now turns a count the model rejects into an error result instead of
letting the `ValueError` escape. Adding the bounds is a further `models.py` edit and needs
its own decision.

---

## Waiver #4 (2026-12-31) — Login hours are compared in the user's own time zone

A bug fix in `adte/engine.py`, made under David's explicit plan approval. The engine change is
`_compute_login_hour_anomaly` and one new helper, `_baseline_zone`. `models.py`, `adapters/`,
`decision_policy.py`, the signal weights and the verdict thresholds are untouched.

**Rollback:** commit `2c930b4`, the parent of this change. The tag `pre-login-tz-fix` points at
the same commit, but it is local only and was never pushed.

### The defect

The signal read an event's own clock time (UTC in every bundled example) and compared it with
`baseline_login_hours`, which are local hours. The rationale still printed the baseline's zone, so
it could state something false: sign-ins at 14:01 in New York were reported as outside
08:00–18:00 America/New_York.

### What changed

- Each event is converted to `baseline.timezone` before the comparison. A naive timestamp is read
  as UTC through the existing `_ensure_aware` helper. Daylight saving follows the zone's rules.
- **A missing or invalid zone falls back to UTC and says so.** The rationale reads
  `(08:00–18:00 UTC; unknown time zone 'Bad/Zone')`. The fallback is `datetime.timezone.utc`, not
  `ZoneInfo("UTC")`, which also raises when no zone data is installed. Accepted limit: the hours
  are then compared in a zone that may be wrong, so this signal can be off by up to its 10 points.
  Skipping the signal was rejected: its weight would be redistributed, so a typo in a profile
  would raise the other signals.
- **A date too extreme to convert keeps its own clock time.** Converting year 1 or 9999 can raise
  `OverflowError`, and the date is caller-supplied JSON.
- `tzdata` is a declared dependency. Windows ships no zone files, and the Railway image should not
  depend on what its base image happens to include.

### Why the examples are not byte-identical this time

Waivers #2 and #3 had to prove that the example output did not move. Here the old output **was**
the defect, so three identity examples must change. Byte parity still applies to the other five,
and `scripts/parity_probe.py` prints the same sha256 for each of them before and after.

| Example | Score | Confidence | Verdict | Events outside hours |
|---|---|---|---|---|
| `incident_account_takeover_tor_exfil` | 99 → **100** | 83 → **84** | high_risk (same) | 13/14 → 14/14 |
| `incident_impossible_travel_mfa_fatigue` | 99 → **90** | 85 → **90** | high_risk (same) | 12/14 → 0/14 |
| `incident_benign_vpn_travel` | 5 → 5 | 55 → 55 | low_risk (same) | 2/4 → 2/4 |
| `incident_needs_human_ambiguous` | 43 → **53** | 57 → **62** | medium_risk (same) | 0/5 → 5/5 |
| `wazuh_malware_01`, `_03` | 73 → 73 | 53 → 53 | high_risk (same) | 0/1 → 0/1 |
| `wazuh_malware_02`, `_04` | 73 → 73 | 55 → 55 | high_risk (same) | 0/1 → 0/1 |

Earlier waivers quote the pins that were true when they were written. They are left as history.

Two tests pinned the moved values and were re-pinned on purpose: three rows of `GOLDEN_SOLO`, and
the live-key test for the same impossible-travel example in `tests/test_ti_reserved_ranges.py`.

### Checked and left alone

The drill personas keep a UTC baseline because `simulation/generator.py` draws its times in UTC.
Across 120 high-noise runs (1,593 alerts) no drill output changed. Stored audit rows and cases keep
the scores they were given; nothing is rescored.

---

## Waiver #5 (2026-12-31) — A failed hash lookup is "not checked", not clean

A bug fix in `adte/engine.py`, made under David's explicit plan approval. It closes D5 above and
the harmful half of D8.
`models.py`, `adapters/`, `decision_policy.py`, the signal weights, the verdict thresholds and the
login-hour code are untouched.

**Rollback:** revert this change; its parent is `da0d232`. There is no data change.

### The defect

When VirusTotal did not answer for a file hash, the built-in sample table answered instead. An unknown
hash came back as `synthetic-no-match`, scored like a clean scan, **raised** confidence (39 to 43), and
was cached for 1 hour. On confirmed malware the reason said the scan "did not corroborate", but no scan
had run. It was common, not rare: IP and hash lookups share one VirusTotal call per 15 seconds and the IP
went first, so an alert with a new public IP and a file never got its file checked on the first triage.

### What changed

- **Lookup (not under the waiver).** A failed lookup returns "not checked" and is never cached. A 404
  is a real answer and keeps its old path. A call skipped by the 15 second spacing gives its quota slot
  back, because without the cache, retries would otherwise drain the day's budget with nothing sent.
- **`_compute_file_reputation`.** A failed lookup is no longer a candidate. The confirmed-FIM floor
  still applies and says "file hash not checked".
- **The limit of 5 hashes.** A hash past `_MAX_HASH_LOOKUPS` with no embedded verdict is recorded as not
  checked ("lookup limit reached") instead of dropped. Before, five clean scans followed by one malicious,
  unscanned file scored `low_risk` and recommended auto-close. The limit and its counting are unchanged.
- **`score()`.** If no file could be scored, a "not checked" entry is added after confidence is
  computed, so it cannot move it.
- **`decide()` and `_build_safety()`.** A `low_risk` alert with an unchecked file is held.
- **`enrich_files()`.** The hash lookups moved out of `enrich()`, run once, and run before the IPs.
- **`_build_evidence()`.** A failed lookup shows a null verdict and a `not_checked` reason.

### Decisions

1. **A failed lookup on a sample-table hash keeps the verdict only if the sample says malicious.** That
   is EICAR, a published test file. Dropping it would flip two demo alerts between 73 and 33. The other
   entry, sha256 of "test", is invented demo data, so it becomes "not checked".
2. **A `low_risk` alert with an unchecked file is held, with its verdict and score unchanged.** A missing
   check is not evidence of safety. Raising it to medium was rejected: it would change what the
   thresholds mean. Accepted limit: the notification scripts act on medium and high, so a held alert
   shows in the console and the API but sends no message.
3. **File hashes get the VirusTotal call before IPs.** Files have no other source; IPs also have
   AbuseIPDB and OTX. Accepted cost: an IP that only VirusTotal flags is missed for up to 1 hour when
   the alert also has a new file hash. With a clean file, that alert scores 33 instead of 78.

### Measured

One host file alert, no public IP, on this change's parent and after it (score/confidence):

| Case | Before | After |
|---|---|---|
| No hash (comparison) | 33/39 | 33/39 |
| Unknown hash; rate limited, network error or quota spent | 33/43 | 33/39 |
| Low risk; the same three failures | 17/27, auto-close | 17/24, held |
| Confirmed malware; the same three failures | 48/35 | 48/35, reason corrected |
| EICAR; the same three failures | 73/53 | 73/53, tagged |
| sha256("test"), rate limited | 53/37 | 33/39 |
| Embedded 58/72, embedded 0/72, 404, live clean answer, no key | | unchanged |
| Malicious file and a new public IP, VirusTotal healthy | 33 medium | 73 high |
| Low risk; 5 clean embedded scans and a sixth file with no scan | 0/57, auto-close | 0/57, held |

All eight examples are byte-identical in `scripts/parity_probe.py` before and after. Three assertions
that expected `resolution == "synthetic"` for a failed unknown hash were re-pinned on purpose.

### Checked and left alone

- **Malformed file data can still go unchecked in silence** (D12 above).
- **The IP lookup has a similar fallback.** If every provider fails, the sample feed answers and is
  cached for 1 hour. It needs its own change.
- **Drill reports.** Every drill file event carries its own VirusTotal verdict, so a drill never looks up
  a hash and never reaches a held alert.
