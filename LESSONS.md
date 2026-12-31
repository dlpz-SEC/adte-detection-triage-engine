# ADTE — Lessons

Durable, reusable rules distilled from sessions. One entry per lesson, dated, with a one-line rule.

---

### 2026-06-21 — Bundling React with esbuild needs an explicit NODE_ENV define

**Rule:** When bundling React/ReactDOM with esbuild for the browser, always pass
`define: { "process.env.NODE_ENV": '"production"' }` (or `"development"`). Without it the browser has
no `process`, and React's event delegation **fails silently** — components render but no `onClick`/
state updates ever fire (handlers are attached, just never invoked). It looks like a dead UI with no
console error.

**How it surfaced:** the standalone `docs/blueprint.html` rendered all 9 layers but every click did
nothing. Diagnosis was slowed because `preview_console_logs` showed stale `reading 'x'` errors from a
prior broken build; the real signal came from an injected `window.onerror` catcher (0 errors after the
define) and from calling a node's `__reactProps$…onClick` directly (worked) vs. a real click (didn't).

**Corollary (preview harness):** for a clean-error check, inject a `window.onerror` catcher and read it
after reload — don't trust `preview_console_logs` (cumulative, survives reloads). `preview_screenshot`
can hang on heavy single-file React pages; verify via `preview_eval` DOM/geometry assertions instead.

---

### 2026-07-09 — Module-level singletons + `load_dotenv` defeat per-test env isolation

**Rule:** A conftest that only *pops* env vars (e.g. `ADTE_ABUSEIPDB_KEY`) does NOT guarantee mock
mode. Two things reload real values mid-suite: (1) the first `import adte.server` in any test runs
module-level `load_dotenv()`, repopulating keys from a local `.env`; (2) a module-level singleton
(`_get_aggregator()`) freezes whatever mode it was first built in. Result: a new test file sorted
early alphabetically can flip the whole suite into LIVE threat-intel mode — real API calls, 15s VT
sleeps, non-deterministic results poisoning mock-expecting tests. **Fix:** in the autouse fixture,
after popping keys, also **reset the singleton** to a keyless instance
(`threat_intel._aggregator = ThreatIntelAggregator()`). Any test-order flake that appears only in the
*full* run but not in isolation → suspect a shared module-level singleton or a `.env` reload, not the
new test.

---

### 2026-07-09 — flask-limiter counters span the whole pytest process

**Rule:** flask-limiter's in-memory counters are process-global and cumulative across test files, so
adding tests that POST to a rate-limited route can push *later* files' tests over the limit → spurious
429s. Disable it in the autouse fixture via `server.limiter.enabled = False` — **not**
`app.config["RATELIMIT_ENABLED"] = False` (flask-limiter 3.x reads that only at init, so a runtime set
is ignored). Same class of bug as the singleton above: a failure that only shows in the full-suite run.

---

### 2026-07-09 — Name-reference dead-code scans lie on decorator-heavy code

**Rule:** An AST scan for "functions never referenced by name" flags every Flask route handler,
`before_request`/`after_request` hook, error handler, and pydantic `model_validator` as dead — they're
invoked by decorators/framework, never by name. On this codebase it produced 14 candidates, all false
positives. Trust `ruff --select F401,F811,F841` (imports/redefs/unused-locals) for real dead code;
treat name-reference scans as a hint list to hand-verify, never an auto-delete list.

---

### 2026-07-10 — Module-level state breaks silently under gunicorn --workers N

**Rule:** Any module-level mutable state (a sessions dict, a cache, a counter) is PER-PROCESS.
With `gunicorn --workers 2`, a login stored in worker A's dict is invisible to worker B, so
~half of authenticated requests randomly 401 "Session expired" while `/api/auth-check`
(landing on the right worker) still says logged in. The tell is *intermittent* auth/state
flakiness in production that never reproduces locally (dev server = 1 process). Fix: move the
state to a store all workers share (SQLite table beside the audit log here; Redis at scale) —
and store session tokens hashed, so a DB read can't hijack sessions. Verify with a true
cross-process test: two separate interpreters sharing the DB file, login in one, authenticate
in the other. Locks (`threading.Lock`) do NOT help — they only serialize threads inside one
process.

---

### 2026-07-10 — `load_dotenv(override=True)` at import beats pre-set test env vars

**Rule:** `adte.server` calls `load_dotenv(..., override=True)` at module import, so any env var
you set BEFORE `import adte.server` (test keys, quota overrides) gets silently replaced by the
`.env` value — the tell is "Invalid API key" for a key you just set. In standalone test scripts,
set env vars AFTER the import (conftest's autouse fixture already runs post-import, which is why
pytest never hits this).

**2026-12-17 repeat, the other direction:** blanking or deleting `ADTE_*` vars before the import
does not make a probe "no keys" either. The `.env` keys load anyway and the probe makes live
AbuseIPDB/VirusTotal/OTX calls (the startup log said "3/3 sources configured"; caught only
because the log showed real HTTP errors). For an offline probe, first replace `dotenv.load_dotenv`
with a no-op and block `socket.socket.connect`, then check the log says "0/3".

---

### 2026-07-10 — Verifying an auth-gated deploy without credentials

**Rule:** When a deploy's only behavioral change is behind login (401 fires before body parsing),
two unauthenticated signals still prove the new build is serving: (1) **new-route probe** — POST
the newly added path; 404 = old build, 401 = new build (the route now exists and answered with
its auth gate); (2) **bundle grep** — `curl .../bundle.js | grep <new code marker>` for frontend
changes. Used together they confirm a Railway deploy end-to-end with zero key handling.

---

### 2026-07-11 — A workflow's own result summary can miscount agents that errored out

**Rule:** When an adversarial-review (or any fan-out) Workflow hits the session token limit or a
mid-response API drop, individual agents fail — but the script's post-processing may bucket a
finding whose *verifier* died as "refuted" (verdict absent → not `refuted === false`), silently
discarding real findings. The tell: the `<failures>` list names `find:*`/`verify:*` agents and
`agents_error > 0`. Don't trust the confirmed/refuted tally when agents errored. Distinguish
`unverified` (verdict null) from `refuted` (verdict.refuted === true) in the script, and re-run
the dead dimensions in a follow-up workflow before believing "0 confirmed." Round 1 of the
Phase-30 review lost 2 finder dimensions + 6 verifiers this way; round 2 surfaced 7 more real
findings the truncated round would have implied didn't exist.

---

### 2026-07-12 — Add an aggravator signal additively, not by share-renormalization

**Rule:** When adding a new signal to a weighted 0-100 scorer where the signal is meant to
only *raise* risk (an aggravator — correlation context, reputation, etc.), add its points on
top (`risk = min(100, core + points)`), do NOT grow the denominator and renormalize
(`risk = raw*100/(100+W)`). Share-renormalization is **non-monotonic**: a low-scoring new
signal drops the denominator's fill-ratio, so a strong core score goes DOWN when the signal
fires weakly. Phase 31's first design did exactly this and downgraded the Wazuh skip case
78→67 (high→medium) on a single correlated sibling — correlation *lowering* a verdict.
Additive uplift is monotonic by construction, keeps the existing weights' meaning intact, and
(bonus) leaves the core scoring block literally untouched, shrinking a change-controlled diff.
Reserve share-normalization for signals that can legitimately pull a score in either direction.

---

### 2026-07-12 — Self-exclusion must extend to every derived/cached aggregate, not just the direct query

**Rule:** When a computation deliberately excludes an entity from itself (a re-triaged alert
must not count as its own correlation "sibling"), auditing the direct row query is not enough —
any *pre-aggregated* value read alongside it was computed over the FULL set and silently
re-includes the excluded entity. Phase 31's peek self-excluded the incident from
sibling_count/tactics/max-risk (per-row `WHERE incident_id != ?`) but read `kill_chain_detected`
from the case-level stored blob, which was computed over all members including this one → a
re-triaged member could self-award the +5 kill-chain bonus off its own tactics. Fix: recompute
the aggregate over the self-excluded set, don't read the cached whole-set value. The tell: a
finding says "field X honors the exclusion but field Y (an aggregate/rollup) doesn't."

---

### 2026-07-13 — An optional feature's new output keys must be conditional, or byte-parity dies

**Rule:** When bolting an optional feature onto an existing *serialized* contract (an API response,
an evidence blob, an audit row) while promising "inactive input ⇒ unchanged output", every new key
must be gated on that feature's data actually existing. An unconditional key breaks parity even
when the feature never fires — `{"files": []}` or `{"file_reputation": {}}` is a *different*
serialization from no key at all, so every existing payload's hash changes and the "byte-identical"
claim is false. Phase 32 added file evidence to `_build_evidence()`; emitting the two new keys
unconditionally would have silently broken all four golden examples while the signal itself was
provably inert. The same discipline already holds implicitly for rationale/signal_summary entries
(only registered signals appear) — make it explicit for evidence and any dict you serialize.

Generalises past scoring: the parity contract is over the **serialized bytes**, not over the
feature's logic. "The code path can't run" is necessary but not sufficient — grep for every dict
literal the output is built from. The cheap enforcement is the one that caught nothing here only
because it was designed in up front: hash the full normalized output of known inputs at a rollback
tag, re-hash after each change-controlled batch, and pin the values in a permanent golden test.

---

### 2026-07-13 — React does not sanitize `href`; allowlist scheme AND host for any URL from alert data

**Rule:** React escapes text children, so it is easy to assume rendering untrusted data is safe. It
is not: `href`/`src` are **not** sanitized, so `<a href={untrusted}>` with a `javascript:` URI is
executable on click, and any `https://` URI is a phishing navigation wearing your UI's chrome.
Phase 32 rendered `data.virustotal.permalink` — a field an attacker fully controls, since malware
metadata *is* attacker-authored — straight into an `<a href>` labelled "VirusTotal report". Fix at
the sink: `new URL(raw)`, require `protocol === 'https:'`, require the hostname to be on an
allowlist, render nothing on mismatch or parse failure. Better still, **derive** the URL from an
already-validated field (the hash) instead of accepting the source's string at all.

Two traps this exposed. (1) **CSP is a backstop, not the control.** Here `script-src` without
`'unsafe-inline'` happened to block the `javascript:` escalation — so the bug graded phishing, not
stored XSS. That is luck, and it silently becomes stored XSS the day someone adds `'unsafe-inline'`
for a chart library. (2) **In a security tool, "the SIEM is trusted" is wrong** — the whole payload
describes what an adversary did, and the triage endpoint accepts analyst-pasted JSON. Treat every
alert field as hostile input, and audit the *attack surface* before shipping, not after: functional
tests and byte-parity proofs both passed while this sink was wide open.

---

### 2026-07-16 — Reproducing a mechanism is not confirming a diagnosis

**Rule:** Before fixing a reported symptom, **observe the failing path itself** — one probe of the
actual request beats any amount of plausible theory. A reproduction proves a mechanism *exists*; it
does not prove that mechanism *produced this symptom*. Both can be true at once, and the coherence
of the story is what makes the error invisible.

The queue rendered zeros. The theory: intel keys set → VirusTotal sleeps 15 s/lookup → ~10 IPs →
~150 s → gunicorn `--timeout 60` kills the worker. It was mechanically real — measured 15.0 s per
lookup — so it got fixed and shipped, and the dashboard **still showed zeros**. The actual cause was
a plain `401`: sessions are wiped by every redeploy, and the UI mistranslated auth failure into
"WAZUH UNAVAILABLE". A single `curl /api/queue` would have shown `{"error":"Authentication
required"}` in seconds, before any code was written. The throttle fix was worth keeping — it closed
a real DoS — which is precisely the trap: **a fix that is independently correct feels like
confirmation.** The tell is that the symptom survives the fix; treat that as "the diagnosis was
wrong," not "there must be a second bug."

Corollary for HTTP clients: **a non-2xx response with a JSON body defeats the naive fetch chain.**
`.then(r => r.json())` parses a 401 body happily, `.catch()` never fires (it is not a network
error), and the destructured fields come back `undefined` — so downstream code sees "empty data" and
any `else` branch will confidently narrate a cause it never established. Check `r.status` (or
`r.ok`) before `.json()`, and never let a fallback branch assert *why* data is missing unless it
actually knows.

---

### 2026-07-16 — Document the environment a quoted output value depends on, or it reads as a bug forever

**Rule:** Any concrete value pinned in docs (an example score, a benchmark, a sample response) that
varies with configuration must state the configuration it was captured under. Otherwise every reader
who reproduces it under different config files it as a defect — including your future self.

The README quoted the high-risk example as **79**; the test suite golden-pinned it at **99**. It sat
on the follow-up list for two sessions as a confirmed "doc bug". It was neither: with live
threat-intel keys the fixture's IP is not flagged (0 pts → 79), while the mock feed pins
`198.51.100.23` as known C2 (+20 → 99). Both numbers were correct; only the missing "captured with
mock intel / no API keys" caption was wrong. Prefer quoting the value a **fresh clone with no
credentials** reproduces (that is what a reader gets, and what CI pins), then note the variance.

---

### 2026-07-22 — A subagent's negative finding is only as wide as the scope you gave it

**Rule:** When a verification/search agent reports something is **absent** ("no support for this
claim", "no such usage", "unsupported"), the finding is bounded by the files that agent could see —
never promote a scoped negative to a global one. Confirm the negative against the full corpus
before acting on it, especially when the claim could legitimately live in a sibling repo/module the
agent wasn't given.

A resume-accuracy agent scoped to the ADTE repo declared the "KQL" and "GitHub Actions CI" bullets
**unsupported** — and it was right *about ADTE*. But both are real in other portfolio repos
(`detection-as-code` has the CI workflow; the SQL threat-hunting lab has 7 `.kql` files). Acting on
the agent's negative would have deleted true, defensible resume claims. A positive finding ("here it
is, at file:line") is self-validating; a negative one carries the search boundary as an invisible
premise. This is the same failure mode as the 2026-07-16 diagnosis lesson — an internally-coherent
result that is wrong because of what was outside the frame.

---

### 2026-07-22 — Probe the live auth surface before writing "click here to try it"

**Rule:** Before documenting a deployed demo as interactive ("click here and run it"), probe the
live auth surface anonymously first — hit the actual endpoints a first-time visitor would, un-keyed,
and see what returns 200 vs 401/403. Write the invitation to match what an anonymous visitor can
*actually* do, not what you (an authenticated operator) can do.

The first README pass this session promised a working triage demo that the login wall blocked. A
live probe (anonymous `POST /api/triage` → **401**) showed only the SPA shell and `/api/examples`
are open to an anonymous visitor; running triage needs a key. The fix was both to correct the copy
*and* to hand the recruiter a passkey inline — but the copy would have shipped a broken promise if
the live surface hadn't been probed. Deployed auth posture is empirical; never infer it from the
code you remember writing.

---

### 2026-07-22 — String/quoting syntax must match the TOOL you're calling, not the host OS

**Rule:** This box exposes two shells — the Bash tool (POSIX sh) and the PowerShell tool. Multi-line
strings, here-docs, and quoting must use the syntax of the *tool you're invoking*, not the syntax of
the underlying OS. On Windows it is tempting to reach for PowerShell idioms in the Bash tool; they
mangle silently.

The first commit this session used a PowerShell here-string (`@'…'@`) as a `git commit -m` body
*inside the Bash tool*. Bash doesn't parse `@'…'@`, so the message came out mangled; it had to be
repaired with `git commit --amend` before the push. For a Bash-tool multi-line commit message use a
heredoc (`git commit -m "$(cat <<'EOF' … EOF)"`) or repeated `-m` flags; reserve `@'…'@` for the
PowerShell tool. The OS is Windows either way — the deciding factor is which tool the call routes
through.

---

### 2026-08-16 — Verify a subagent's proposed FIX against the tests, not just its finding

**Rule:** An adversarial/review workflow hands you plausible findings AND plausible remediations,
and a proposed fix carries the same "internally-coherent yet wrong" risk as a finding. Before
shipping any agent-proposed fix — especially to a golden-pinned or correlation subsystem — trace it
against the real test suite and the demo showcase. A fix that reads as free hardening can be a
regression; a positive fix is not self-validating.

Triaging ADTE's Phase-32 findings, the agents' F5 remediation (gate hash-correlation on per-event
maliciousness) looked like clean, no-waiver hardening. Checked against the suite it would have
fragmented the legitimate 554→87105→553 FIM malware trio (`tests/test_file_integration.py:185-193`
pins the three events to one case): only the VT-conviction event carries a maliciousness signal, so
a benign vendor-patch false positive and a real multi-event malware incident are indistinguishable
at the individual-event level — the gate cannot separate them without a regression. Same failure
family as the 2026-07-22 negative-finding lesson, now extended to *proposed fixes*: run the agent's
fix against the tests before you believe it.

---

### 2026-08-16 — Anchor validation regexes with \A/\Z, never ^/$

**Rule:** In Python, `$` matches *before a trailing newline*, so `re.match(r"^...$", "value\n")`
accepts input a strict validator must reject. Any security-relevant format validator (GUIDs, IDs
interpolated into URLs/paths, allowlist patterns) must anchor with `\Z` (or use `re.fullmatch`),
never `$`.

Caught by the new Sentinel adapter's own test suite: the GUID path-injection guard used `^...$`
and a GUID plus `\n` sailed through (`re.match` + `$` → matched before the newline). One character
of injection surface on values interpolated into fixed-host URLs. Fixed to `\Z`; the parametrized
malformed-input test now pins it. Write the trailing-newline case into every validator's tests —
it is the canonical bypass for `$`-anchored patterns.

---

### 2026-08-16 — An empty workflow result with errored agents is not a clean pass

**Rule:** A multi-agent workflow that returns a well-formed empty result (`0 findings, 0 refuted`)
while its `<failures>`/`agents_error` count is non-zero has performed **zero** review — the empty
result is the absence of reviewers, not the absence of defects. Check the failure/agents_done
counts BEFORE interpreting any aggregate result; if the agents died (session limit, timeout),
either re-run or do the review inline yourself, and salvage the dead agents' partial transcripts
for leads.

The Sentinel-adapter review workflow returned `{confirmed: [], refutedCount: 0}` — structurally a
perfect pass — because all 3 finder agents hit the session usage limit and errored before
returning. Treated as a pass it would have skipped review entirely. Sibling of the 2026-07-22
subagent-scope lesson (a negative finding is only as wide as the scope that RAN — here, zero) and
Phase 31's verify-agents-died miscount; this variant is specifically about aggregate emptiness
masking total reviewer failure.

---

### 2026-08-18 — Read the governing plan file before advising inside its scope

**Rule:** When a plan file governs the work, grep it for the decision *before* recommending
anything in its domain. A plan that records an option as considered-and-rejected outranks fresh
reasoning, and a requirement written in the plan is not optional context to re-derive from first
principles.

Spent several turns recommending a standalone Entra ID P2 trial as the cheaper, more surgical
alternative to Microsoft 365 E5. The child plan already said, at line 20–21: *"M365 E5 30-day
trial for Entra P1/P2 (**not the standalone Entra P2 trial this session recommended**)"* — the
exact option, already weighed and overruled, with my prior recommendation named in the rejection.
Same file, same session: I specified `incident creation ON` for the analytics rule but omitted
`alert grouping ON`, which line 141 states outright (*"incident creation ON + alert grouping ON
or `SecurityIncident` stays empty"*) — an omission that would have produced firing alerts, an
empty incident table, and an hour spent debugging the adapter over a rule setting. One root
cause behind both: advising in the plan's domain without opening the plan. The reasoning felt
sound each time; the plan had already been there and disagreed.

---

### 2026-08-18 — When enforcing a plan constraint, check whether its rationale is still live

**Rule:** A constraint's letter can keep matching after its purpose is spent. Before invoking
"the plan says don't," name what the rule protects and check whether that thing is still
protectable. Over-correcting into rigid compliance after being caught improvising is a second
failure, not a return to safety.

After being corrected for running week-6 work (A1 live wiring) during week 1, I told David to
stop and revert to housekeeping, citing the plan's week-1 "no clocks started" rule. But that
rule exists to prevent *deploying the Sentinel workspace* — which had already happened before
the session began. The 31-day clock was burning regardless of anything done that evening,
~19 spare workspace trials remained, and finishing the work retired precisely the week-6
blow-up scenario the plan's own risk table names ("adapter blocked on live shape surprises").
David pushed back and was correct. Swinging from improvising past the plan to reciting it was
two errors, not one correction followed by compliance.

---

### 2026-08-18 — In Azure/Sentinel, "Connected" is plumbing status, not evidence of data

**Rule:** A connector showing **Connected** means the wiring is attached — not that a licence
entitles the data, nor that any has arrived. Verify presence by querying, never by reading a
status column:
`union withsource=TableName * | where TimeGenerated > ago(24h) | summarize Count=count() by TableName | sort by Count desc`
Also check the blade's active filters before concluding content is missing.

`law-sc200-sentinel` displayed **7 connectors, 7 Connected** — Defender for Endpoint, Defender
for Identity, Defender for Cloud Apps, Entra ID Protection among them — on a workspace with zero
ingestion and $0.00 cost. Every one was licence-gated and dry: the tenant held only Microsoft
Entra ID **Free** and **Office 365** E5 (not Microsoft 365 E5), so none of those products were
entitled. Seven green rows read convincingly as "set up." Separately, the Data connectors blade
defaulted to a `Status: Connected` filter that hid every unconfigured connector, making the
catalogue look nearly empty when it was merely filtered.

---

### 2026-08-18 — An Azure budget alert is not a spending cap

**Rule:** Azure Cost Management **budgets only notify** at their thresholds; spend continues
straight past them. The control that actually halts ingestion is the Log Analytics workspace
**daily cap** (workspace → Usage and estimated costs → Daily cap). Different blade, different
mechanism. Setting the budget and believing you are capped is the dangerous state — a smoke
detector is not a sprinkler.

Surfaced while standing up the Sentinel lab on an **Azure Plan** (MCA pay-as-you-go) subscription
— which, unlike an Azure Free subscription, carries no free-credit buffer, so consumption bills
directly to the payment profile. Both controls are cheap; only one of them stops anything.

---

### 2026-08-18 — Split "not generated" from "not delivered" before debugging a telemetry pipeline

**Rule:** When expected data is missing at a SIEM or log destination, the first move is to confirm
the events exist **at the source**, not to keep inspecting the destination. Every pipeline has a
source-side view independent of the delivery path — Azure's Monitor → Activity log, Wazuh's own
alert log, the Windows event channel. Checking it splits one unknown into two, and the two have
entirely different fixes.

Spent a long stretch of the Sentinel wiring session querying `AzureActivity` in Log Analytics,
getting zero, waiting, generating another event, and querying again — without once opening
**Monitor → Activity log**, the portal view of those same events *before* they enter the export
path. Three plausible causes (nothing generated / not exported / not yet ingested) stayed
collapsed into a single symptom the entire time, so every action taken was a guess across all
three. Companion trap from the same night: **diagnostic settings are not retroactive** and take
10–15 minutes to activate, so any event fired inside that window is lost permanently — establish
that before concluding a setting is misconfigured.

---

### 2026-08-18 — A bare `summarize` always returns one row; row count is not record count

**Rule:** `summarize Records = count()` with no `by` clause emits exactly one row even over an
empty table. A results pane reading **"1 – 1 of 1"** therefore means one *summary* row was
produced, not that one record exists. Read the value in the cell, never the row counter; a null in
a companion `min()`/`max()` column is the corroborating tell that the input was empty. When an
unambiguous answer matters more than a guaranteed row, use `TableName | count` — one column, one
number, nothing to misread.

Caused a wrong read during the Sentinel wiring session: `AzureActivity | summarize
Records=count(), Earliest=min(TimeGenerated)` returned `Records 0` with a blank `Earliest`, and
the "1 – 1 of 1" footer was taken as evidence that data had arrived. Building the analytics rule
on that reading would have produced a rule that silently never fires — the most expensive failure
available at that step, because it is indistinguishable from "still waiting for the schedule."

---

### 2026-08-18 — `python -m package.module` with no `__main__` guard is a silent no-op that exits 0

**Rule:** Zero output plus exit 0 from `python -m <pkg>.<module>` can mean the module was merely
imported and nothing ran — a missing `if __name__ == "__main__":` guard produces a perfect false
pass. Before trusting any CLI invocation's clean exit, confirm the entry point actually executes
(`python -m <pkg>` via `__main__.py`, or the console script). The tell: a command that should
always print *something* (an error, a usage line, a result) printing nothing at all.

The prior session's Handoff recorded the smoke test as `python -m adte.cli --source sentinel`.
That command exits 0 silently — `adte/cli.py` has no main guard; the real entry points are
`python -m adte triage ...` (via `adte/__main__.py`) and the `adte` console script. Run as
written, it would have been read as "adapter authenticated fine, workspace just empty" while the
client secret was in fact invalid — a false pass stacked directly on top of the real bug.

---

### 2026-08-18 — A mocked-HTTP test suite cannot validate a hardcoded cloud audience; smoke live before claiming an adapter works

**Rule:** Any hardcoded external endpoint, token audience, or scope string is unverifiable by
tests that mock the transport — 70 green adapter tests said nothing about whether the string was
one Azure would accept. Until an adapter has made one real call, "tested" means "the code around
the constants is tested." Budget a live smoke as part of shipping, and when a supposedly
identical request succeeds where another fails, **diff the two requests field by field** before
reaching for temporal explanations — a deterministic failure on repeat rules out propagation,
caching, and "wait longer."

The Sentinel adapter shipped with `_SCOPE = "https://api.loganalytics.azure.com/.default"`;
David's tenant does not hold that resource principal (`AADSTS500011`), while the classic
`api.loganalytics.io` audience works and both query hosts accept its tokens. The first live 400
was misread as new-secret propagation delay; the second, identical 400 disproved that, and the
actual difference was that the working probe had used the `.io` scope all along. Fixed under
waiver (one constant, commit `666e755`) after proving the full path live: token → workspace
query via the adapter's own KQL → 200 with 0 rows.

---

### 2026-08-18 — Azure client secret: the Value is shown once; a GUID in a secret field means the wrong column was copied

**Rule:** An Azure app-registration client secret has two columns: **Value** (~40 chars, mixed
symbols, usually contains `~`) is the credential; **Secret ID** (a 36-char GUID) is a label that
authenticates nothing. The Value is retrievable only at creation — no later blade shows it, so a
suspected-bad stored secret is never "checked in the portal," it is replaced (10 seconds, new
secret, delete the old). Diagnostics: a stored "secret" that is 36 chars with hyphens IS the
Secret ID; other lengths suggest a truncated paste; `AADSTS7000215` is the token endpoint saying
exactly this.

The `.env` from the prior session held an 18-character fragment — flagged on length alone at
session start, confirmed by `AADSTS7000215`, whose message literally warns about the
Value/Secret-ID mix-up. Fixed by minting a new secret and copying the Value column.

---

### 2026-08-18 — Two identical failed UI actions mean switch strategy; for Azure config, Cloud Shell + `az rest` beats driving the portal

**Rule:** When the same UI action fails twice the same way (click lands, page doesn't change;
URL navigation bounces back), the third identical attempt is already a loop — stop and change
layer, don't change coordinates. For Azure specifically, the reliable escape hatch is
**shell.azure.com + `az rest`**: pre-authenticated as the signed-in user, no local install, no
storage account in ephemeral mode, and one PUT with an explicit JSON body both creates the
resource and **echoes back the server-stored state** — configuration and verification in a
single step, immune to portal blade redirects, SPA click interception, and licensing-gated UI.

Driving the Defender portal to Sentinel → Configuration → Analytics, the direct URL
(`/sentinel/analytics`) redirected to Settings → SIEM workspaces every time, and clicking the
nav item showed its tooltip but never navigated. Five-plus attempts (coordinates, refs, SPA
click, full-load URL, re-expanding the collapsed tree) burned ~15 minutes; the user called out
the loop — "you weren't going to figure it out" — and was right. The pivot took one paste: a
scheduled analytics rule with incident creation, alert grouping, entity mappings, and ATT&CK
tags landed via a single `az rest --method PUT`, and the echoed JSON proved every field. The
incident fired five minutes later. Portal UI is for humans; the management plane is for
automation — start at the API when the task is "create a resource with exact settings."

---

### 2026-08-19 — A backgrounded shell inherits drifted cwd, and a launch failure can still exit 0

**Rule:** The Bash tool's working directory persists across calls, including into
`run_in_background` commands — a `cd frontend` from three calls ago silently relocates a
later background command. Worse, the failed launch (`python.exe: No such file or directory`)
reported **exit code 0**, so trusting the exit code would have recorded a test run that never
executed as a pass. Two defenses, both mandatory: anchor every state-bearing command with an
absolute `cd <repo-root> &&` prefix (or absolute interpreter paths), and READ the output of
any gate command — a green exit code with the wrong (or empty) output is a false pass, the
same family as the empty-verify-fleet and `-m adte.cli` no-op lessons.

The full-suite gate before the milestone push "completed successfully" having run zero tests;
the only tell was one stderr line in the output file. Re-run from the repo root: 766 passed.

---

### 2026-08-19 — A ship-it green light mid-refactor means ship the coherent subset, not the half-migrated state

**Rule:** When "commit and deploy" arrives while a multi-phase refactor is mid-flight, neither
obey literally (shipping a broken intermediate state) nor refuse (stalling the user's intent).
Carve the boundary: identify the subset that is complete, verified, and self-consistent; revert
the half-migrated remainder to its last working form; ship the subset with the plan file
carrying the rest. State plainly what shipped and what didn't. A refactor plan whose phases
each end in a working build (the polish plan's per-phase checkpoints) makes this carve trivial
— which is itself a reason to structure phases that way.

Green light arrived one edit into the nav restructure: VIEW_LABELS had dropped keys that live
views still referenced — committing would have shipped undefined page titles to the
recruiter-facing deploy. Shipped Phase 1 (foundation CSS, verified with old JSX) + the
self-contained 4-tile fix; reverted the nav constants; 766 green; deployed clean.

---

### 2026-08-19 — A hidden Browser pane freezes transitions: computed styles lie, screenshots fail

**Rule:** When the in-app Browser pane is not displayed, the page does not composite frames —
screenshots time out ("not compositing frames") AND any CSS property with a `transition` on it
reads a stale mid-animation value from `getComputedStyle` indefinitely (margins stuck at their
start value, link colors from the previous theme), while non-transitioned properties read
correctly. Before diagnosing a "broken layout" from computed-style reads in that state: either
reload the page and read the fresh-load value, or toggle the class with `style.transition =
'none'` applied and read synchronously in the same eval. Never mix the two signals — a value
that disagrees with the stylesheet in a hidden pane is a measurement artifact until proven
otherwise on a fresh load.

Verifying the polish pass, `.content-area` margin read 0px at a 1280px viewport with the rule
plainly present in the stylesheet dump — six calls chasing a phantom regression. A fresh reload
read 240px; the transitions-disabled class toggle proved 56px collapsed / 240px expanded in one
call. The pane had been hidden the whole session (every screenshot attempt failed).

---

### 2026-08-19 — A bare `|| echo OK` on grep turns command failure into a green checkmark

**Rule:** Refinement of 2026-05-24 ("wrap pipe-to-filter commands so empty matches become exit
0"): the wrap itself is a trap when the fallback message asserts success. grep exits 1 for
no-match but 2 for errors (missing file, bad path) — a bare `|| echo "OK: pattern absent"`
prints the same green line for both, so a cwd drift or typo'd path reads as a PASSED
verification. Either verify the inputs exist first (anchored absolute paths — the same-day cwd
lesson), or make the fallback distinguish: `grep pat file; case $? in 1) echo absent;; 2) echo
GREP FAILED;; esac`, or at minimum read stderr above the fallback line before trusting it.

The Phase-6 residue sweep printed three "OK: eliminated" lines while every grep had actually
failed on relative paths from a drifted cwd — the only tell was the grep error text printed
above the fake OKs. Re-run anchored: genuinely clean, but the first pass would have certified
an unverified claim.

---

### 2026-08-20 — A quoted heredoc collapses `\\` to `\`, and the damage is a SILENT no-op

**Rule:** Do not put backslashes in a script passed through a `<<'EOF'` heredoc to the Bash
tool — they arrive halved. In Python that is not a syntax error you notice: a `\`
before a newline inside a triple-quoted string becomes a **line continuation**, so a
multi-line search pattern silently folds into one line and can never match. `str.replace`
returns the string unchanged and reports nothing, so the script prints its success message
having done nothing. Build any needed backslash at runtime — `BS = chr(92)` — or use the
Write/Edit tools instead of a heredoc.

Fixing two `--template-file` lines in a README, the replacement "succeeded" and the lines were
still there. Only an explicit post-check (`grep` for the thing that should be gone) caught it;
the second attempt failed loudly with `SyntaxError: unterminated string literal`, showing
`\` where `\\` had been written — which is what finally explained the first failure.
**Always verify a scripted edit by grepping for the pattern that should now be absent, never
by trusting the script's own success output.**

---

### 2026-08-20 — A glob one level too shallow returns zero hits for EVERY search term

**Rule:** Before believing a zero-hit search, confirm the pattern matched any **files** at all.
`rules\*\*.yml` looks recursive and is not — it matches exactly one directory level, so against
a tree that is three deep it matches nothing, and every term searched comes back "0 hits."
That is indistinguishable from "the term is genuinely absent." Use `-Recurse`/`**` and print
the file count alongside the hit count.

Checking whether a DCR collected event IDs no detection consumed, a shallow glob reported 0
hits for all six IDs — including the two that drive live rules. Taken at face value it would
have contradicted a correct audit finding and justified deleting collection the rules depend
on. Third instance of this failure shape (2026-05-24 hash-vs-content, 2026-08-02
grep-negative-is-not-absence): **a negative result bounds only the search you actually ran.**

---

### 2026-08-20 — A clean compile proves syntax, and only for the bytes you compiled

**Rule:** Two separate traps. (1) A green build says nothing about whether the code is
*correct* — comments, cost claims, and doc commands all pass the compiler while being false.
Anything shipping publicly needs a semantic review against authoritative docs, not just a
build. (2) The proof covers the exact bytes verified: **edit after verifying and the proof is
void.** Re-verify before merging, and never carry a "verified" claim across an edit.

Bicep templates for the Sentinel lab compiled clean in Cloud Shell. An adversarial review
against Microsoft's ARM reference then raised 17 findings, 12 surviving independent
refutation — including a documented deploy command the CLI rejects outright, a retention
value discarding 60 free days, an access-control comment that stated the inverse of what the
flag does, and a DCR collecting an entire event channel against its own stated cost doctrine.
None of it was visible to the compiler. Fixing them invalidated the original compile proof,
so the merge waits on a fresh one.

---

### 2026-08-28 — A regression test that passes before the fix is not a regression test

**Rule:** After writing tests for a defect, **put the pre-change file back and run them.**
Every test that claims to pin the defect must FAIL against the old code. One that passes both
ways is a guard (still worth keeping) or a tautology (worth deleting) — but it is not evidence
the bug is fixed, and a green suite full of them reads exactly like a proven fix.

Eighteen tests were written for the Waiver #2 engine fix. Running them against a pristine
pre-fix `engine.py` showed **8 failed and 10 passed**. The 10 were guards — that the floor is
a floor and not an addend, that an auth event marked `confirmed` never reaches the file
signal — and they stayed. But before running it, all 18 looked equally like proof. The check
costs two commands and is the only thing separating "the tests pass" from "the defect is
gone."

Count carefully, too: the first write-up of this lesson claimed "8 of 13", conflating a
**re-pinned existing assertion** with the new tests. The honest split is 8 of 18 new tests,
plus one existing assertion consciously re-pinned. A verification lesson that miscounts its
own verification is worth less than no lesson.

---

### 2026-08-28 — Prove a parity harness is deterministic before you trust a single hash it prints

**Rule:** A byte-parity proof is only as good as the harness's determinism. **Run it twice
against unchanged code and diff the two outputs BEFORE capturing any baseline.** If the hashes
differ, find the volatile field and scrub it *by exact path*, never by key name — and assert
the path exists, so a later refactor that moves it fails loudly instead of silently producing
a false pass.

The first parity harness for the F1b/F2 fix produced different sha256s on every run against
identical code: `to_output()` embeds a wall-clock `report.timestamp`. Two failure modes were
one step away. Capturing "before", editing, then capturing "after" would have shown all eight
examples "changed" — a phantom regression to chase. And the reflexive fix, sweeping every key
named `timestamp`, would have erased the incident and event timestamps too, hiding any real
change in them behind a proof that still printed green.

---

### 2026-08-28 — A test can pin a bug as a contract, and then the suite defends the bug

**Rule:** When a defect survives a green suite, check whether a test **asserts the defective
behaviour** before concluding the code was untested. A passing test is evidence of a
contract, not evidence of correctness, and the comment beside it is where the mistaken
intent is usually admitted in plain language. Grep the assertions around a bug for wording
like "wins", "overrides", "takes precedence" — that is what encoding a bug looks like.

ADTE's `file_reputation` F2 defect (an unvalidated caller-supplied `vt_malicious` flag
short-circuiting the graduated ratio tiers) sat through a full adversarial review and 766
passing tests. My first explanation was that no fixture exercised the `0 < ratio < 0.5`
tier — **and that was wrong**, caught by a later review pass. The tier *was* exercised, at
`tests/test_file_signal.py:133` (`vt_positives=10, vt_total=72` → 20.0). What actually
protected the bug was the row above it: `(dict(vt_positives=1, vt_total=72,
vt_malicious=True), 40.0),  # flag wins`. A 1/72 false positive scoring a full conviction was
written down as intended behaviour, so every run confirmed it. Fixing the defect required
re-pinning that assertion, which is the tell: **if a fix turns a test red and the honest
change is to the test, the test was the bug's alibi.**

---

### 2026-08-28 — A "read-only" review agent that runs mutation tests leaves the mutants in your working tree

**Rule:** Any review agent told to *verify by running things* can write. Before trusting a
single post-review measurement, **diff the working tree against the pre-review state and
audit every hunk against what you actually wrote.** If anything is off, restore the file
from the tag and re-apply your edits onto known-good bytes — never patch the mutated copy,
because you cannot enumerate what else was changed. And never take your "known-good"
snapshot *after* agents have run.

The Waiver #2 adversarial review was scoped read-only for the finders, but the verifiers
were told "where you can settle it by running something, DO run it". They settled
test-coverage findings the correct way — by mutation testing — and left the mutants in
`adte/engine.py`: the `vt_total > 0` conjunct deleted, and the confirmed-FIM floor's
confidence changed `0.4 → 0.9`. Both matched their own finding text verbatim ("deleting it
passes 779 tests", "0.4 -> 0.9 passes 779 tests"). They also left four `_vfy_*.py` repro
scripts in the repo root, a stray git worktree, and a 981-line copy of the pre-fix engine at
`adte/_engine_baseline.py` — **inside the shipping package**, one careless `git add` from
being committed.

Two things made this nearly invisible. The suite still reported green (784 passed) because
the mutants sat in exactly the branches the review had just proven were unpinned — a mutant
in uncovered code is silent by definition. And the deleted conjunct was a *live* defect: a
caller-supplied `{"vt_positives":0,"vt_total":0}` divides by zero on the request thread. It
surfaced only because a test written *from the finding* failed, and the failure was in the
engine, not the test.

The generalisable trap: the swap-file-and-restore trick (`cp` aside → `git checkout <tag> --
<file>` → run → restore) is itself a state mutation, and a `trap` only protects against
*your own* forgetfulness, not against a concurrent writer. Prefer a throwaway
`git worktree add --detach <tag>` for any before/after comparison — the real tree is then
never mutated and there is nothing to restore.

**Skill impact:** `adversarial-audit` needs an explicit isolation rule — verifiers that
mutate code must do it in a worktree or a copy, and the orchestrator must diff the tree
after the run and before believing any measurement.

---

### 2026-08-28 — Date a record from the clock, never from the artifacts you are reading

**Rule:** When stamping a date into anything durable — a waiver record, a decision log, a dated
lesson — take it from the **system clock**, not from the newest date you happen to have read.
Handoff stamps, commit dates, and file mtimes tell you when *that artifact* was written; they are
evidence about the past, not about now. Check the clock once at the start of any session that will
write dated records, and again if the session runs long enough to cross midnight.

Nine date stamps went into ADTE's change-control records reading **2026-08-22** for work done on
**2026-08-28** — the waiver entry in CLAUDE.md, the `docs/DECISIONS.md` section heading, four
LESSONS entries, and a `decision_policy.py` docstring. The session had opened by reading a handoff
stamped 8/20 and sibling-repo files with 8/22 mtimes, and I anchored on those instead of the date
the environment had already given me. It surfaced only because an unrelated task made me run
`date`. In a repo whose waiver history *is* the change-control audit trail, a six-day error is not
cosmetic.

Two related traps in the same family. A long session can **cross midnight** — this one ran from
8/28 evening into 8/29, so "today" changed underneath the work. And scripts that stamp dates may
report **UTC while you are reasoning in local time**: `cert-roadmap`'s `deadline_check.py` printed
2026-08-29 while the local clock still read 2026-08-28. Neither is hard to handle; both are easy to
never think about.

---

### 2026-08-29 — A diagnosis recorded in your own planning docs is still a hypothesis

**Rule:** Treat a conclusion written in your own roadmap, handoff, or decision log the way you'd
treat a claim from anywhere else: as evidence that *someone once believed it*, not that it is true.
Before it becomes the premise for spending money, starting a clock, or telling someone what to do,
go read the primary source. Diagnoses are the most dangerous entries in a planning doc, because
they get restated as fact by every session that inherits them — including yours.

The 12-week roadmap had carried "security tables stay 0 because they're license-gated under O365 E5
/ Entra Free" since 2026-08-18. I repeated it to David as settled fact and built a recommendation on
it. Checking Microsoft Learn took four minutes and refuted it: *Integrate Microsoft Entra logs with
Azure Monitor* lists **no license-tier prerequisite**, and sign-ins are a **Free-tier report**. The
likelier cause of the empty tables was mundane — the Entra diagnostic setting was probably never
created (it is separate from the Windows-events DCR that *was* built), and a one-admin lab tenant
barely generates sign-ins.

The cost of not checking would have been real: it was about to justify starting a paid-conversion
trial clock to buy access to data that is free. **When a documented blocker is the reason you are
about to spend something, that is exactly the claim to verify first** — the ones that cost money are
the ones worth four minutes.

Corollary found the same session: the same doc-check overturned a *second* inherited belief, that
the Microsoft 365 Developer Program is open free signup. It is now restricted to Visual Studio
Professional/Enterprise subscribers, partner-program companies, and Premier/Unified Support
customers. Vendor program terms drift; anything a plan asserts about a third party's free tier has a
shelf life.

---

### 2026-09-03 — `/tmp` in Git Bash is not `/tmp` to the Windows Python interpreter

**Rule:** When a shell step writes a file that a Windows-native program will read
(`.venv/Scripts/python.exe`), pass an explicit `C:/...` path — the session scratchpad — never
`/tmp`.

`curl ... -o /tmp/queue.json` succeeded, then `python -c "open('/tmp/queue.json')"` raised
`FileNotFoundError`. Git Bash maps `/tmp` to its own MSYS temp directory; the Windows interpreter
resolves `/tmp` against the current drive root. Two tools, one path string, two different files.
It cost a round-trip in the middle of a production deploy verification.

---

### 2026-09-26 — A production verification probe is a write if the endpoint logs

**Rule:** Before sending anything to a public deployment to prove a deploy landed, ask what the
request persists. If it writes, either pick a non-persisting discriminator or name the cleanup in
the same breath and do it.

The 2026-09-03 deploy check POSTed a crafted incident to `/api/triage` because it was the only
input that separated the old build (500) from the new one (200) — a sound technique. But
`/api/triage` writes an audit row and a case. `DEPLOY-PROBE-0904` was still in the public
production audit log 22 days later, in a screenshot David took of the page recruiters see. It
survived only because nothing deployed in between. Extends 2026-07-10: new-route 401-vs-404 and
bundle grep are non-persisting, so they come first; a discriminating POST is the last resort, and
it carries a cleanup step.

---

### 2026-09-26 — When the UI shows blank reference data, first check it reads the server's field at all

**Rule:** Before debugging a lookup, grep the frontend for the server field that already carries
the answer. A client-side copy of server reference data drifts silently; the fix is deleting the
copy, not extending it.

`T1090.003` rendered with no name, tactic or NIST while `/api/triage` returned its full details in
`mitre_details`. The SPA never read that field. It looked every card up in a hand-maintained
13-entry dict (`MITRE_TECH_MAP`) that had no `T1090`, so any native ATT&CK ID from a real alert
outside those 13 blanked the same way. The YAML was correct the whole time.

Corollary, same investigation: **an output that never varies across inputs is a constant, not
analysis.** The deterministic report returned `["DE.CM-1", "DE.CM-7", "RS.AN-1"]` for every
incident, labelled "CSF 2.0" — and 15 of the YAML's 42 NIST IDs point at subcategories CSF 2.0
doesn't have. Checking a framework citation against the publisher's own text (here NIST CSWP 29)
is the same four-minute check as 2026-08-29.

---

### 2026-09-27 — A background workflow is only as durable as the session running it

**Rule:** Before any restart, power-off, or wrap, export a running workflow's finished agent
results from its `journal.jsonl` to a durable file. And when one stage runs far past its peers,
read that agent's transcript timestamps instead of waiting: silence is not progress.

Two failures in one session. After an app restart, `Workflow({scriptPath, resumeFromRunId})`
was refused: the tool no longer recognised its own persisted script, so the review had to be
re-authored from scratch with the implementers' results pasted in. Later, one of two drafting
agents hung on a single tool call for eleven hours (01:52 to 12:59) while its sibling finished
in twenty minutes; nothing times out an agent, and the only symptom was a quiet session. The
research and the finished draft survived only because the journal is on disk; they were exported
beside the plan before the wrap, so a continuation run can take them as `args`.

---

### 2026-09-27 — Worktrees share the stash: a "read-only" verifier's `git stash` lands in the main repo

**Rule:** When a review agent needs a scratch worktree, tell it to discard changes there with
`git checkout -- .` or `git worktree remove --force`, never `git stash`. Stash refs are shared by
every worktree of a repository.

A backend reviewer applied the Phase 1 patch inside a temp worktree at the parent commit, then
`git stash`ed it to revert. The worktree was removed cleanly, but `stash@{0}` appeared in the main
repo, and dropping it was then blocked as irreversible, leaving it for David. Extends 2026-08-28
(a read-only reviewer that runs mutation tests leaves mutants in the tree): "read-only" has to
name the git operations it forbids, not just the files.

---

### 2026-09-27 — The in-app Overview is public copy; audit it with the claim ledger like the README

**Rule:** Any change to `frontend/src/overview.jsx` goes through portfolio-sync's claim audit
(`verify_claims.py` plus a per-claim check against code), the same as the README. Its STATS are
not the only claims on the page.

A four-agent claim audit of the live Overview found 53 inaccurate or overstated statements. It
said the Sentinel adapter used "a least-privilege reader app registration", which no artifact
supports. It claimed "malformed input returns 422, never 500", while an IPv6 `ip_address` 500s.
It said the injection corpus "runs in CI", but there is no CI, and it cited 30 payloads where the
test file defines 28. The page had been checked only for its four stat tiles, because
portfolio-sync's downstream table lists the README and RUNDOWN but not the page every visitor
sees first.

---

### 2026-09-28 — Cutting a verified sentence can re-create the claim the verification removed

**Rule:** After condensing or merging copy that already passed a claim audit, run the accuracy
check again on the shortened text. A dropped qualifier is an added claim. And when critics from
different lenses propose fixes to the same sentence, reconcile them against the accuracy evidence
before applying any: each verifier judges only its own lens.

The Overview went through two critic rounds (105 confirmed defects) and was then condensed by
about a fifth. A third round found 10 new defects, all created by the cutting: "OCSF-inspired"
had become "modeled on OCSF", "the same scenario, noise level and seed" had become "the same
choices" (the seed is optional), and "169.254.169.254, metadata.google.internal" had become "the
cloud metadata endpoints" (others get through). Separately, a style verifier confirmed the
rewrite "a clean file scan leaves the score unchanged" in the same round an accuracy critic
showed a confirmed-FIM alert still gets a 15-point floor on a clean scan.

---

### 2026-09-28 — A layout measurement of something not rendered reads as a pass

**Rule:** Before trusting a fit or overflow number from the Browser pane, assert the measured
element is rendered at the size you expect: `display` is not `none`, its box is non-zero, and
`innerWidth` equals the viewport you emulated. Take the reading after the resize settles, not in
the same batch as `resize_window`.

A `getBBox()` check on the wide pipeline SVG returned exactly 0 slack for all 31 labels, which
reads as "everything fits". The SVG was `display: none` at the pane's current width, so every
box was zero-sized. Separately, right after emulating a 375px phone, `innerWidth` read 573 and a
container read 129px wide, which looked like an overflow bug; a later reading at a settled 375px
showed none. Same family as 2026-08-19 (hidden-pane computed styles) and the user-level fan-out
lesson: a measurement that could not have failed is not evidence.

Addendum 2026-10-01: a custom 375x812 size did not take at all (`innerWidth` stayed 616); the
`mobile` preset followed by a page reload did. Read `innerWidth` before every phone-width check.

---

### 2026-10-01 — A superseding banner does not retire the sentence it supersedes

**Rule:** When new work contradicts a claim in CLAUDE.md or another doctrine file, edit or strike
the old passage itself, and grep the file for the old claim's keywords before writing the update.
A banner at the top saying "now true" does not stop a reader from acting on the body text that
still says "false".

Phase 29 (2026-07-09) wired `llm_enrich()`, and the CLAUDE.md banner said so. Two body passages
kept saying "intentionally left unwired" and "`llm_enrichment` is always `null`" for twelve
weeks, and the second sat under Architecture Notes, the section a session reads as current
fact. An exploration agent found the contradiction only because it read the route. Both
passages were corrected on 2026-10-01 (`server.py:887`, `:1048`).

---

### 2026-10-01 — When one HTML file ships to two hosts, carry your own reset

**Rule:** If the same page is both opened locally and published somewhere that wraps it (an
Artifact skeleton, a CMS template), put every base rule it depends on in the page itself. The
most common one is `[hidden] { display: none !important; }`, because any class that sets
`display` otherwise overrides the `hidden` attribute.

The interactive ADTE system map hid its inspector and trace bar with `el.hidden`. The Artifact
skeleton injects the `[hidden]` rule, but the standalone kit file did not have it, so locally an
empty details panel sat over the page on load. The page looked correct in one host and broken in
the other, and only a render of the standalone copy showed it.

---

### 2026-10-01 — A review that names a failure class has not listed its instances; enumerate them

**Rule:** When outside advice names a class of defect ("in-memory state breaks under N
workers"), grep the code for EVERY instance of that class and rank them by consequence before
accepting the prescription. The instance that matters most may be one the advice never named,
and the prescribed fix may not exist as described.

A recommendation said to move ADTE's rate-limit counters and "queue" to SQLite. Enumerating
module-level state found six instances. The two it named were the mildest: the "queue" was a
5-minute results cache, and the rate limiter's `limits` library has no SQLite backend at all. The
one that changed verdicts went unnamed: the FP registry cache, which never saw a promotion made in
the other gunicorn worker. That was fixed (`e36d27e`), and the worker model was changed so the
rest became exact (`66ac020`). Same family as 2026-08-02 in `~/.claude/CLAUDE.md`: the advice
bounds what it looked at, not what is there.

---

### 2026-10-01 — A layout fix is verified only across every state of the component

**Rule:** When fixing an overflow or overlap, measure every state the component can be in, with
and without each optional child (here: Back link shown or not, LIVE badge shown or not, the
longest title), at each breakpoint you touched. Measuring only the state you fixed proves the fix,
not the absence of a regression.

The Phase 3 header pushed the settings gear off-screen at 375px when the new Back link appeared.
The first fix (title `flex-shrink: 0` + `nowrap`, controls `flex-shrink: 0`) was measured with the
Back link up and after pressing Back, and both read clean. With NO Back link and the LIVE badge up,
the same rules made the title paint over the session counter, where HEAD had let it wrap. Only the
adversarial review caught it, by building the header markup and measuring the states I skipped.

---

### 2026-10-05 — In a parent worktree, a module new in the change resolves to the main tree

**Rule:** When proving new tests fail on the parent commit in a throwaway worktree, any module the
change ADDS still imports there: the venv's editable install (`_EditableFinder` on
`sys.meta_path`) maps it to the main tree's copy, even though pytest's `pythonpath = ["."]` wins
for every module both trees have. Tests of a new module can therefore falsely PASS on the parent.
Run the parent check with the finder removed, and remember `sys.meta_path` holds finder CLASSES,
so filter on the class itself, not `type(f)`:
`sys.meta_path[:] = [f for f in sys.meta_path if "editable" not in getattr(f, "__module__", "").lower()]`.

Phase 4's parent run reported a catalogue test as passing at a commit where `adte/simulation`
did not exist; `importlib.util.find_spec("adte.simulation")` pointed at the main tree. A first
filter on `type(f).__name__` removed nothing, because every entry's type was `type`. Extends the
`parity_probe.py` PYTHONPATH trap: same mechanism, now through pytest.

---

### 2026-10-05 — To commit part of a file that also holds other work, build the commit in a worktree

**Rule:** When a commit must take only some changes to a file whose working copy also carries
unrelated uncommitted work, build that commit's version in a clean worktree, prove it there (full
suite, parent check), then `git apply --cached` the worktree's diff in the main repo and confirm
every staged blob equals the proven file (`git show :path` against the worktree copy) before
committing. Interactive `git add -p` is unavailable here, and hand-staging hunks commits something
nobody tested.

Used twice this session: the two threat-intel commits each touched `server.py`, which also held
the uncommitted Phase 4 drill routes. Both commits went in byte-identical to the trees that passed.

---

### 2026-10-05 — A cap on an ordered loop decides which end gets dropped; choose it on purpose

**Rule:** When you bound work done in a loop (a lookup budget, a batch cap, a page limit), state
which items fall past the bound and check that it is the end you can afford to lose. Data
usually arrives oldest first, so a plain count cap silently drops the newest items, which in an
incident are the late, decisive stage.

The per-alert threat-intel cap (25 live IPs) charged the budget in `enrich()`'s event order.
Sentinel incidents are stored oldest first, so a 26-alert incident left its last IP, the only bad
one, unchecked and fell from medium_risk 61 to low_risk 17. Fix: look IPs up newest first inside
the same budget before `enrich()` runs (`_prewarm_threat_intel`), and mark capped alerts
(`threat_intel_coverage`). The adversarial review found it; my own tests had only counted calls.

---

### 2026-10-15 — A rate limit inside an auth decorator never sees a failed login

**Rule:** On every route, `@limiter.limit` goes directly under `@app.route`, outside
`@require_role`. flask-limiter checks a decorated limit only when its own wrapper runs, not in its
`before_request` middleware, so a role check listed above it answers 401 first and the request is
never counted. Pin the order with a structural test: decorator order is invisible in review, and
a new route copies whatever its neighbour does.

All 17 limited routes had `@require_role` on top, and the uncommitted drill routes had already
copied it. The 2026-09-27 audit saw 14 bad-key POSTs to `/api/triage` (10/minute) all get 401,
none 429. It survived because no test had run an enforced role check with the limiter on: the
conftest disables the limiter, and `TESTING` bypasses RBAC. The same check found two siblings:
`/api/auth/login` and `/api/auth-check` had no limit at all, so a bad `X-ADTE-Key` on
`/api/auth-check` was an unlimited key oracle (100 x 401). `tests/test_rate_limits.py` walks each
view's `__wrapped__` chain by code object, not by attribute, because `functools.wraps` copies
`__dict__` outward and blurs which layer is which. The fix was run under flask-limiter 4.1.1 (the
local `.venv`) and 3.12, which is what `pyproject.toml`'s `<4.0` resolves on Railway: the local
venv is not what production installs. Fixed in `cae2ea0`.

---

### 2026-10-23 — An exposure inventory comes from the platform's variable list, not the repo's notes

**Rule:** When a host may have leaked its environment, list the variables from the host's own
dashboard (names only) and diff them against the code's reads. Repo notes describe intent, not
what is set.

Project CLAUDE.md called `ADTE_WAZUH_*` "useless on Railway" (the indexer is VM-private). That was
about reachability; all four were set there and were in the 2026-10-21 exposed set, while
`ADTE_ABUSEIPDB_KEY`, which the notes said was set, did not appear. Only David's paste of the
Railway Variables page showed both.

### 2026-12-11 — A Railway redeploy of an unchanged commit shows up as statuses, not a new deployment

**Rule:** to rule out deploys in a time window from GitHub's record of Railway deploys, read each
deployment's **statuses**, not only `created_at`. Railway's GitHub app creates one deployment
per commit; redeploying the same commit (a variable edit, the Redeploy button) adds new
`in_progress`/`success` statuses to that existing deployment. Shown on 2026-12-11: the Volume
change and a manual redeploy of `9f66cc9` both added statuses at 08:42 and 08:46 UTC and created
no deployment. Hunt check 13 rests on the 10-17 deployment having no status in the window.

### 2026-12-16 — A public number is counted from the source it describes, and a stale claim repeats across files

**Rule:** before editing a public claim, recount it from the source it describes (here the payload
lists in `tests/test_prompt_injection_adversarial.py`, parsed with `ast`), never from another doc,
and grep every non-history file for the same claim before calling it fixed. Shown on 2026-12-16: the
corpus was 28 payloads, but `overview.jsx` and `docs/INJECTION_GAP_REPORT.md` said 30 and the report's
"REDACTED 21" matched no list (17 + 2 boundary = 19). The "sessions clear on redeploy" claim, false
since the Railway Volume (2026-12-11), sat in the README plus `docs/RUNDOWN.md` and
`docs/WAZUH_MALWARE_INTEGRATION.md`, and `docs/ARCHITECTURE.md` named `adte/llm_assist.py`, which is
`adte/llm/assist.py`. `tools/check_public_claims.py` only guards the test count, so nothing failed.
Dated history under `docs/archive/` keeps its old numbers on purpose.

### 2026-12-17 — Known gap: Wazuh malware demo alerts carry one technique

Wazuh malware demo alerts map only to T1078 (Initial Access); endpoint tactic mapping is thin, ties to the ~33 endpoint score blind spot. Change-controlled, not started.

### 2026-12-17 — Contrast on a translucent tint is measured on the composited color, in each theme and each state

**Rule:** to check text on a tint such as `--accent-dim` (alpha 0.12 in dark, 0.08 in light), composite the
tint over the real surface (dark `#1a2230`, light `#eef3fd`), compute the ratio from the element's rendered
colors, and do it in both themes and for the hover state. The same pair, `--accent` text on `--accent-dim`,
measured 4.34:1 in dark (fails AA, which needs 4.5:1) and 4.65:1 in light (passes), and a hover color added in
the first draft measured 3.09:1 in dark. The queue filter chip text became `--text-primary` (14.01 dark, 16.11
light) with no new color. The same failing pair is still used by the `.pill.active` toggle pills on Cases and
Audit, so a token pair that passes in one theme is not a pass.

### 2026-12-17 — A local page can lag the source twice over: a gitignored bundle and a server that read .env at start

**Rule:** before judging what a local ADTE page shows, check three things: `frontend/bundle.js` mtime against `src/`
(it is gitignored, and a worktree and the main folder each keep their own; the main one was 8 weeks stale), which folder
the server runs from (a worktree has no `.env`, so it runs in demo mode), and that the server started after the last
`.env` edit. An INVALID KEY from the Fill passkey button, when the key in `.env` matches the code literal, means a stale
process. The Alert Queue is readable in demo mode, so a UI check needs no key copied into a worktree.

### 2026-12-17 — ADTE's CLAUDE.md is gitignored, so its edits have no diff, history or backup

**Rule:** `.gitignore:8` lists `CLAUDE.md`, although the workspace CLAUDE.md calls it checked in. Every waiver record and
convention in it exists only on this disk. Before promising a "separate small commit" of a CLAUDE.md edit, run
`git ls-files CLAUDE.md`; empty output means there is nothing to commit.

### 2026-12-17 — A message that tells the user what a retry will do is a claim about the cache behind it

**Rule:** when the UI promises something about a retry, test a SECOND call, not only the first response. The Threat Intel
hash box said "VirusTotal rate limit hit, try again in a minute", but `check_hash` caches every fallback, including a
rate-limited one, for an hour, so the retry returns the cached object with no HTTP call. All 97 new tests passed because
none called twice; a fresh reviewer who read the cache code found it. The banner now says a failed lookup can be kept up to
1 hour. The real fix (do not cache failed hash lookups) changes a cache triage shares, so it is a deferred decision.

### 2026-12-17 — Display-only fields go beside the scoring math, and a mutation check must prove the mutation applied

**Rule:** to add per-provider rows without moving a score, build them from the same results next to the merge and never feed
them back; prove it with a test that restates the old formula independently, `scripts/parity_probe.py` (identical sha256 on
all 8 examples, with `PYTHONPATH` forced to the tree under test, or the editable install imports the wrong one), and a
mutation of the math that makes the pins fail. A mutation script must show it applied (`git diff --stat`) before its test
run counts: mine silently matched nothing twice (CRLF in a multi-line match, then a pattern that occurs twice), and the
"unmutated" run looked like a result.

### 2026-12-17 — A public page's claims outlive a feature's visibility, and a fallback must be described by its path

**Rule:** when `app.jsx` hides or removes a view (`hidden: true` in NAV, the roadmap's 2026-12-14 decision), grep `overview.jsx`
and `README.md` for its label the same day: the Overview still listed Agentic Analysis as a live console view. When a page
describes a failure case, name the path the code takes, not the outcome: an unavailable VirusTotal hash lookup was written as
"scored as no detections", but `virustotal.py` returns a neutral result that `aggregator.py` replaces with `_mock_hash_lookup`
(a small sample table; a miss scores 0). A determinism claim needs the input list checked too: the bundled Tor example
(185.220.101.45) is a public IP, so only the three documentation ranges always answer from the synthetic feed.

### 2026-12-17 — A review covers the diff it read, and a plan's "stop and show" gate is not met by a summary

**Rule:** name which commit a reviewer saw; edits made after its snapshot are unreviewed, so run a second fresh reviewer on the
final diff (it found four more overstatements). When the plan says "stop and show David X before pushing", the question that asks
for the go carries X itself (build, claims check, collect count, screenshots, per-claim verdicts), not a recap: a go for "commit
and PR" was taken as covering the push and David had to ask for the evidence afterwards.

### 2026-12-17 — Probing a local ADTE with the main folder's `.env` spends real provider quota

**Rule:** a probe script run from the main folder loads `.env` (three live threat-intel keys) and makes real AbuseIPDB and
VirusTotal calls, even for a hash like EICAR. Strip `ADTE_*` from the environment and run from a worktree (no `.env`) for a
keyless control; the keyless result (`synthetic-no-match`, score 33) is also what a live answer is told apart from. A live-site
check needs David's own login and a hash outside the mock table (the mock holds only EICAR and one demo entry).

### 2026-12-17 — A pydantic ValidationError is a ValueError, so a route that maps ValueError to 400 reads provider data as bad input

**Rule:** where a route answers `except ValueError` with "bad input", build every model from third-party data inside the
client's own try, so a rejected value becomes that client's error result and never escapes. `/api/intel/hash` returned a false
"hash must be 32, 40 or 64 hex characters" 400 for a valid hash, after spending a VirusTotal call, when VirusTotal sent a
numeric threat label. My fix guarded that one field; the next two reviews found four more bodies (a fractional or negative
count) that raised the same way, because the model call sat outside the try. Fix at the point every variant passes, then run
a probe over the whole class of malformed bodies, not the one you saw. Still open, older than this change: a 400-digit count
(`OverflowError`) and a 100,000-deep nested body (`RecursionError`) are not `ValueError` and give a generic 500.

### 2026-12-17 — The false sentences in a rewritten README were the ones that generalised, so a refuter that searches wider finds what the author's own check missed

**Rule:** after a README rewrite, run a fresh reviewer whose only job is to refute each claim from the code, and give it the
wide-search order for every "only", "never", "every" and "each". My own pass checked every number and still shipped four false
sentences: "only these routes are open" (`/version` and logout are too), "a signal with no data skips" (only travel and MFA
skip), "triage reads only `is_malicious`" (it reads `confidence` too), and "the examples use documentation IPs" (one of four
does). Each was a true fact stretched to a rule. Also: when a rule lives in a gitignored file (`CLAUDE.md`), cite the tracked
one (`CONTRIBUTING.md`), or the public README points at text a reader cannot open. A probe that builds a client from the
environment can silently take the mock path; pass the key to the constructor and print the `resolution` before trusting it.

### 2026-12-19 — A research agent's "verified" field list is a candidate until the vendor's own schema confirms it

**Rule:** before a source enters a plan because it carries a field (device ID, user, geo), fetch the
vendor's own schema or a published sample for that exact path. A first-pass research agent marked
Okta as carrying a device ID on the strength of a third-party gist. A second fetch of Okta's pages
could not confirm `client.device` was an ID rather than a device type (the schema sub-objects render
collapsed). The plan then needed a gate and a named fallback (Entra ID sign-in logs). Re-fetch every
field a decision rests on, and mark the rest unverified in the doc.

### 2026-12-19 — A "covers every route" guard is tested by walking the route table, not a hand list

**Rule:** when a guard claims to cover every route, build its test from `app.url_map`, add a sanity
test that the walk still finds the known routes (so it cannot pass on zero), and keep skips in a
named dict with a reason plus a test that each skip is still a live route. PR 35's shape guard
covered every `get_json` caller, but its test listed six routes by hand and its docstring promised
"routes added later" too; a route using `json.loads(request.get_data())` would have brought the 500
back silently. Mutation-proved: a test-only PUT route parsing that way fails the walk. Also check a
helper's claim before writing it: filling URL variables with `"1"` builds for every converter but
the `uuid` route then 404s.

### 2026-12-30 — A broad except hides a test's real API call, so count attempts instead of raising

**Rule:** clear every paid or external key in `tests/conftest.py`, and prove it by loading a fake key,
replacing the client with a stand-in that writes each attempt to a file, and requiring zero. Two safety
tests called `generate_summary` with no mock. They looked offline because no key was set; a real key in
`.env` would have made each full run send 2 paid calls. A stand-in that only raises proves nothing here:
`_call_claude` catches every exception and returns the template, so the tests still pass.

### 2026-12-30 — Check an LLM narrative against the raw alert, not only against the text it was given

**Rule:** a grounded narrative can still be false when the engine's own output is false. All 4 live
narratives matched ADTE's rationale, yet 3 stated wrong login hours: `_compute_login_hour_anomaly`
prints the baseline's time zone but compares UTC times without converting. Converting the raw event
times to the user's zone showed it (high_risk 12/14 outside, really 0/14; medium_risk 0/5, really 5/5).
When a rationale names a unit or zone, check that the code uses it.
