# ADTE: Autonomous Detection and Triage Engine

<div align="center">

![SOC Engineering](https://img.shields.io/badge/SOC%20Engineering-Incident%20Triage-0B1220?style=for-the-badge&logo=microsoftsecurity&logoColor=white)
![Detection Logic](https://img.shields.io/badge/Detection%20Logic-Risk--Based%20Decisioning-1D4ED8?style=for-the-badge&logo=opensearch&logoColor=white)
![Automation](https://img.shields.io/badge/Automation-Recommend--Only%20Triage-DC2626?style=for-the-badge&logo=githubactions&logoColor=white)
![Explainability](https://img.shields.io/badge/Explainability-Transparent%20Verdicts-6D28D9?style=for-the-badge&logo=googledocs&logoColor=white)

![Multi-Source SIEM](https://img.shields.io/badge/SIEM-Multi--Source%20Ingestion-0078D4?style=for-the-badge&logo=shield&logoColor=white)
![Python](https://img.shields.io/badge/Python-Engineering%20Logic-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Pytest](https://img.shields.io/badge/Testing-Pytest-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white)

**Live demo: [autonomousdetection.up.railway.app/#overview](https://autonomousdetection.up.railway.app/#overview)**

</div>

The app is deployed on Railway and serves the full web UI, so there is no clone,
no install and no local server needed to look around. Anyone can browse the
interface and the four bundled example incidents. Loading the alert queue and
running triage need a passkey, which is provided below. See [Access](#access)
for the split.

---

## Access

The hosted instance runs in **secured mode**, so the data API is not open to the
public internet. What that means for a visitor:

| Available without a passkey | Requires a passkey |
|---|---|
| The web UI and every view in it | Running triage (`POST /api/triage`, `/api/triage/batch`) |
| The four bundled example incidents (`GET /api/examples`) | The alert queue and its 8 seeded demo alerts |
| `GET /health` and `GET /version` (the deployed commit) | Cases, verdict history, analyst feedback, statistics |
| The ATT&CK technique map (`GET /api/mitre/map`) | Threat-intel lookups |
| The Incident Drill scenario list (`GET /api/drill/scenarios`) | Running an Incident Drill |

Until you log in, views that read protected data show a login prompt or the
server's "Authentication required" message. The Alert Queue shows an
`AUTHENTICATION REQUIRED` banner.

To run triage on the hosted instance, open **Settings** and log in. **Reviewers
and recruiters** can use the public recruiter passkey, which carries the analyst
role:

```
5547a65b2cbf0692a5a4a416278713d69465a12b70bf85ac
```

It runs triage and drills, records feedback, and reads the queue, cases, threat
intel, and audit log. It cannot delete anything (that needs the admin role) and
cannot read the configuration endpoint (`/api/config`). Logging in exchanges the
passkey for an 8 hour session held in an HttpOnly cookie; the passkey itself is
never stored in the browser. Sessions live in the server's SQLite database, the
file named by `ADTE_AUDIT_DB`. On the hosted demo that file sits on a Railway
Volume, so sessions survive a redeploy; on a host with an ephemeral disk a
redeploy ends the sessions and one re-login is expected. A session also ends
as soon as the key that opened it is rotated.

Running it locally behaves the same way. With no `ADTE_API_KEY_*` variables set
the server starts in demo mode, where reads are open but any write (triage
included, since it is a `POST`) returns 403. Set one key and log in to use the
local web UI end to end. If you copied `.env.example`, replace its `changeme-*`
values first: the server refuses template keys. The **CLI never goes through
Flask**, so `python -m adte triage` runs with no key configured at all.

---

## Premise

Security Operations Centers (SOCs) are overwhelmed. Analysts spend hours manually triaging alerts, most of which are false positives or low-confidence noise. The ones that matter (credential theft, active intrusions, MFA fatigue attacks) need fast, structured decisions, not ad-hoc guesswork.

**ADTE is an automated first-responder for that triage step.**

When a security alert arrives from Microsoft Sentinel, Wazuh, or another supported source, ADTE evaluates it across five core behavioral signals drawn from real-world attack patterns:

1. **Impossible Travel:** did the user physically teleport? New York to Moscow in 30 minutes is not a VPN quirk; it points to stolen credentials. Speeds between 500 and 800 km/h score partially.
2. **MFA Fatigue:** are there repeated multi-factor authentication (MFA) push denials (3 or more inside 10 minutes)? That is MITRE ATT&CK T1621, an attacker wearing a user down until they accept. A later approval raises the signal's confidence.
3. **IP Reputation:** is the source IP flagged by AbuseIPDB, VirusTotal, or AlienVault Open Threat Exchange (OTX) as command and control (C2), Tor, or a known scanner?
4. **Device Novelty:** is this the first time this device has been seen for this user?
5. **Login Hour Anomaly:** is the activity happening outside the user's baseline hours? The score scales with the share of events outside the window.

Each signal is weighted by its real-world reliability and combined into a 0 to 100 risk score. Two **additive** signals then sit on top of that base (final score capped at 100), each applied only when its evidence exists:

- **File reputation** (up to **+40**): a multi-engine malware verdict when the alert carries a file, from Wazuh's own VirusTotal result or an ADTE hash lookup (see [Wazuh Integration](#wazuh-integration)).
- **Cluster context** (up to **+15**): when the alert correlates with recent related alerts that share a source IP, user, or file hash (see [Alert Correlation and Case Management](#alert-correlation-and-case-management)).

Both are **aggravators only**: they can raise a score, never lower one. The score maps to a verdict:

| Risk Score | Verdict | Recommended Response |
|-----------|---------|-------------------|
| > 70 | **HIGH RISK** | Disable account, revoke sessions, notify SOC Tier 2, open a P1 ticket |
| 30 to 70 | **MEDIUM RISK** | Escalate to an analyst for review |
| < 30 | **LOW RISK** | Auto-close, update baseline |

Scoring is **deterministic**: given the same incident, the same threat-intel answers, and the same correlated-case state, ADTE returns the same score, the same rationale, and the same recommended action. There is no black box. Every decision can be explained signal by signal. Live threat-intel keys and recent related alerts are the two inputs that can change a score between runs, and both show up in the rationale when they do.

ADTE recommends; it does not act. The pipeline ends at an explainable verdict and a *recommended* action, and every medium or high verdict is flagged for human review. Acting on a verdict (disabling an account, revoking sessions, closing an incident) is left to the analyst or a downstream SOAR (security orchestration, automation and response) or ticketing workflow. The `adte` package has no code path that changes an external system. The optional helper scripts in `scripts/` can post a Slack message or open a Linear or Trello ticket; neither disables an account or touches a host.

ADTE is not a SOC replacement. It handles the mechanical triage so analysts can focus on the cases that need human judgment.

---

## What This Is

- Automated triage for security incidents from multiple sources using 5 core weighted signals, plus two additive signals: cluster context (up to +15, correlated related alerts) and file reputation (up to +40, malware verdict). Both are aggravators that never reduce a score.
- Wazuh file integrity monitoring (FIM) and VirusTotal malware-pipeline integration. ADTE ingests rule 554, 87105, and 553 alerts, scores the embedded VirusTotal verdict (or an ADTE hash lookup), correlates the same hash across hosts into one campaign case, and recommends containment. **Triage-only: ADTE recommends, Wazuh's active response executes** (see `docs/WAZUH_MALWARE_INTEGRATION.md`).
- A source-agnostic incident schema inspired by the Open Cybersecurity Schema Framework (OCSF): normalized `events[]` with a per-event `type`, and an incident-level `source`. Severity is derived by the engine; on canonical input a supplied severity is rejected.
- Deterministic scoring (0 to 100 risk score, 0 to 100 confidence).
- Human-in-the-loop by default: it recommends an action and never executes one.
- Explainable decisions with per-signal rationale.
- An **Incident Drill** API that generates a seeded attack scenario, triages it through the real pipeline, and grades the result (API only; there is no drill UI yet).
- A command-line interface (CLI) and a web UI for running triage and reviewing verdicts.

## What This Is NOT

- Not a SOC replacement: human review is required for medium and high risk.
- Not an actuator: it recommends containment, it does not perform it.
- Not a detection rule library: it focuses on triage, not alert generation.
- Not magic: garbage signals in means garbage verdicts out.

## Architecture

```
Security Alert / Incident
  (Wazuh live / Sentinel live / raw Wazuh alert / Sentinel-format JSON)
       ↓
  [Normalize]  ← OCSF-inspired schema; source auto-detected
       ↓
    [Peek]     ← read-only look at open cases (web API only)
       ↓
   [Enrich]    ← threat intel (IP + file hash), user history, false-positive registry
       ↓
    [Score]    ← 5 core weighted signals (travel, MFA, IP rep, device, hours) → 0-100
                 + additive file reputation (up to +40) when file evidence exists
                 + additive cluster context (up to +15) when the peek found related alerts
                 (capped at 100; additive signals never lower a score)
       ↓
   [Policy]    → verdict: LOW / MEDIUM / HIGH
       ↓
   [Report]    → verdict + per-signal rationale + recommended action
       ↓
  [Correlate]  → join or create a case on shared IP, user, or file hash (web API only)
```

The CLI runs Normalize through Report. Correlation and the cluster-context
signal run only in the web API (`/api/triage`, each `/api/triage/batch`
element, and a read-only peek in `/api/queue`). See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the detailed pipeline and
module dependency map.

## Quickstart

**Nothing to install:** the deployed instance is at
[autonomousdetection.up.railway.app](https://autonomousdetection.up.railway.app).
Open it to browse the UI and the bundled example incidents. Running triage there
needs a passkey, as described in [Access](#access).

To run it locally instead (Python 3.11 or newer):

```bash
git clone https://github.com/dlpz-SEC/adte-detection-triage-engine.git
cd adte-detection-triage-engine
pip install -e ".[dev]"
pytest -v

# Run triage on example incidents (offline, no API keys needed)
python -m adte triage --input examples/incident_impossible_travel_mfa_fatigue.json --format pretty --explain
python -m adte triage --input examples/incident_benign_vpn_travel.json --format pretty --explain
python -m adte triage --input examples/incident_needs_human_ambiguous.json --format pretty --explain
```

## Demo

The web UI runs triage on incident JSON and shows verdicts live, with no CLI
required. Paste any `NormalizedIncident` JSON, or use the **Quick Load** tiles to
pre-fill one of the four bundled scenarios (critical, high, medium, low), then
click **Run Triage**. Pasting a JSON array of several alerts routes them to
batch triage automatically.

The deployed instance already serves this UI at
[autonomousdetection.up.railway.app](https://autonomousdetection.up.railway.app);
log in via Settings first so **Run Triage** is permitted. To serve it yourself,
build the frontend bundle first (it is not committed), using Node.js 20 as the
Dockerfile does:

```bash
cd frontend && npm ci && npm run build && cd ..
python -m adte.server
# Open http://localhost:5000
```

**Alert Queue in demo mode.** The queue tries a Wazuh Indexer, then Microsoft
Sentinel, then the demo seed. With no Indexer reachable and no Sentinel
credentials configured (the expected state for the hosted deployment), the queue
serves a curated 8-alert set rather than an empty view: the four identity
incidents above, plus **four raw Wazuh alerts** that carry the malware-response
story end to end.

| Seeded alert | Queue score | Evidence path exercised |
|--------------|-------------|-------------------------|
| `554` file added: `/tmp/malware/eicar.com` | 73 `high_risk` | no verdict yet, so ADTE runs a hash lookup (VirusTotal when `ADTE_VT_API_KEY` is set, otherwise the deterministic synthetic feed) |
| `87105` VirusTotal conviction (58/72) | 73 `high_risk` | **embedded Wazuh verdict**, zero API calls |
| `553` file deleted by active response | 73 `high_risk` | the pre-delete checksum still convicts |
| `87105` on a **second host** | 73 `high_risk` | joins the first host's case by **file hash** |

The queue only peeks at cases and never adds to them, so all four show 73 there.
Once you triage them, each alert gains cluster context from the related alerts
triaged before it: +5 for one sibling, +8 for two, +10 for three or more. Triaging
the second-host alert right after the first conviction gives 73 + 5 = **78**.

These alerts are normalized through `WazuhAdapter.normalize_alert`, the same
ingestion path a live Indexer feeds, so the demo exercises the adapter rather
than faking its output. Click any row to triage it; the malware rows show the
file-reputation signal, the VirusTotal evidence panel, and the correlated
campaign case. No Wazuh credentials and no VirusTotal key are required.

## Wazuh Integration

> **Two ways in, and only one needs infrastructure.**
> **Push (no infrastructure):** POST a raw Wazuh alert straight to `/api/triage`. It is auto-detected, normalized, scored, and correlated. No Wazuh credentials and no VirusTotal key are needed, because a rule-87105 alert already carries Wazuh's own VirusTotal verdict. Anyone can reproduce the full malware path from the bundled JSON.
> **Pull (VM-local):** `/api/queue` and `--source wazuh` query a Wazuh Indexer, `https://localhost:9200` by default, so they only work where that host is reachable: a local virtual machine, not a public deploy.
>
> The cloud threat-intel integrations (AbuseIPDB, VirusTotal, OTX) work for anyone with free-tier API keys.

Pull live alerts from a local Wazuh Indexer (OpenSearch on port 9200):

```bash
export ADTE_WAZUH_HOST=https://localhost:9200   # default
export ADTE_WAZUH_USER=wazuh-indexer-user
export ADTE_WAZUH_PASS=your-password

# Triage alerts from the last 24 hours (up to the default --limit of 500)
python -m adte triage --source wazuh --hours 24 --format pretty --explain

# Cap the run at 100 alerts (a warning is logged if more exist)
python -m adte triage --source wazuh --hours 6 --limit 100 --format json
```

Environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `ADTE_WAZUH_HOST` | `https://localhost:9200` | Wazuh Indexer (OpenSearch) base URL |
| `ADTE_WAZUH_USER` | *(required)* | Wazuh Indexer username |
| `ADTE_WAZUH_PASS` | *(required)* | Wazuh Indexer password |
| `ADTE_WAZUH_VERIFY_SSL` | `true` | TLS certificate checking; `false` is honored only for a localhost Indexer |

**Signal behavior for Wazuh alerts:**

The Wazuh adapter supplies no geolocation and no MFA outcome. The engine
skips those two signals and redistributes their combined weight (55 points)
proportionally across the three evaluable signals, so the full 0 to 100 scoring
range stays reachable:

| Signal | Wazuh behavior |
|--------|----------------|
| Impossible travel (30 pts) | **Skipped**: no geolocation; weight redistributed |
| MFA fatigue (25 pts) | **Skipped**: no MFA events; weight redistributed |
| IP reputation (20 pts) | Evaluated normally |
| Device novelty (15 pts) | Evaluated normally (the agent ID is used as the device ID) |
| Login hour anomaly (10 pts) | Evaluated normally |

With both signals skipped, the effective scale is `100/45`:
- IP + device fire: score 78, `high_risk`
- Device alone: score 33, `medium_risk`

Wazuh agent IDs are not in any user's device baseline, so device novelty fires
on every Wazuh alert today and a Wazuh alert scores at least 33 (medium).

The additive cluster-context signal sits outside this redistribution math; it
is applied after the core score is normalized. Starting from 78, a correlated
Wazuh alert scores 83 with one case sibling (78 + 5). A kill chain needs at least
two siblings, so the lowest chain-boosted score is 91 (78 + 8 + 5).

**Paging and `--limit`:** ADTE fetches 500 alerts per request, up to `--limit`
alerts in total (default 500). Raise `--limit` to page further. A warning is
printed to stderr when alerts are truncated.

## Microsoft Sentinel Integration

> **Two ways in, mirroring Wazuh.**
> **Push (no infrastructure):** POST a Sentinel-format incident JSON straight to `/api/triage`. It is auto-detected and normalized like any other source.
> **Pull (live workspace):** `--source sentinel` queries a real Microsoft Sentinel workspace over the **Log Analytics Query API**. It uses OAuth2 client credentials for an app registration that holds the Log Analytics Reader role, an expiry-aware token cache, strict GUID validation of the tenant, client, and workspace IDs before they reach a URL, and a Kusto Query Language (KQL) query that joins `SecurityIncident` to its `SecurityAlert` rows and maps Account and IP entities into the normalized schema.

Verified against a live workspace: the **first real incident was fetched and
triaged end to end on 2026-08-18**, and the exact wire shape it returned is
locked into the test suite as a sanitized fixture
(`tests/fixtures/sentinel_live_capture.json`).

```bash
export ADTE_SENTINEL_TENANT_ID=<tenant GUID>
export ADTE_SENTINEL_CLIENT_ID=<app registration client GUID>
export ADTE_SENTINEL_CLIENT_SECRET=<client secret, environment only, never committed>
export ADTE_SENTINEL_WORKSPACE_ID=<workspace GUID>

# Triage open (not Closed) incidents from the last 24 hours
python -m adte triage --source sentinel --hours 24 --format pretty --explain
```

| Variable | Description |
|----------|-------------|
| `ADTE_SENTINEL_TENANT_ID` | Microsoft Entra ID tenant GUID |
| `ADTE_SENTINEL_CLIENT_ID` | App registration (client) GUID |
| `ADTE_SENTINEL_CLIENT_SECRET` | Client secret, environment only |
| `ADTE_SENTINEL_WORKSPACE_ID` | Log Analytics workspace GUID |

**Signal behavior for Sentinel Query API incidents:** like Wazuh alerts, they
carry no geolocation or MFA-outcome data, so the travel and MFA signals skip
and redistribute their weight. This is deliberate (`location` and `auth_status`
are set to `None`) so a missing field can never false-fire impossible travel.
The hosted demo ships **no Azure credentials**; live Sentinel pulls run wherever
the four variables are set.

## MITRE ATT&CK Integration

ATT&CK mapping runs end to end through the backend, not as a cosmetic label:

- **Native ingestion.** When a Wazuh alert carries `rule.mitre.id`, those
  technique IDs are ingested onto the event and merged into the verdict's
  `mitre_techniques`. The log source's own labeling is trusted, not
  reverse-engineered.
- **Signal and keyword derivation.** Fired scoring signals and per-event rule
  text are mapped against a curated technique map
  (`adte/data/mitre_technique_map.yaml`, 42 entries covering 40 distinct
  technique and sub-technique IDs) across Credential Access, Lateral Movement,
  C2, Exfiltration, Defense Evasion, Persistence, Execution, and more. The first
  matching entry wins, so sub-techniques are listed before their parents; the
  YAML header documents the rule and a test pins it for T1110.003 over T1110.
- **`mitre_details` in every verdict.** Alongside the bare-ID `mitre_techniques`
  list, each triage response carries
  `mitre_details: [{id, name, tactic, source, nist_csf, nist_csf_name}]`, where
  `source` is `signal`, `native`, or `rule_text`, so the origin of every
  technique is explicit.
- **Advisory enrichment.** `llm_enrichment` resolves native IDs first
  (`source: "native_log"`), then keyword lookup (`deterministic_mapping`), else
  `null`. It is **advisory only** and never affects the verdict, risk score, or
  confidence.
- **Technique frequency stats.** `GET /api/stats/mitre` aggregates technique
  recurrence across the verdict audit log (drill runs excluded unless
  `include_drills=true`). The map itself is public at `GET /api/mitre/map`.

## Alert Correlation and Case Management

Single-alert scoring is only half the triage problem. Real intrusions surface
as *sequences*: the same source IP hitting three different rules in ten
minutes, or a technique progression that walks the ATT&CK kill chain. ADTE
groups related alerts into **cases** (web API only):

- **Entity correlation.** Every alert triaged through the API (single or batch)
  joins an open case when it shares a source IP, user, or file hash with recent
  alerts inside a fixed 60-minute rolling window. Wazuh's `AGENT\system` and
  other service pseudo-users never correlate by user; private (RFC 1918) source
  IPs deliberately do, because internal lateral movement is the story worth
  catching.
- **Kill-chain detection.** Member techniques resolve to ATT&CK tactics, and a
  strictly ascending progression across at least 2 alerts and at least 3
  tactics (for example Credential Access, then Lateral Movement, then
  Exfiltration, gaps allowed) flags the case. Detection uses a
  longest-increasing-subsequence pass over event-time order, so an out-of-order
  arrival never hides a real chain.
- **Case-level escalation, explainable.** The case scores
  `base (worst member) + volume bonus + tactic-breadth bonus + kill-chain
  bonus` (capped at 100), with a per-factor rationale that mirrors the engine's
  signal rationale. Three medium-risk alerts from one IP walking the kill chain
  escalate the *case* to high risk, while **solo (uncorrelated) alerts score
  byte-identically** to the 5-signal engine. The case layer never rewrites a
  verdict after the fact; correlated alerts gain risk only through the engine's
  own additive `cluster_context` signal (below).
- **Context feeds scoring (cluster context).** Before scoring, `/api/triage`,
  each `/api/triage/batch` element, and `/api/queue` take a read-only peek at
  the case store. When correlated siblings exist inside the window, the
  additive `cluster_context` signal adds up to +15 to the alert's own risk
  score (see [Signal Weights](#signal-weights)). The peek excludes the alert's
  own incident ID, so re-triaging an alert never boosts itself, and the queue
  peeks but never adds to a case.
- **API and UI.** `GET /api/cases` (list, filter by open, closed, or all),
  `GET /api/cases/<id>` (members and rationale), `DELETE /api/cases` (admin,
  soft-delete). The web UI adds a Cases view (expandable rows, kill-chain
  chips, member drill-down), a CASE column and per-case summary strip on batch
  results, and a case banner on every triage result.
- **Correlation fails open.** A broken case store yields `"case": null`, never
  a failed triage. Cases persist in the same SQLite store as the audit log, and
  cases idle for more than 30 days are pruned. The window runs on ingestion
  time, so demo fixtures with historical event timestamps still correlate.
  Re-pasting the *same* incident refreshes its existing case membership (no
  duplicate members, so a replayed alert can't inflate the score or fake a
  cross-alert kill chain), while distinct related alerts grow the case.

## Incident Drill

The Incident Drill backend (`adte/simulation/`) generates a seeded,
deterministic attack scenario, runs every alert through the real triage
pipeline, and grades the outcome. There is no drill UI yet; it is reachable
through the API only.

- **Scenarios:** `password-spray` (intro), `identity-exfil` (intermediate), and
  `malware-spread` (advanced), each with low, medium, or high benign noise and
  an optional integer seed. A drill is capped at 25 alerts.
- **Routes:** `GET /api/drill/scenarios` (public, no ground truth),
  `POST /api/drill/run` (analyst; returns alerts, results, and run-local cases),
  and `POST /api/drill/report` (analyst; regenerates the run from its seed and
  returns a report and a debrief, the only place ground truth leaves the
  server).
- **Isolation:** drill verdicts use a reserved `DRILL-` incident ID prefix and
  are hidden from verdict history and statistics unless `include_drills=true`.
  Drill cases live in a per-request store and never reach `/api/cases`, and
  drill dispositions never reach analyst feedback or the false-positive
  registry. Caller-supplied `DRILL-` IDs are rejected (422) on triage, batch,
  and feedback. Generated IPs come from reserved ranges, so drills make no live
  threat-intel calls.

## Threat Intelligence API Keys

ADTE enriches IP addresses against live threat-intelligence sources when API
keys are configured. All keys are optional. With no keys at all, the engine
uses deterministic synthetic lookups suitable for offline testing and
continuous integration (CI).

| Environment Variable | Source | Required |
|---------------------|--------|----------|
| `ADTE_ABUSEIPDB_KEY` | [AbuseIPDB](https://www.abuseipdb.com) | No (synthetic fallback) |
| `ADTE_VT_API_KEY` | [VirusTotal](https://www.virustotal.com) | No (synthetic fallback) |
| `ADTE_OTX_KEY` | [AlienVault OTX](https://otx.alienvault.com) | No (once any key is set, OTX is also queried anonymously) |

### Setup

1. Register for free API keys at each provider.
2. Add keys to your `.env` file (gitignored) or export them in your shell:

```bash
export ADTE_ABUSEIPDB_KEY=your_abuseipdb_key
export ADTE_VT_API_KEY=your_virustotal_key
export ADTE_OTX_KEY=your_otx_key   # optional
```

3. Run triage normally. The engine uses live APIs when keys are set.

### Aggregation Logic

When multiple sources are configured:

- **Concurrency**: for each IP, the configured providers are queried at the same time, and up to 5 of an alert's IPs are looked up in parallel.
- **Confidence**: averaged across all sources that respond without error.
- **`is_malicious`**: `True` if any source flags the IP, or if average confidence is 0.5 or higher.
- **Tags**: merged and deduplicated across sources.
- **Source**: comma-joined provider names (for example `"abuseipdb,virustotal,otx"`).
- **Fallback**: if all configured sources return errors, or every daily quota is spent, the synthetic lookup is used and a warning is logged.
- **Private IPs**: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16` are short-circuited without any API call.
- **Documentation IPs**: the RFC 5737 blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) always answer from the synthetic feed, even with live keys, and spend no quota. They are not publicly routable, so a live feed has no reputation to report for them.
- **Shared address space**: RFC 6598 `100.64.0.0/10` (carrier-grade NAT, overlay networks such as Tailscale) is never sent to a live provider. With live keys it gets a neutral `shared-address-space` result; without keys the synthetic feed answers it.
- **Blank keys**: a key variable that is set but empty counts as not configured.

### Limits and Deadlines

VirusTotal public keys are limited to 4 requests per minute. ADTE **never
sleeps through** that window: when a lookup would land inside it, the VirusTotal
source **abstains** for that observable (the aggregator excludes it from the
confidence average) and the other providers still answer. Waiting instead would
hold one of the server's request threads for minutes on a many-observable alert,
which is how a rate limit turns into a denial of service.

Other bounds on outbound calls:

- At most 25 live IP lookups per alert. IPs over the cap get a neutral `lookup-cap` result.
- On `/api/triage`, lookups still pending after 20 seconds get a neutral `lookup-deadline` result instead of holding the request. Batch triage runs under a 45 second budget.
- Per-provider daily quotas, set with `ADTE_TI_QUOTA_<PROVIDER>` (defaults: AbuseIPDB 1000, VirusTotal 500, OTX 10000 per UTC day).
- A bounded time-to-live (TTL) cache: 1 hour, 1024 entries.

Capped and deadline-skipped IPs are listed in the output's
`threat_intel_coverage`. For high-volume triage, use a commercial key.

## Signal Weights

| Signal | Weight | Rationale |
|--------|--------|-----------|
| Impossible Travel | 30 | Strongest indicator: physically impossible travel suggests stolen credentials |
| MFA Fatigue | 25 | T1621 push-spray pattern, high confidence when followed by approval |
| IP Reputation | 20 | C2, Tor, and scanner feeds, but NAT can cause false positives |
| Device Novelty | 15 | A new device alone is a moderate signal |
| Login Hour Anomaly | 10 | Weakest standalone, best as corroboration |
| File Reputation (additive) | +40 | Malware verdict from the embedded VirusTotal result or an ADTE hash lookup; aggravator only, a clean scan adds 0 |
| Cluster Context (additive) | +15 | Correlated-case siblings plus kill-chain progression; aggravator only |

The five core weights sum to 100 and map directly to the 0 to 100 base score. Two additive signals sit on top (final score capped at 100):

- **File reputation** adds up to +40 when a file event carries a malware verdict: a detection ratio of 0.5 or more adds +40, a partial ratio adds +20, a source-confirmed file keeps a +15 floor even against a clean scan, and a clean scan adds 0.
- **Cluster context** adds up to +15 when the alert belongs to a correlated case: 1 sibling adds +5, 2 add +8, 3 or more add +10, and an ascending kill chain (which needs at least 2 siblings) adds +5 more.

Each additive signal is not applicable (it never enters the signal set) when its input is absent, so a plain uncorrelated alert with no file scores byte-identically to the 5-signal engine. See [docs/DECISIONS.md](docs/DECISIONS.md) for the threshold logic and confidence formula.

## Safety Model

ADTE's safety guarantee is architectural: the `adte` package has no code path
that changes an external system. It produces verdicts and *recommended*
actions; every medium or high verdict is flagged `human_review_required`, and
acting on it is a human or downstream-system decision.

See [docs/SAFETY.md](docs/SAFETY.md) for the full safety model, including the
environment variables reserved for a future automated-containment layer.

## Test Coverage

1295 tests across 60 files in `tests/`: unit, integration, adversarial, and golden-parity tests. CI runs them on every push, and `main` accepts only commits that pass.

Example verdicts (fresh clone, no API keys, deterministic synthetic intel):

| Example | Verdict | Score | Confidence |
|---------|---------|-------|-----------|
| `incident_account_takeover_tor_exfil.json` | **HIGH_RISK** (severity Critical) | 99 | 83 |
| `incident_impossible_travel_mfa_fatigue.json` | **HIGH_RISK** (severity Critical) | 99 | 85 |
| `incident_needs_human_ambiguous.json` | **MEDIUM_RISK** | 43 | 57 |
| `incident_benign_vpn_travel.json` | **LOW_RISK** | 5 | 55 |

> These four values are **golden-pinned** in the test suite (`GOLDEN_SOLO` in
> `tests/test_cluster_integration.py`): any change that moves them by a single
> point fails CI. They are the parity contract that lets additive signals ship
> without touching the core 100-point math.
>
> **Reserved addresses score the same in every mode; real public IPs do not.**
> The impossible-travel example's attacker IP `198.51.100.23` is an RFC 5737
> documentation address, so it always answers from the synthetic feed (pinned as
> known C2) and the example scores **99** with or without live threat-intel keys.
> The account-takeover and needs-human examples carry real public IPs (for example
> the Tor exit `185.220.101.45`), whose live reputation can move their scores when
> keys are configured. The benign VPN example uses only private addresses, which are
> never looked up. The scores above are what a fresh clone and CI reproduce.

## Example Output

### Impossible Travel + MFA Fatigue (HIGH RISK)

Real CLI output (`--format pretty --explain`):

```
  ========================================================
    VERDICT:  HIGH RISK
  ========================================================

  Incident:    INC-2025-0042
  User:        alice@contoso.com
  Severity:    Critical
  Risk Score:  99/100
  Confidence:  85%
  Action:      Immediately disable account, revoke sessions, escalate to Tier-2

  Recommended actions:
    - disable_account
    - revoke_sessions
    - notify_soc_tier2
    - create_ticket_p1

  Signal breakdown:
  Signal                    Score    Max   Conf  Detail
  ------------------------ ------ ------ ------  ----------------------------------------
  impossible_travel          30.0     30  100%  Impossible travel detected — New York -> Moscow: 7510 km in 30 min ...
  mfa_fatigue                25.0     25  100%  11 MFA denials in 10-min window (12/14 total denied) — followed by ...
  ip_reputation              20.0     20   95%  1 malicious IP(s): 198.51.100.23 [tags: c2, cobalt-strike]
  device_novelty             15.0     15   65%  1 unknown device(s): DESKTOP-UNKNOWN (dev-MOSCOW-UNKNOWN)
  login_hour_anomaly          8.6     10   66%  12/14 events outside baseline hours (08:00–18:00 America/New_York)

  ** Human review required **
```

Every number above is reproducible from a fresh clone with no API keys. The
verdict (`HIGH RISK`, above 70) and the severity band (`Critical`, 90 or above)
are distinct: the verdict drives the recommended action, and the severity is
display-only and derived by the engine. Severity bands are Critical (90 to 100),
High (71 to 89), Medium (30 to 70), and Low (below 30).

### Wazuh Malware Conviction (HIGH RISK)

A raw Wazuh rule-87105 alert (`examples/wazuh_malware_02_virustotal_conviction.json`)
POSTed straight to `/api/triage`, with no Wazuh credentials and no VirusTotal
key, because the alert already carries Wazuh's own VirusTotal verdict. Result:
**HIGH RISK, 73/100**, confidence 55, severity High.

| Signal | Points | Engine detail |
|--------|--------|---------------|
| impossible_travel | skipped | location data unavailable; weight redistributed |
| mfa_fatigue | skipped | no MFA events to evaluate; weight redistributed |
| ip_reputation | 0 of 20 | No malicious IPs detected; 1 matched FP registry |
| device_novelty | 15 of 15 | 1 unknown device(s): ubuntu-web-01 (003) |
| login_hour_anomaly | 0 of 10 | All 1 events within baseline hours (07:00 to 19:00 UTC) |
| **core** | **33** | 15 x 100/45, rounded |
| file_reputation | +40 | /tmp/malware/eicar.com: VirusTotal 58/72 engines flagged it malicious (embedded verdict) |
| **total** | **73** | 33 + 40 |

Recommended actions: `disable_account`, `revoke_sessions`, `notify_soc_tier2`,
`create_ticket_p1`, plus the file actions `quarantine_file`,
`preserve_forensic_copy`, `hash_sweep_fleet`, and `isolate_host`. **ADTE
recommends; Wazuh's active response executes. ADTE never deletes.**

See [docs/EXAMPLE_WALKTHROUGH.md](docs/EXAMPLE_WALKTHROUGH.md) for the auth
scenarios with signal explanations, and
[docs/WAZUH_MALWARE_INTEGRATION.md](docs/WAZUH_MALWARE_INTEGRATION.md) for the
malware pipeline's field contract.

## Security

Security review is continuous, not a one-off gate. Every phase that widens the attack surface gets an adversarial audit against an explicit threat model: **alert data is attacker-authored by construction**, and the triage endpoint accepts analyst-pasted JSON, so no field from a security information and event management (SIEM) system is trusted. All findings below have been remediated.

| ID | Severity | Finding | Status |
|----|----------|---------|--------|
| P32-1 | MEDIUM | Attacker-controlled `data.virustotal.permalink` rendered into an `<a href>`. React does not sanitize `href`, so the field was a phishing sink (script execution was blocked only because the Content Security Policy has no `unsafe-inline`) | **Fixed**: `safeVtPermalink` allowlists the scheme (`https:`) **and** the host (`*.virustotal.com`); no link renders otherwise |
| P32-2 | HIGH | The VirusTotal client slept the full 15 s rate-limit window **on the request thread**, and `enrich()` iterated observables one by one, so a 10-observable refresh blocked about 150 s and the sync web worker's timeout killed the request. A self-inflicted denial of service, and attacker-drivable via a many-hash alert | **Fixed**: the client now abstains inside the window instead of sleeping; 3 regression tests pin no-block and no-HTTP |
| H-1 | HIGH | `verify_ssl=False` default in the Wazuh adapter | **Fixed**: the default is now `True`; `ADTE_WAZUH_VERIFY_SSL=false` is honored only for a localhost Indexer |
| H-2 | HIGH | A global `urllib3.disable_warnings()` suppressed TLS warnings process-wide | **Fixed**: scoped to a per-request `warnings.catch_warnings()` context |
| M-1 | MEDIUM | Wazuh alert fields (device names, rule descriptions) flowed unsanitized into the LLM prompt | **Fixed**: fields are sanitized (control and zero-width characters stripped, injection phrases redacted) and capped at 300 characters before prompt construction |
| M-2 | MEDIUM | No HTTP timeout on Wazuh Indexer requests, so the CLI could hang indefinitely | **Fixed**: `timeout=30` on every Indexer request; every other outbound call also carries a timeout |
| M-3 | MEDIUM | `except Exception: return None` in the LLM client swallowed all errors silently | **Fixed**: failures are logged at WARNING level before the fallback |
| M-4 | MEDIUM | The MFA fatigue capitulation check used `denied[0]` (the newest event in Wazuh's descending order) | **Fixed**: uses `min(e.timestamp for e in denied)` regardless of ordering |
| M-5 | MEDIUM | `requests` missing from `pyproject.toml` dependencies | **Fixed**: `requests>=2.32.4` added |
| M-6 | MEDIUM | A broad `except Exception` in the CLI exposed Pydantic field names in error messages | **Fixed**: catches `ValidationError`, `TypeError`, and `KeyError` with sanitized messages |
| L-1 | LOW | No guard for `available_weight == 0`, so a ZeroDivisionError if all signals were skipped | **Fixed**: explicit zero guard before division |
| L-2 | LOW | Malformed false-positive registry YAML entries were silently dropped | **Fixed**: logs a `WARNING` with the offending entry |
| L-3 | LOW | `IPv4Network(strict=False)` accepted ambiguous CIDRs without warning | **Fixed**: tries `strict=True` first; logs a `WARNING` and normalizes on mismatch |

### Hosting-platform incident response (October 2026)

On 2026-10-21 the hosting platform disclosed that environment variables may have
been exposed. The response shipped these changes, and the postmortem
([docs/incidents/2026-10-21-railway-env-var-exposure.md](docs/incidents/2026-10-21-railway-env-var-exposure.md))
is still in progress:

- **Session-key binding:** each session stores a fingerprint of the key that
  opened it, so rotating or removing a key ends its sessions immediately.
- **Placeholder-key refusal:** template values such as `changeme-*` are never
  accepted as login keys, and the server stays locked rather than falling back
  to demo mode.
- **Presence-only configuration:** `/api/config` (senior analyst and above)
  reports whether each key is set, never its value.
- **Detection and response material:** a Sigma rule for Indexer logins from
  unexpected sources (`detections/sigma/`), hunt queries
  (`docs/incidents/hunt/`), and a secret-rotation runbook
  (`docs/runbooks/secret-rotation.md`).

See [SECURITY.md](SECURITY.md) for how to report a vulnerability, and
[docs/archive/PROJECT_PROGRESS.md](docs/archive/PROJECT_PROGRESS.md) for the phase-by-phase build history through August 2026.

## Limitations

- Live Microsoft Sentinel ingestion (`--source sentinel`, Log Analytics Query API) requires an Azure app registration with the Log Analytics Reader role. The hosted demo ships **no Azure credentials**, so its queue serves the demo seed; pasted Sentinel-format JSON works everywhere.
- Live Wazuh *pull* (`/api/queue`, `--source wazuh`) requires network reach to the Indexer, so it is VM-local in practice. The hosted demo uses the push model (POST the alert). The malware integration needs neither Wazuh credentials nor a VirusTotal key, because the alert carries Wazuh's own verdict.
- Recommend-only: ADTE surfaces a recommended action but performs no automated containment.
- Batch triage ships on the **API and UI** (`POST /api/triage/batch`, 25-alert cap); the **CLI** still takes one incident file at a time (no `--batch` flag).
- Correlation and the cluster-context signal run only in the web API, not the CLI.
- Device novelty fires on every Wazuh alert, so Wazuh alerts never score low risk today.
- The Incident Drill has no UI yet; it is API only.
- The LLM summary is optional polish, not decision input.
- The Agentic Analysis view is an explicit in-progress placeholder; it makes no backend call.

## Roadmap

- [x] Wazuh live alert integration
- [x] Multi-source threat-intel enrichment (AbuseIPDB, VirusTotal, OTX)
- [x] Anthropic SDK integration: structured LLM summaries with a deterministic fallback when no key is configured
- [x] Security audit: all HIGH, MEDIUM, and LOW findings remediated
- [x] Full web UI with 11 views, Overview and Settings included (Flask + esbuild-bundled React single-page app)
- [x] Alert router: Slack webhook integration with stdout fallback (`scripts/alert_router.py`)
- [x] Auto-ticket pipeline: Linear and Trello ticket creation for high and medium risk verdicts (`scripts/ticket_client.py`)
- [x] Verdict audit log: SQLite persistence of every triage verdict, read through `/api/verdicts`
- [x] Analyst feedback loop: false-positive and true-positive labels via API and UI; promoting a false-positive IP into the registry needs the senior analyst role
- [x] MITRE ATT&CK + NIST SP 800-61 badges on all verdict surfaces (triage result, queue, history)
- [x] Native MITRE ingestion from Wazuh `rule.mitre.id`; 42-entry technique and sub-technique map; `mitre_details` provenance in every verdict; wired advisory `llm_enrichment`
- [x] Aggregation endpoints: `/api/stats/verdicts`, `/api/stats/mitre`, `/api/stats/feedback`
- [x] Threat-intel bounded TTL cache + per-provider daily quotas; LLM narrative response cache
- [x] Adversarial prompt-injection test suite + gap report (`docs/INJECTION_GAP_REPORT.md`)
- [x] Triage History + Analyst Feedback tabs (Audit Log) with filter and clear controls
- [x] Alert correlation and case management: rolling-window entity correlation (IP, user, file hash), ATT&CK kill-chain detection, explainable case-level escalation, Cases view + `/api/cases` endpoints (Phase 30, later extended by the cluster-context signal below)
- [x] Cluster-context 6th signal: correlated-case context (sibling volume + kill chain) feeds the per-alert score as an additive signal, up to +15 on top of the 100-point core; solo alerts byte-identical, parity golden-pinned (Phase 31)
- [x] File-reputation 7th signal + Wazuh malware-pipeline integration: ingests FIM and VirusTotal alerts (rules 554, 87105, 553), an additive malware verdict (up to +40) built from the embedded VirusTotal result or an ADTE hash lookup, file-hash campaign correlation across hosts, and recommend-only containment actions; ADTE never executes (Phase 32, see `docs/WAZUH_MALWARE_INTEGRATION.md`)
- [x] Live Microsoft Sentinel ingestion: OAuth2 client credentials, Log Analytics Query API (`SecurityIncident` joined to `SecurityAlert`), strict GUID validation, expiry-aware token cache; **first real incident fetched and triaged end to end on 2026-08-18**, with the wire contract locked by a sanitized live-capture fixture (`adte/adapters/sentinel.py`, `tests/fixtures/sentinel_live_capture.json`)
- [x] Batch triage (API and UI): `POST /api/triage/batch` with a 25-alert cap, per-alert error isolation, and frontend auto-routing of multi-alert pastes
- [x] `use_llm=True` query parameter on `/api/triage`: Claude-written narrative summaries when `ANTHROPIC_API_KEY` is set
- [x] Session login: Settings **Log In** exchanges the key for an HttpOnly, SameSite=Strict session cookie via `/api/auth/login`; `/api/auth-check` reports the current session's role; the key is never stored in the browser (this replaced an earlier sessionStorage bearer token)
- [x] Parallel threat-intel calls: AbuseIPDB, VirusTotal, and OTX queried concurrently per IP, up to 5 IPs of one alert in parallel, with real request deadlines; a module-level singleton keeps the per-IP cache across requests
- [x] High-risk example scenario enriched: device novelty and login hour signals now fire (score 55 to 79 at the time; later re-pinned at 99 under the synthetic intel feed, see the Test Coverage table)
- [x] Queue triage cache: 300 s server-side TTL cache by `incident_id`, so the 60 s auto-refresh does not re-triage
- [x] Verdict stat cards: three mutually exclusive cards, High Risk (above 70), Medium Risk (30 to 70), and Low Risk (below 30), counted from each row's verdict; skeleton placeholders on first load
- [x] Alert queue source banner: WAZUH LIVE, SENTINEL LIVE, or DEMO MODE (demo is the expected hosted state, not an outage), plus AUTHENTICATION REQUIRED and INSUFFICIENT ROLE states
- [x] CRITICAL quick-load tile: 4th scenario, a CEO account takeover via a Tor exit, with all 5 core signals firing (solo score 99)
- [x] Cross-view IP navigation: clicking an IP in the Alert Queue or a case opens Threat Intel and runs the lookup; the Threat Intel IP Reputation table and Recent Lookups refill the form or the cached result
- [x] Triage History navigation: technique and phase badges open MITRE / NIST counted across the logged incidents (newest 500 runs), a bundled example's ID re-runs it in Triage, and a header Back link returns to the previous view
- [x] Response-header hardening: full header set pinned by tests (see the Web hardening row below)
- [x] Incident Drill backend: seeded scenarios, real-pipeline triage, graded debrief, isolated from production history (Phase 4)
- [x] Hosting-platform incident response: session-key binding, placeholder-key refusal, presence-only `/api/config`
- [ ] Incident Drill UI
- [ ] Automated containment / response-execution layer (gated); currently recommend-only
- [ ] CLI `--batch` flag (the CLI still takes one incident file at a time)
- [ ] KQL rule pack for upstream detection
- [ ] SOAR-ready JSON action output for open-source orchestration tools

## Skills Demonstrated

Every item below is implemented in this repository and covered by the test suite. There are no aspirational entries.

### Detection Engineering and SOC Operations

| Skill | Where it lives |
|-------|----------------|
| **MITRE ATT&CK mapping**: technique *and* sub-technique IDs, native ingestion from `rule.mitre.id`, explicit per-technique provenance (`signal` / `native` / `rule_text`) | `adte/intel/mitre_mapper.py`, `adte/data/mitre_technique_map.yaml` (42 entries) |
| **NIST SP 800-61 Rev. 3 + Cybersecurity Framework (CSF) 2.0**: verdicts carry the familiar incident-response life-cycle phase, which Rev. 3 maps onto the CSF 2.0 Functions; each report lists the CSF 2.0 subcategories derived from that incident (DE.CM: the monitoring that would surface it; DE.AE: the analysis ADTE performed), quoted from NIST CSWP 29; the audit trail is soft-delete only, so rows are preserved | `adte/intel/nist_csf.py`, `adte/llm/assist.py`, `adte/report.py`, `adte/store/audit_log.py` |
| **Kill-chain detection**: longest-increasing-subsequence over ATT&CK tactic ordering, gap-tolerant, at least 3 tactics across at least 2 alerts | `adte/case_policy.py` |
| **Alert correlation / case management**: rolling-window entity correlation on IP, user, and file hash; campaign detection across hosts | `adte/store/case_store.py` |
| **Risk scoring model design**: weighted signals with proportional redistribution for non-evaluable inputs; additive aggravators that provably never mitigate | `adte/engine.py`, `adte/decision_policy.py` |
| **Threat-intel enrichment**: AbuseIPDB / VirusTotal / OTX aggregation, IP **and** file-hash reputation, bounded TTL cache, per-provider daily quotas | `adte/intel/` |
| **False-positive management**: Sigma-style false-positive registry, analyst feedback loop, role-gated registry promotion | `adte/intel/sigma_fp_registry.py` |
| **SIEM integration**: live Wazuh / OpenSearch ingestion; **live Microsoft Sentinel adapter** (OAuth2 client credentials, Log Analytics Query API, KQL incident and alert join); FIM + VirusTotal active-response pipeline; multi-format auto-detection | `adte/adapters/wazuh.py`, `adte/adapters/sentinel.py`, `docs/WAZUH_MALWARE_INTEGRATION.md` |
| **Log normalization**: OCSF-inspired source-agnostic schema; severity derived by the engine and rejected on canonical input | `adte/models.py` |
| **Attack simulation**: seeded, deterministic drill scenarios graded against ground truth, isolated from production history | `adte/simulation/` |

### Security Engineering (Application Security)

| Skill | Evidence |
|-------|----------|
| **Threat modeling**: alert data is treated as attacker-authored by construction, not as trusted SIEM output | drives the validation below |
| **Server-side request forgery (SSRF) defense**: scheme allowlist, literal-host cloud-metadata and link-local blocking, fail-closed | `_validate_indexer_url` (`adte/adapters/wazuh.py`) |
| **Cross-site scripting (XSS) / unsafe-sink prevention**: URL scheme **and** host allowlisting before any `href`; React does not sanitize `href` | `safeVtPermalink` (`frontend/src/app.jsx`) |
| **Injection prevention**: regex-gated hash before URL interpolation; parameterized SQL throughout | `adte/intel/threat_intel.py`, `adte/store/` |
| **Denial-of-service / resource exhaustion**: non-blocking rate-limit handling, bounded lookups per alert, request deadlines, per-provider quotas, member, IP, and hash caps | `adte/intel/virustotal.py`, `adte/intel/threat_intel.py`, `adte/server.py`, `adte/case_policy.py` |
| **Prompt-injection hardening**: field sanitization, delimiters, adversarial test suite + gap report | `adte/llm/assist.py`, `docs/INJECTION_GAP_REPORT.md` |
| **Authentication and authorization**: role-based access control (RBAC) role hierarchy, constant-time key comparison, HttpOnly / SameSite=Strict session cookies, SQLite session store with key binding | `adte/server.py`, `adte/store/session_store.py` |
| **Web hardening**: cross-site request forgery (CSRF) origin validation behind a TLS proxy (`ProxyFix`), CORS deny-by-default, Content Security Policy with `object-src`, `base-uri`, `form-action`, and `frame-ancestors` locked down, HSTS, nosniff, X-Frame-Options DENY, no-referrer, cross-origin opener and resource policies, 1 MB body cap, rate limits on login and every authenticated route | `adte/server.py`, `tests/test_security_headers.py` |
| **Secrets hygiene**: third-party keys never reach the browser; `.env` gitignored; gitleaks in pre-commit; `/api/config` reports only set or not set; template login keys refused | `adte/server.py`, `.pre-commit-config.yaml` |
| **Incident response**: hosting-platform exposure postmortem, detection rule, hunt queries, rotation runbook | `docs/incidents/`, `detections/sigma/`, `docs/runbooks/` |
| **Adversarial self-review**: audits with independent refutation passes; findings triaged, fixed, and documented | `docs/INJECTION_GAP_REPORT.md`, Security table above |

### Software Engineering

| Skill | Evidence |
|-------|----------|
| **Python 3.11**: full type hints, Google-style docstrings, Pydantic v2 models for every ingested incident and event | entire `adte/` package, `adte/models.py` |
| **Testing**: 1295 tests; unit, integration, adversarial, and **golden-parity** pins that fail CI on a 1-point scoring drift | `tests/` |
| **Change control under risk**: rollback tags, additive-only diffs, and sha256 output-parity proofs before and after every edit to scoring-critical code | `docs/archive/PROJECT_PROGRESS.md` |
| **Concurrency**: `ThreadPoolExecutor` fan-out across providers and IPs, request deadlines, SQLite state that is safe across processes | `adte/intel/aggregator.py`, `adte/intel/threat_intel.py`, `adte/server.py`, `adte/store/` |
| **Databases**: SQLite with `BEGIN IMMEDIATE` race-safe upserts, lazy schema migrations, indexing, retention pruning | `adte/store/case_store.py` |
| **API design**: 30 routes (26 under `/api`), RBAC on every data and mutation route, structured JSON errors with 422 for invalid input, CSV / JSON export | `adte/server.py`, `docs/RUNDOWN.md` |
| **Frontend**: React single-page app (11 views), esbuild bundling, Chart.js, dark and light theming, a CSP with no inline script or eval and one allowlisted script CDN (SRI-pinned Chart.js) | `frontend/src/app.jsx`, `frontend/index.html` |
| **DevOps**: multi-stage Docker (Node build, Python runtime), Railway auto-deploy that waits for green CI, branch-protected `main`, environment-variable config | `Dockerfile`, `.railway/railway.ts`, `.github/workflows/ci.yml` |
| **AI/LLM integration**: Anthropic SDK, prompt-cache marker on the system prompt, response caching, deterministic fallback, advisory-only isolation from the verdict | `adte/llm/` |

---

## Documentation

| Document | What it covers |
|----------|----------------|
| [docs/RUNDOWN.md](docs/RUNDOWN.md) | Full project rundown, including the table of all 30 routes with roles and rate limits |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Pipeline and module dependency map |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Threshold logic, confidence formula, design decisions |
| [docs/SAFETY.md](docs/SAFETY.md) | Safety model and reserved containment gates |
| [docs/EXAMPLE_WALKTHROUGH.md](docs/EXAMPLE_WALKTHROUGH.md) | Signal-by-signal walk through the example incidents |
| [docs/WAZUH_MALWARE_INTEGRATION.md](docs/WAZUH_MALWARE_INTEGRATION.md) | Malware pipeline field contract |
| [docs/EXTENSIONS.md](docs/EXTENSIONS.md) | Adapter contract for adding a source |
| [docs/ALERT_ROUTING.md](docs/ALERT_ROUTING.md), [docs/AUTO_TICKET.md](docs/AUTO_TICKET.md) | Optional Slack routing and ticket scripts |
| [docs/INJECTION_GAP_REPORT.md](docs/INJECTION_GAP_REPORT.md) | Prompt-injection test results and gaps |
| [docs/archive/](docs/archive/README.md) | Archived docs, including the phase-by-phase build history through August 2026 |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting |

## Development

This project was built with AI-assisted drafting and scaffolding to speed up iteration. All code was reviewed, tested, and modified by hand. Final logic, signal weights, and architectural decisions are deterministic and human-owned.

## License

MIT
