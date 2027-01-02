# ADTE: Autonomous Detection and Triage Engine

[![CI](https://github.com/dlpz-SEC/adte-detection-triage-engine/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dlpz-SEC/adte-detection-triage-engine/actions/workflows/ci.yml)
[![Live demo](https://img.shields.io/website?url=https%3A%2F%2Fautonomousdetection.up.railway.app%2Fhealth&label=live%20demo)](https://autonomousdetection.up.railway.app/#overview)
[![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Fdlpz-SEC%2Fadte-detection-triage-engine%2Fmain%2Fpyproject.toml)](pyproject.toml)
[![License](https://img.shields.io/github/license/dlpz-SEC/adte-detection-triage-engine)](LICENSE)

Triage for security alerts from Wazuh and Microsoft Sentinel. Five weighted signals plus two additive
ones give each alert a 0 to 100 risk score, a verdict and a per-signal rationale. It recommends
actions and never executes them.

Python 3.11 · Flask · React · SQLite · Docker · Railway · Wazuh · Sentinel

**Live demo: [autonomousdetection.up.railway.app](https://autonomousdetection.up.railway.app/#overview)**

## Try it

1. Open the demo. The web UI, the four bundled example incidents and the ATT&CK technique map need no login.
2. Open **Settings** and log in with the public recruiter passkey (analyst role):

   ```
   5547a65b2cbf0692a5a4a416278713d69465a12b70bf85ac
   ```

3. In **Triage**, click a **Quick Load** tile (critical, high, medium or low), then **Run Triage**.
4. Open **Alert Queue** for eight seeded demo alerts, **Cases** for correlated alerts, and **Threat Intel**
   for per-provider answers and a file-hash lookup.

The passkey runs triage and drills, records feedback, and reads the queue, cases, threat intelligence
and audit log. It cannot delete anything (admin role) or read `/api/config` (senior analyst and above).
Logging in sets an 8 hour session in an HttpOnly cookie; the passkey is not kept in the browser.
Without a login, protected views show an authentication prompt.

## What it does, and never does

- Reads alerts from Wazuh (live Indexer query, or a pasted raw alert), Microsoft Sentinel (live
  workspace query, or a pasted incident) or the canonical JSON schema, and normalizes them into one
  schema inspired by the Open Cybersecurity Schema Framework (OCSF).
- Is deterministic: the same incident, threat-intel answers, false-positive registry and case state give
  the same score, rationale and recommended action.
- Adds an optional Claude-written narrative (`use_llm`, needs `ANTHROPIC_API_KEY`) after the verdict is
  final. It cannot change the verdict.
- **Never acts.** No code path in `adte/` changes a SIEM, identity provider or host. Every medium or
  high verdict is flagged `human_review_required`. Containment is left to the analyst or to tools such
  as Wazuh's active response. The optional `scripts/` can post to Slack or open Linear and Trello
  tickets; `adte/` does not import them.

## Known limits

- **Host alerts.** Wazuh alerts, and Sentinel incidents pulled through the Query API, carry no
  geolocation or MFA outcome, so those two signals skip and their weight moves to the other three. A
  host alert whose only evidence is an unknown device scores about 33 (medium) within baseline hours.
  The four malware demo alerts score 73, 78, 81 and 83 when triaged in order, because of the
  file-reputation signal and as later alerts join the same case (the queue only peeks at cases, so it
  shows 73 for all four).
- **VirusTotal.** Its free key allows one call every 15 seconds, shared by IP and file-hash lookups. File
  hashes go first, so a new IP's answer can lack VirusTotal for up to 1 hour. A hash lookup that fails is
  reported as not checked and is never counted as clean, and so is any hash past an alert's first 5
  ([details](docs/THREAT_INTEL.md#a-failed-hash-lookup-is-reported-as-not-checked)). With no key, a small
  built-in sample table answers, and a hash not in it scores 0, the same as a clean file.
- **IP fallback.** If every IP provider fails, a built-in sample feed answers (cached 1 h) and flags two real public ranges.
- **User baselines.** Known devices and usual hours come from built-in demo profiles; any other user gets an empty one.
- **Agentic analysis** (natural-language queries, autonomous investigation) is not built. Only a
  placeholder view exists, and it is hidden from the navigation.
- On the hosted demo the Wazuh Indexer sits on a private VM and no Sentinel credentials are set, so the
  queue serves the 8-alert demo seed. Live pulls run where those are reachable.
- The hosted demo runs without a Claude key and shows the template narrative.
- Anthropic keeps prompts and replies for `claude-opus-5-6` for at least 30 days, and up to
  2 years if its safety systems flag them
  ([API and data retention](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention),
  [Covered models](https://support.claude.com/en/articles/15425695-covered-models)).
- The CLI's `--input` takes one incident file per run, and the CLI has no case correlation or
  cluster-context signal. The API and UI batch up to 25 alerts (`POST /api/triage/batch`). The Incident
  Drill is API only.

## Quick start

Python 3.11 or newer. No API keys are needed: with none set, threat-intel lookups answer from a built-in
sample feed.

```bash
git clone https://github.com/dlpz-SEC/adte-detection-triage-engine.git
cd adte-detection-triage-engine
pip install -e ".[dev]"
pytest

python -m adte triage --input examples/incident_impossible_travel_mfa_fatigue.json --format pretty --explain
```

To serve the web UI locally, build the frontend bundle first (it is not committed; Node.js 20, as in
the Dockerfile), then open http://localhost:5000:

```bash
cd frontend && npm ci && npm run build && cd ..
python -m adte.server
```

With no `ADTE_API_KEY_*` variable set, the server starts in demo mode: reads are open and every write,
triage included, returns 403. Set a key in `.env` (see `.env.example`; template values such as
`changeme-*` are refused) and log in through Settings. The CLI never goes through Flask and needs no key.

## How a verdict is made

```
alert or incident (Wazuh, Sentinel, canonical JSON; source auto-detected)
  -> normalize    one OCSF-inspired schema; a severity supplied on canonical input is rejected
  -> case peek    read-only look at open cases (web API only)
  -> enrich       threat intel (IP and file hash), user baseline, false-positive registry
  -> score        5 core signals, 0 to 100, plus two additive signals, capped at 100
  -> verdict      LOW, MEDIUM or HIGH with a per-signal rationale and a recommended action
  -> audit, case  verdict written to SQLite, then joined to a case (web API only)
```

The CLI runs normalize through verdict. Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

| Signal | Weight | What it checks |
|--------|--------|----------------|
| Impossible travel | 30 | A location change faster than a person can travel |
| MFA fatigue | 25 | Three or more multi-factor authentication (MFA) push denials in 10 minutes; a later approval raises confidence |
| IP reputation | 20 | AbuseIPDB, VirusTotal and AlienVault OTX answers for the source IP |
| Device novelty | 15 | A device never seen for this user |
| Login hour anomaly | 10 | Activity outside the user's baseline hours |
| File reputation (additive) | up to +40 | A malware verdict for a file in the alert: Wazuh's embedded VirusTotal result, or an ADTE hash lookup |
| Cluster context (additive) | up to +15 | Related alerts in a case: +5 for one sibling, +8 for two, +10 for three or more, +5 more for an ascending kill chain |

The five core weights sum to 100. Travel and MFA skip when the alert has no geolocation or MFA outcome,
and their weight is spread over the other three so the full range stays reachable. The additive signals enter only when their evidence
exists, and they can raise a score but never lower one; an alert with neither scores exactly as the
five-signal engine does. Thresholds and the confidence formula: [docs/DECISIONS.md](docs/DECISIONS.md).

| Score | Verdict | Recommended action |
|-------|---------|--------------------|
| above 70 | HIGH RISK | Disable the account, revoke sessions, escalate to Tier 2 |
| 30 to 70 | MEDIUM RISK | Escalate to an analyst for review |
| below 30 | LOW RISK | Auto-close, update the baseline; held for review if a file hash could not be checked |

The four bundled examples, run with no API keys (golden-pinned in
[`tests/test_cluster_integration.py`](tests/test_cluster_integration.py)):

| Example | Verdict | Score | Confidence |
|---------|---------|-------|-----------|
| `examples/incident_account_takeover_tor_exfil.json` | HIGH RISK | 100 | 84 |
| `examples/incident_impossible_travel_mfa_fatigue.json` | HIGH RISK | 90 | 90 |
| `examples/incident_needs_human_ambiguous.json` | MEDIUM RISK | 53 | 62 |
| `examples/incident_benign_vpn_travel.json` | LOW RISK | 5 | 55 |

With live threat-intel keys, examples that carry public IPs can score differently. A signal-by-signal
walk-through is in [docs/EXAMPLE_WALKTHROUGH.md](docs/EXAMPLE_WALKTHROUGH.md).

## Integrations

**Wazuh.** Push: POST a raw Wazuh alert to `/api/triage`; it is auto-detected, and no Wazuh credentials
are needed. Pull: `python -m adte triage --source wazuh --hours 24` and the Alert Queue query a Wazuh
Indexer at `ADTE_WAZUH_HOST` (default `https://localhost:9200`) with `ADTE_WAZUH_USER` and
`ADTE_WAZUH_PASS`; the CLI fetches up to `--limit` alerts (default 500), 500 per request. TLS checking
is on unless `ADTE_WAZUH_VERIFY_SSL=false`, which is honored only for a localhost Indexer. File
integrity monitoring and VirusTotal alerts (rules 554, 87105 and 553 in the bundled examples) feed the
file-reputation signal, and the same file hash on two hosts joins one case. ADTE recommends
containment and Wazuh's active response executes it. Field contract:
[docs/WAZUH_MALWARE_INTEGRATION.md](docs/WAZUH_MALWARE_INTEGRATION.md).

**Microsoft Sentinel.** Push: POST a Sentinel-format incident to `/api/triage`. Pull:
`--source sentinel` signs in with OAuth2 client credentials and queries the Log Analytics Query API with
a Kusto Query Language (KQL) join of `SecurityIncident` and `SecurityAlert`. Set
`ADTE_SENTINEL_TENANT_ID`, `_CLIENT_ID`, `_CLIENT_SECRET` and `_WORKSPACE_ID`; the tenant, client and
workspace IDs are validated as GUIDs before they reach a URL. The first real incident was fetched and
triaged end to end on 2026-08-18, and a sanitized capture of the response is pinned in
`tests/fixtures/sentinel_live_capture.json`.

**Threat intelligence.** IPs are checked against AbuseIPDB, VirusTotal and AlienVault OTX; file hashes
against VirusTotal. All keys are optional (`ADTE_ABUSEIPDB_KEY`, `ADTE_VT_API_KEY`, `ADTE_OTX_KEY`). The
Threat Intel view shows each provider's own answer (answered, error, rate limited or not configured)
and where the answer came from (live, built-in sample, private, documentation or shared address), and
has a file-hash box backed by `GET /api/intel/hash` (analyst, 4 per minute). Lookups never sleep
through a provider's rate limit, are capped at 25 live IPs per alert, and start no new lookup after 20
seconds (single triage) or 45 seconds (batch). Bounds, quotas and the cache: [docs/THREAT_INTEL.md](docs/THREAT_INTEL.md).

**ATT&CK and NIST.** Technique IDs in a Wazuh alert's `rule.mitre.id` are ingested as they are. Fired
signals and rule text are mapped through a 42-entry technique map
(`adte/data/mitre_technique_map.yaml`), served at the public `GET /api/mitre/map`. Each API triage response
carries `mitre_details` with a `source` of `signal`, `native` or `rule_text`, and the NIST SP 800-61 phase.

**Cases.** Every alert triaged by `/api/triage` or `/api/triage/batch` joins an open case when it shares a source IP, user or
file hash with alerts from the last 60 minutes. Wazuh's `system` pseudo-users never correlate by user.
A strictly ascending ATT&CK tactic progression across at least 3 tactics and 2 alerts flags a kill
chain. A case-store failure returns `"case": null` and never fails the triage; cases idle for 30 days
are pruned. Design: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

**Incident Drill (API only).** `password-spray`, `identity-exfil` and `malware-spread` are seeded
attack scenarios that run through the real pipeline and are graded (`GET /api/drill/scenarios` is
public; `POST /api/drill/run` and `/api/drill/report` need the analyst role). Drill verdicts use a
`DRILL-` incident ID prefix and are hidden from history and statistics unless `include_drills=true`.

## Security controls

Alert fields are treated as attacker-controlled input, and these controls limit what they can reach.

- **Access:** four roles (read-only, analyst, senior analyst, admin) guard the data routes; only the
  examples, the ATT&CK map, the drill scenario list, health, version, login and logout are open. Keys are compared in
  constant time, sessions in SQLite are bound to the key that opened them, and template keys are refused.
- **Web:** a Content Security Policy with no inline script or `eval` and one allowlisted script host
  (`cdnjs.cloudflare.com`; the Chart.js tag is integrity-pinned), HSTS, `nosniff`, `X-Frame-Options: DENY`, a request-origin check against
  cross-site request forgery, `SameSite=Strict` session cookies, cross-origin requests denied unless
  `ADTE_CORS_ORIGINS` is set, a 1 MB body cap, and rate limits on the data and login routes.
- **Outputs:** a VirusTotal link from an alert renders only if it is `https` on a VirusTotal host.
- **LLM:** the prompt holds the verdict and a sanitized, length-capped rationale inside untrusted-data
  delimiters, and the verdict is computed first.
- **Network:** the Wazuh Indexer URL must be `http` or `https` and may not be a cloud-metadata host
  name or a link-local IP (checked by literal host, with no DNS lookup); every outbound call has a
  timeout; `/api/config` reports whether a key is set, never its value.
- **Secrets:** `.env` is gitignored and gitleaks runs in the local pre-commit hook (CI skips it).

Review findings and where each fix lives: [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md). The
October 2026 hosting-platform incident:
[postmortem](docs/incidents/2026-10-21-railway-env-var-exposure.md), with a
[Sigma rule](detections/sigma/wazuh_indexer_auth_unexpected_source.yml),
[hunt queries](docs/incidents/hunt/indexer-auth-queries.md) and a
[secret-rotation runbook](docs/runbooks/secret-rotation.md).

## Testing and change control

- 1452 tests in 62 files under `tests/`: unit, integration, adversarial and golden-parity.
- CI (`.github/workflows/ci.yml`) runs on every push: pre-commit, tests, a check that the README and
  Overview page test counts do not exceed what pytest collects (`tools/check_public_claims.py`), and the
  frontend build. `main` requires the two checks to pass, up to date with `main`, administrators included.
- `scripts/parity_probe.py` hashes the full output of all eight examples, so a change can be shown not
  to move any score.
- Edits to `adte/engine.py`, `adte/models.py` and `adte/adapters/` need a recorded decision first, with
  a rollback tag and byte-identical example output ([CONTRIBUTING.md](CONTRIBUTING.md); recorded in
  [docs/DECISIONS.md](docs/DECISIONS.md) and [docs/archive/PROJECT_PROGRESS.md](docs/archive/PROJECT_PROGRESS.md)).
- Built with AI-assisted drafting and scaffolding. Signal weights, thresholds and architecture are
  the author's decisions.

## Documentation

| Document | What it covers |
|----------|----------------|
| [docs/RUNDOWN.md](docs/RUNDOWN.md) | Project rundown and the table of all 30 routes with roles and rate limits |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Pipeline and module dependency map |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Thresholds, confidence formula, design decisions, later change-control waivers |
| [docs/THREAT_INTEL.md](docs/THREAT_INTEL.md) | Lookup rules, limits, deadlines, quotas, cache |
| [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) | Findings and where each fix lives |
| [docs/SAFETY.md](docs/SAFETY.md) | Safety model and reserved containment gates |
| [docs/EXAMPLE_WALKTHROUGH.md](docs/EXAMPLE_WALKTHROUGH.md) | Signal-by-signal walk through the examples |
| [docs/WAZUH_MALWARE_INTEGRATION.md](docs/WAZUH_MALWARE_INTEGRATION.md) | Malware pipeline field contract |
| [docs/EXTENSIONS.md](docs/EXTENSIONS.md) | Adapter contract for adding a source |
| [docs/ALERT_ROUTING.md](docs/ALERT_ROUTING.md), [docs/AUTO_TICKET.md](docs/AUTO_TICKET.md) | Optional Slack routing and ticket scripts |
| [docs/INJECTION_GAP_REPORT.md](docs/INJECTION_GAP_REPORT.md) | Prompt-injection test results and gaps |
| [CHANGELOG.md](CHANGELOG.md), [docs/archive/](docs/archive/README.md) | Development history |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting |

## License

MIT
