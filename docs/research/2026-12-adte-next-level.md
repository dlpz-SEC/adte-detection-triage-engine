# ADTE next level: source-agnostic ingest and portfolio options

**Status: planned, not built yet.** The options here are proposals. Only control C-1 has shipped (PR 35).

Research only, written 2026-12-19. No code changed. Repo facts cite `main` at `510f898`.
Web facts were checked on 2026-12-19.

**Status key.** `verified` means the page was fetched and says this. `unverified` means a search
snippet, memory or a page that could not be fetched. `inference` is our own reasoning from verified
facts and is labelled as such. Ten load-bearing claims were fetched a second time by a separate
check (marked `verified x2`).

Repo link base: `R` = https://github.com/dlpz-SEC/adte-detection-triage-engine/blob/510f898

---

## 1. Current design and where it is tied to a source

**Test count, measured:** `pytest -q` on 2026-12-19 gave **1294 passed, 1 skipped (1295 collected)**
in 35 s. The CI floor file `tests/.min_count` says 1192.

Gap list (10 lines):

1. Shape detection is hard-coded keys: `_source`, top-level `rule` (Wazuh), `title`+`alerts` without `user` (Sentinel), `alerts`/`hits.hits` wrappers. Anything else must already be a `NormalizedIncident` or it gets a 422. (R/adte/server.py#L839-L940)
2. `source` and event `type` are closed `Literal` enums (4 values each). A new value needs a change-controlled `models.py` edit. (R/adte/models.py#L267, #L362)
3. `user` is required, and the model is identity-shaped (UPN-keyed `UserProfile`). Network sources with no user are rejected. (R/adte/models.py#L361)
4. Only `impossible_travel` (no location) and `mfa_fatigue` (no auth outcome) skip and redistribute weight. (R/adte/engine.py#L430, #L532)
5. `device_novelty` (weight 15) scores half weight when no event has a device ID. With travel and MFA skipped, that is 7.5 / 45 of the base, about **+17 risk** for a missing field (inference from the code). (R/adte/engine.py#L648-L654, R/adte/decision_policy.py#L57-L73)
6. `login_hour_anomaly` always runs against a default 07:00-19:00 UTC baseline; `ip_reputation` returns 0 rather than skipping when there are no IPs. (R/adte/engine.py#L593, #L683)
7. Field extraction is per-source Python: Wazuh event type comes from keyword hint lists; `from_sentinel` reads fixed keys and parses only ISO timestamps. (R/adte/adapters/wazuh.py#L163-L244, R/adte/models.py#L445)
8. Source fields ADTE does not map are dropped (`extra="ignore"`); only the Sentinel raw path keeps a `raw_payload`. (R/adte/models.py#L320)
9. Edge limits: a 1 MB body cap and a 4-level wrapper bound exist; nesting-depth and container-size limits, checked after parsing, were added later in [PR 35](https://github.com/dlpz-SEC/adte-detection-triage-engine/pull/35) (section 5). (R/adte/server.py#L508, #L909)
10. Change control: `models.py`, `engine.py` and `adapters/` need a recorded waiver; a new module and `server.py` do not. (R/CLAUDE.md, "Hard Rules")

---

## 2. Area A: agnostic ingest (any JSON alert)

### 2.1 Input shapes

| Claim | Source | Status |
|---|---|---|
| Microsoft Graph `alerts_v2` lists return `{"value":[...]}` and page with `@odata.nextLink`. | https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2?view=graph-rest-1.0 | verified |
| Graph timestamps carry 7 fractional digits (e.g. `.7211305Z`); Python's `fromisoformat` takes at most 6, so they need trimming. | https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2?view=graph-rest-1.0 | verified (format); inference (parse issue) |
| A Splunk webhook body has `result`, `sid`, `results_link`, `search_name`, `owner`, `app`; `result` is only the first result row. | https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.2/configure-alert-actions/use-a-webhook-alert-action | verified |
| CloudTrail records carry `eventTime` (UTC), `userIdentity`, `sourceIPAddress`, `userAgent`, `errorCode`. | https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html | verified |
| CloudTrail log files wrap records in `{"Records":[...]}`. | https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html (not fetched) | unverified |
| GuardDuty findings arrive through EventBridge inside a `detail` envelope. | https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-format.html | unverified |
| Zeek JSON `ts` is an epoch float, and keys are literal dotted strings (`"id.orig_h"`), not nested objects. | https://docs.zeek.org/en/master/log-formats.html | verified |
| osquery result logs: `unixTime` is integer seconds; `epoch` is a schedule marker, not a time; rows come as `columns`, `snapshot` or `diffResults`. | https://osquery.readthedocs.io/en/stable/deployment/logging/ | verified |
| Suricata EVE timestamps use an offset with no colon (`+0000`). | https://docs.suricata.io/en/latest/output/eve/eve-json-format.html | verified |
| CrowdStrike data (as Elastic maps it) mixes epoch milliseconds and epoch seconds in one source. | https://www.elastic.co/docs/reference/beats/filebeat/exported-fields-crowdstrike | verified |
| CEF header layout: `CEF:Version\|Vendor\|Product\|Version\|Class ID\|Name\|Severity\|Extension`. | https://docs.delinea.com/online-help/cloud-suite/siem-integrations/arcsight-cef/arcsight-cef-format.htm | verified |
| CEF escaping rules (`\|` in header, `\=` in extension). | https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-24.1/pdfdoc/cef-implementation-standard/cef-implementation-standard.pdf | unverified (403) |
| LEEF uses a similar pipe header with tab-separated key=value pairs. | https://www.ibm.com/docs/en/dsm?topic=overview-leef-event-components | unverified |
| Okta System Log pages with a `Link: rel="next"` header, not a body envelope. | https://developer.okta.com/docs/reference/system-log-query/ | verified |

Inference: one bounded unwrapper handles all of these. Parse after the byte cap; try NDJSON when the
body has newlines; unwrap only a fixed list of envelope keys (`value`, `Records`, `hits.hits`,
`_source`, `detail`, `result`, `alerts`) to a fixed depth; split `CEF:`/`LEEF:` strings with a
hand-written splitter; read numeric times as ms above 1e11 and seconds below; accept `Z`, `+00:00`
and `+0000`; reject naive times rather than assume UTC. Pagination (`nextLink`, `Link`) belongs to
pull adapters, not to pasted JSON.

### 2.2 Schema: OCSF vs ECS vs ADTE-owned

| Claim | Source | Status |
|---|---|---|
| Latest OCSF release is 1.10.0 (2026-11-20); 1.11.0-dev is in progress. | https://github.com/ocsf/ocsf-schema/releases | verified x2 |
| OCSF `unmapped` holds "source-specific attributes that do not map"; `raw_data` holds the original event. | https://schema.ocsf.io/1.10.0/classes/detection_finding | verified |
| OCSF Authentication (class 3002) requires `user`; `device` is not a class attribute (it comes from the Host profile). | https://schema.ocsf.io/1.10.0/classes/authentication | verified x2 |
| OCSF profiles are optional overlays a source opts into (14 profiles, including Host and Cloud). | https://schema.ocsf.io/1.10.0/profiles | verified |
| OCSF `timestamp_t` is epoch milliseconds. | https://schema.ocsf.io/1.10.0/data_types | verified |
| Latest ECS is 9.6.0; ECS calls itself a permissive schema and has no `unmapped` container. | https://github.com/elastic/ecs/releases ; https://www.elastic.co/docs/reference/ecs/ecs-custom-fields-in-ecs | verified |

Inference: keep ADTE's small schema as the engine input and publish an OCSF crosswalk for it.
Full OCSF as engine input means many required fields per class and a release every few months
against a change-controlled `models.py`. Borrow two OCSF ideas: an `unmapped` container and an
optional `raw_data`.

### 2.3 Sources: method and which signal fields they carry

U = user, D = device ID, G = geo (lat/lon), A = auth outcome, IP = source IP. Method is inference.

| Source | Method | Fields | Source | Status |
|---|---|---|---|---|
| Splunk webhook | YAML over `result.*` | whatever the search returns | https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.2/configure-alert-actions/use-a-webhook-alert-action | verified |
| Elastic Security alert | YAML (ECS paths) | U, D (`host.id`), IP, A (`event.outcome`) when present | https://www.elastic.co/docs/reference/security/fields-and-object-schemas/alert-schema | verified |
| CrowdStrike detection | YAML | U, D, IP; no G, no A | https://www.elastic.co/docs/reference/beats/filebeat/exported-fields-crowdstrike | verified (Elastic's field names) |
| Defender XDR `alerts_v2` | YAML + evidence-array selector | D, U (can be null), IP, ATT&CK IDs; no G, no A | https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2?view=graph-rest-1.0 | verified |
| Sentinel | keep hand-written adapter | n/a | R/adte/adapters/sentinel.py | n/a |
| GuardDuty | YAML | IP, city/country, `geoLocation`; resource | https://docs.aws.amazon.com/guardduty/latest/APIReference/API_RemoteIpDetails.html | verified (exact parent path unverified) |
| CloudTrail | YAML | U, IP, user agent, error code, MFA flag on console sign-in; no G, no D | https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html | verified |
| GCP SCC finding | YAML | U, IP, region code only (no lat/lon), ATT&CK as enum names | https://docs.cloud.google.com/security-command-center/docs/reference/rest/v1/organizations.sources.findings | verified |
| Okta System Log | YAML | U, D, G (lat/lon), A (`outcome.result`), IP | https://developer.okta.com/okta-sdk-java/apidocs/com/okta/sdk/resource/log/LogGeographicalContext.html | verified (geo); device ID and outcome enum unverified (schema sub-objects did not render; rechecked 2026-12-19) |
| Wazuh | keep hand-written adapter | n/a | R/adte/adapters/wazuh.py | n/a |
| Suricata EVE | YAML | IP, signature ID; no U, no D | https://docs.suricata.io/en/latest/output/eve/eve-json-format.html | verified |
| Zeek | YAML (literal dotted keys) | IP, connection UID; no U | https://docs.zeek.org/en/master/log-formats.html | verified |
| osquery | YAML + row selector | host identifier (device candidate), time | https://osquery.readthedocs.io/en/stable/deployment/logging/ | verified |
| Never-seen JSON | heuristic draft, then a human-approved YAML | n/a | section 2.4 | inference |

Inference, and the key finding for the plan: only Okta (and Entra/Sentinel sign-ins) may carry all of
U, D, G and A; Okta's device ID is unverified. Network sources have no user, so ADTE rejects them today. Cloud sources have no
device ID, so `device_novelty` over-scores them (gap 5). Phase 1 must decide this openly.

### 2.4 Unknown JSON: three approaches

| Approach | Prompt injection | Same input, different output? | How to test |
|---|---|---|---|
| (i) Field-name and value heuristics (key names plus value shape: valid IP, email-like, epoch size) | none, no model | no, if rules run in a fixed order with sorted keys | golden fixtures, property tests, run-twice hash test |
| (ii) LLM suggests a YAML mapping offline; a human approves it in a PR; the YAML is versioned | alert values reach the prompt, but output is only a draft that is schema-checked and reviewed | the model varies, but only the frozen YAML runs, so runtime is deterministic | strict mapping schema, golden fixtures per mapping, injection strings in sample fields must not change an approved mapping |
| (iii) LLM in the live path | direct: attacker text steers the mapping and so the verdict | yes (model version, sampling) | cannot meet a byte-parity standard. **Rejected.** |

All three rows are inference, backed by this prior art:

| Claim | Source | Status |
|---|---|---|
| Matryoshka ("Semantic-Aware Parsing for Security Logs") uses LLMs to generate deterministic parsers and mapping rules applied at ingest, and maps to OCSF. | https://arxiv.org/abs/2506.17512 | verified x2 |
| Its OCSF mapping accuracy ranges from 0.59 to 0.98 by log type, and it ships an analyst correction step. | https://arxiv.org/html/2506.17512v2 | verified |
| Tenzir's OCSF guide: parse, map, and what cannot be mapped goes to `unmapped`; `ocsf_cast` checks output in tests. | https://tenzir.com/docs/tutorials/map-data-to-ocsf | verified |
| The standalone Tenzir MCP repo says it is superseded by the Tenzir Platform's MCP server. | https://github.com/tenzir/mcp | verified |

Inference: a 0.59 floor means human approval is required, not optional, for approach (ii).

### 2.5 Missing fields and unmapped fields

| Claim | Source | Status |
|---|---|---|
| Sigma `logsource` scopes rules to data that exists; a mismatch "can render the detection ineffective". | https://sigmahq.io/docs/basics/log-sources.html | verified |
| pydantic `extra="ignore"` (ADTE's setting) drops unknown keys; `"allow"` keeps them in `__pydantic_extra__`. | https://pydantic.dev/docs/validation/latest/api/pydantic/config/ | verified |

Inference (design): each mapping declares what it `provides` (user, device_id, location,
auth_status, src_ip, timestamp). An absent field stays `None`, never a default, and geo is never
fabricated. A test checks that each declared field has a path. Leftover source fields go to an
OCSF-style `unmapped` container, which no signal reads.

### 2.6 Libraries

| Library | Latest | License | Maintainer | Notes | Source | Status |
|---|---|---|---|---|---|---|
| pydantic-ocsf | 3.0.0 (2026-08-13) | Apache-2.0 | single author | 1 star | https://pypi.org/pypi/pydantic-ocsf/json | verified |
| py-ocsf-models | 0.10.0 (2026-07-13) | Apache-2.0 | Prowler | covers a few finding classes; OCSF version not stated | https://pypi.org/project/py-ocsf-models/ | verified |
| ocsf-lib | 0.10.4 (2025-07-07) | Apache-2.0 | `ocsf` org | schema tooling, not event validation | https://pypi.org/pypi/ocsf-lib/json | verified |
| jmespath | 1.1.0 (2026-01-22) | MIT | jmespath org | fixed grammar | https://pypi.org/pypi/jmespath/json | verified |
| jsonpath-ng | 1.18.0 (2026-12-14) | Apache-2.0 | 2 maintainers | 2 releases in 2 weeks | https://pypi.org/pypi/jsonpath-ng/json | verified |

Inference: no OCSF library is needed. A stdlib dotted-path getter (about 30 lines) covers the
mappings and adds no dependency. PyYAML is already pinned (`pyyaml>=6.0,<7.0`, R/pyproject.toml#L20).

---

## 3. Area B: detection engineering depth

| Claim | Source | Status |
|---|---|---|
| pySigma 2.5.0 (2026-12-15), LGPL-2.1-only; it converts Sigma rules into queries. | https://pypi.org/pypi/pySigma/json ; https://github.com/SigmaHQ/pySigma | verified x2 |
| Processing pipelines rename fields (`field_name_mapping`) under logsource conditions, load from YAML and run by priority. | https://sigmahq-pysigma.readthedocs.io/en/latest/guides/processing_pipelines.html | verified |
| `pySigma-pipeline-ocsf` 0.1.5 (2026-12-09), MIT, pre-release badge; covers 25 logsource categories, none of them authentication. | https://pypi.org/project/pySigma-pipeline-ocsf/ | verified x2 (no-auth is inference from the list) |
| `sigma-cli` 4.2.0 has a `match` command that runs rules on JSONL/JSON/CSV/EVTX without a query language; not meant for high volume. | https://raw.githubusercontent.com/SigmaHQ/sigma-cli/main/README.md | verified |
| `sigma analyze attack` writes an ATT&CK Navigator layer. | https://raw.githubusercontent.com/SigmaHQ/sigma-cli/main/README.md | verified |
| pySigma rule validators (`SigmaValidator`, `attack_tag`, identifier checks). | https://sigmahq-pysigma.readthedocs.io/en/latest/guides/rule_validation.html | verified |
| Splunk attack_data: Apache-2.0, Git LFS, over 9 GB, per-technique folders with YAML metadata. | https://github.com/splunk/attack_data | verified x2 |
| Splunk detections carry a `tests:` block pointing at attack_data files. | https://github.com/splunk/security_content/blob/develop/detections/endpoint/attacker_tools_on_endpoint.yml | verified |
| `contentctl` no longer accepts new PRs or features. | https://github.com/splunk/contentctl | verified |
| OTRF Security-Datasets: last commit 2023-09-20; LICENSE file says MIT while the README says GPL-3.0. | https://github.com/OTRF/Security-Datasets/commits/master ; https://raw.githubusercontent.com/OTRF/Security-Datasets/master/LICENSE | verified x2 |
| Current ATT&CK is v20.1 (2026-10-13). | https://attack.mitre.org/resources/versions/ | verified x2 |
| Navigator layer format 4.5: only `name` and `domain` required; a `versions` object holds `layer` and `navigator`. | https://raw.githubusercontent.com/mitre-attack/attack-navigator/main/layers/spec/v4.5/layerformat.md | verified |
| DeTT&CT (GPL-3.0) exports Navigator layers from data-source and detection YAML. | https://github.com/rabobank-cdc/DeTTECT | verified |
| Elastic DEBMM sets true-positive targets of 70-90% and 90-100% of tested samples at higher tiers. | https://www.elastic.co/security-labs/elastic-releases-debmm | verified |
| Bailey's maturity matrix puts automated testing in the pipeline at the top ("Optimized") level. | https://raw.githubusercontent.com/k-bailey/detection-engineering-maturity-matrix/main/v1.md | verified |
| Red Canary's conversion rate = detected events / total detector events (2018). | https://www.zscaler.com/blogs/cybersecurity-best-practices/tuning-detectors | verified (old) |

Inference: ADTE triages alerts; it does not detect. Sigma rules, rule validation and the Sigma
coverage layer belong in the separate detection-as-code repo. What fits ADTE is **measured triage
accuracy**: a labelled corpus per source (malicious / benign, each with provenance) and a confusion
matrix of verdict against label, with the sample size beside every percentage, pinned in CI.
attack_data and OTRF are mostly Windows telemetry, not alert JSON, so a small curated slice with
attribution fits CI better than an LFS dependency. Avoid relying on OTRF (dormant since 2023).

---

## 4. Area D: software engineering

| Claim | Source | Status |
|---|---|---|
| Elastic packages declare a semver `format_version` and test that every indexed field has a mapping. | https://github.com/elastic/package-spec ; https://github.com/elastic/elastic-package/blob/main/docs/howto/system_testing.md | verified |
| Elastic pipeline tests use `-expected.json` files with a `--generate` flag; Logstash Filter Verifier uses input / expected / ignore. | https://github.com/elastic/elastic-package/blob/main/docs/howto/pipeline_testing.md ; https://github.com/magnusbaeck/logstash-filter-verifier | verified |
| Vector VRL programs must handle every error to compile; Vector unit tests assert on transform output. | https://vector.dev/docs/reference/vrl/ ; https://vector.dev/docs/reference/configuration/unit-tests/ | verified |
| Python entry points are found only once a package is installed. | https://packaging.python.org/en/latest/specifications/entry-points/ | verified |
| Hypothesis 6.177.1, MPL-2.0; `st.recursive` builds nested JSON; a `ci` profile is derandomized. | https://pypi.org/pypi/hypothesis/json ; https://hypothesis.readthedocs.io/en/latest/reference/api.html | verified x2 |
| syrupy 7.0.4 needs pytest 8 or later. | https://pypi.org/pypi/syrupy/json | verified |
| pydantic discriminated unions are "more performant and more predictable" than smart unions. | https://pydantic.dev/docs/validation/latest/concepts/unions/ | verified |
| Datadog's OCSF quality view reports required and recommended field coverage per source. | https://docs.datadoghq.com/security/cloud_siem/ingest_and_enrich/open_cybersecurity_schema_framework/validation/ | verified |
| ADTE already has a byte-parity probe (env strip, one named scrub path, sorted-key sha256). | R/scripts/parity_probe.py | verified (repo) |
| ADTE already has a strict pydantic spec model (`extra="forbid"`, frozen) to copy. | R/adte/simulation/schema.py | verified (repo) |
| ADTE already tests input envelopes and malformed timestamps. | R/tests/test_triage_input_formats.py | verified (repo) |

Inference (design): one YAML per source in a mappings folder, validated at load by a pydantic
`MappingSpec` (`extra="forbid"`, `spec_version`, `mapping_version`, a declarative `detect` block,
a `priority`, dotted `fields`, `provides`). A plain dict registry, no entry points. Golden pairs
`<case>.raw.json` / `<case>.expected.json` with a regen script cloned from `parity_probe.py`.
Hypothesis as a dev-only dependency with about six properties (typed error only, idempotent unwrap,
bounded depth, consumed + unmapped paths = all input paths, run-twice equality, undeclared signals
never fire). A generated coverage table (signals fed out of 5, unmapped-field share). One new
dev dependency, zero runtime.

---

## 5. Area C: security engineering

C-1 depth and width limits: done in [PR 35](https://github.com/dlpz-SEC/adte-detection-triage-engine/pull/35), merged after
this research was written. The check runs after parsing, not before. The parser itself is protected by
the 1 MB body cap and by turning its `RecursionError` into the same 422.

| Claim | Source | Status |
|---|---|---|
| OWASP: bound size and nesting depth before parsing, because a check after parsing cannot protect the parser. | https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html | verified |
| OWASP API4:2023: set maximums on string lengths, array counts and payload sizes. | https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption | verified |
| orjson stops at 1024 nesting levels with a `ValueError`-family error. | https://github.com/ijl/orjson | verified |
| Python's `re` has no timeout. RE2 is linear-time and built for untrusted patterns; `google-re2` is BSD with Python 3.11 wheels. | https://docs.python.org/3/whatsnew/3.11.html ; https://github.com/google/re2 ; https://pypi.org/project/google-re2/ | verified |
| The jsonpath-ng `ext` parser compiles stdlib regex from path text. | https://github.com/jsonpath-ng/jsonpath-ng | verified (source read) |
| PyYAML `yaml.load` is unsafe on untrusted data; `safe_load` is not. ADTE uses only `safe_load`. | https://pyyaml.org/wiki/PyYAMLDocumentation ; R/adte/intel/mitre_mapper.py | verified |
| GitHub signs webhooks with HMAC-SHA256 and says never to compare with `==`. | https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries | verified |
| Stripe signs `timestamp.body`, defaults to a 5-minute tolerance and supports two secrets during rotation. | https://docs.stripe.com/webhooks | verified |
| Slack signs `v0:timestamp:body` and rejects requests older than 5 minutes. | https://docs.slack.dev/authentication/verifying-requests-from-slack | verified |
| Okta event hooks send a static `Authorization` secret, no HMAC. | https://developer.okta.com/docs/concepts/event-hooks/ | verified |
| Splunk's built-in webhook page documents no authentication or signing. | https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.2/configure-alert-actions/use-a-webhook-alert-action | verified (absence on that page) |
| `hmac.compare_digest` avoids timing leaks. | https://docs.python.org/3/library/hmac.html | verified |
| OWASP LLM01:2025: segregate untrusted content, validate output with deterministic code, require human approval. | https://genai.owasp.org/llmrisk/llm01-prompt-injection/ | verified |
| pip `--require-hashes` guards against tampering; PyPI attestations bind files to a publisher. | https://pip.pypa.io/en/stable/topics/secure-installs/ ; https://docs.pypi.org/attestations/ | verified |
| OpenSSF Scorecard (2026-11): re2 6.2, jmespath.py 5.7, pyyaml 5.1. | https://api.scorecard.dev | verified |

Hardening controls (inference, smallest first; C-1 is done, the rest are planned):
- **C-1. Done in PR 35.** A limit on JSON nesting depth (64) and items per object or array (10,000), checked after parsing and mapped to a JSON 422, with regression tests. No new dependency.
- **C-2.** Mappings live only in the repo as reviewed YAML, loaded with `safe_load` and a strict schema that fails at startup. No upload route.
- **C-3.** No regex in Phase 1 mappings; if needed later, RE2 with `fullmatch` and an input-length cap.
- **C-4.** `unmapped` is size-capped, never scored, and passes the existing LLM-narrative sanitizer.
- **C-5.** Webhooks later: per-source secret, static bearer first (all Okta and Splunk offer), then HMAC over timestamp + raw body with a 5-minute window and an event-ID replay cache.
- **C-6.** For any new library: both-bound pins, a hashed lock, `pip-audit` in CI, license and maintainer recorded.

---

## 6. Area E: portfolio signal

Evidence is thin and skews senior: 2 postings were fetched; about 10 more are snippets.
Forum opinion could not be fetched.

| Claim | Source | Status |
|---|---|---|
| A senior detection engineer posting asks for Sigma rules, normalized fields (ECS or similar), CI with automated rule testing, and FP analysis. | https://remotejobs.org/remote-jobs/senior-detection-engineer-graylog | verified |
| Another asks for version control, testing and automated deployment of detections, plus SPL/KQL, ATT&CK and Python. | https://jobs.accel.com/companies/docusign/jobs/64629767-detection-engineer | verified (closed) |
| A managed-SIEM role asks for custom parsers for non-standard log sources. | https://www.indexventures.com/startup-jobs/expel/managed-siem-detection-engineer/ | unverified |
| OCSF appears only as a bonus in one posting. | https://jobs.disabilitytalent.org/jobs/482387148-sr-security-engineer | unverified |
| SOC Tier 1 postings ask for basic KQL/SPL, ATT&CK and basic scripting. | https://bulldogjob.pl/companies/jobs/221563-soc-analyst-level-1-hitachi-next | unverified |
| Zack Allen: detection engineers should write unit, integration and regression tests and know precision and recall. | https://dev.to/teachmetechy/table-stakes-for-detection-engineering-2ekh | verified |
| SANS 2025: 73% name false positives as their top detection challenge. | https://www.sans.org/research/detection-response-report | verified |
| SANS/Anvilogic 2026: 59% track FP rates; 14% focus on reducing them. | https://www.anvilogic.com/sans | verified (vendor co-sponsored) |
| Elastic detection-rules shows rule unit tests, schema validation and an ATT&CK coverage badge. | https://github.com/elastic/detection-rules | verified |
| Panther analysis puts tests with expected results in every rule and uses normalized fields. | https://github.com/panther-labs/panther-analysis | verified |
| SigmaHQ shows an ATT&CK coverage image and regression data. | https://github.com/SigmaHQ/sigma | verified |
| Recruiters skim resumes for about 7.4 seconds (2018 vendor study); no rigorous measure of GitHub review time was found. | https://www.hrdive.com/news/eye-tracking-study-shows-recruiters-look-at-resumes-for-7-seconds/541582/ | verified (old) |

Inference: the recurring pattern in postings and in public detection projects is tested detection
logic, measured false positives, CI, and a visible ATT&CK coverage artefact. Parsing and
normalization appear less often but do appear (custom parsers, normalized fields). A reviewer can
check in under 5 minutes: a CI-generated numbers table at the top of the README with each number
linked to its run, a coverage image, a one-command reproduction, and a live demo tile for a new source.

---

## 7. Options report

Every cell in this table is inference that combines the cited findings in sections 2 to 6; it adds no new facts.
Effort: S = under a day, M = 2-4 days, L = a week or more (inference).

| # | Option | Effort | What it changes in ADTE | Risks | How to test | Hiring signal | Waiver? |
|---|---|---|---|---|---|---|---|
| O1 | Declarative YAML mapping layer + 3 new sources + golden fixtures | M | new mappings module and folder; one hook in `_coerce_to_incident` after the existing branches | missing-field over-scoring (gap 5) or user-less rejection (gap 3); mapping drift | golden raw-in / normalized-out pairs, run-twice hash, 4 golden pins unchanged, Hypothesis on the unwrapper | software + security engineering; matches "custom parsers" and "normalized fields" | depends on the gap-5 decision (plan step) |
| O2 | Measured triage accuracy per source: labelled corpus + confusion matrix pinned in CI | S-M | tests and a script only | small synthetic corpus overstates accuracy; must show n | pinned matrix test fails when scoring moves it | high: FP measurement is the top recurring theme | no |
| O3 | Generated ATT&CK Navigator layer (format 4.5, ATT&CK v20) from the technique map + corpus | S | a script and a docs artefact | must say "techniques triaged", never "detection coverage" | schema check of the layer JSON in a test | high per hour; 5-minute verifiable | no |
| O4 | Hardened ingest edge (controls C-1 to C-4; C-1 done in PR 35) + property tests | S | the mapping loader and `unmapped` handling; tests | none significant | regression + Hypothesis properties | security engineering | no |
| O5 | Sigma as an advisory lens (`sigma match` over normalized events) | M | new LGPL dependency; extra evidence on the verdict | overlaps the detection-as-code repo; OCSF pipeline is pre-release with no auth categories | per-rule positive/negative fixtures | high for DE roles, but better shown in the DaC repo | no, if kept out of `engine.py` |
| O6 | Webhook push ingest with per-source auth (C-5) | M | new route, secrets, replay cache | new attack surface on a public demo | HMAC, replay and rotation tests | security engineering | no |
| O7 | Offline LLM-suggested mapping, human-approved, saved as YAML | M-L | a CLI tool; output is a draft YAML | 0.59-0.98 accuracy means review cost; extra explaining | strict schema, injection strings in samples | low for entry roles (no posting asks) | no |
| O8 | LLM in the live mapping path | M | the scoring path | breaks determinism and golden pins | cannot be byte-pinned | negative | n/a, **rejected** |
| O9 | Adopt full OCSF as the engine input | L | `models.py`, every adapter, the engine | release churn on change-controlled files; many required fields | parity on 8 examples | OCSF is only a "bonus" in postings | yes, **rejected** |
| O10 | Live replay harness (Atomic Red Team on the lab VM, Wazuh, ADTE) | L | lab-side scripts, a report | depends on the VM; not CI-able | scored report per run | strongest, but not now | no |

### Ranking

1. **O1 (with the rest of O4, C-2 to C-4, folded in; C-1 is done).** It is the stated goal, it is cheap to bound
   safely, and its golden fixtures become the corpus that O2 and O3 need. Area E ranks
   Sigma-on-normalized-events first for hiring, but ADTE triages rather than detects, so the
   measured-accuracy half of that idea moves to O2 and the Sigma half stays in the
   detection-as-code repo.
2. **O2.** The strongest hiring evidence (false-positive measurement, precision and recall) at the
   lowest cost once O1's fixtures exist, with no waiver.
3. **O3.** Small, visible in seconds, and honest if labelled "techniques triaged".

Then O5 (in the detection-as-code repo), O6, O7. O8 and O9 are rejected. O10 waits for the lab
schedule.

**Pick: O1 + the rest of O4 (C-2 to C-4) as Phase 1, then O2, then O3.** The open decision for Phase 1 is how to treat
sources with no user or no device ID (gaps 3 and 5). The plan document lays out three options:
accept it, limit to user + device sources, or take an `engine.py` waiver. It recommends one.
