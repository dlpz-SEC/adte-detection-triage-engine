# Plan: source-agnostic ingest for ADTE

**Status: planned, not built yet.** ADTE does not have the ingest described here. Only control C-1 has
shipped (PR 35).

Written 2026-12-19. The build begins after the Jan 11 review, and only after a fresh
reviewer has checked this plan. Research and sources:
[docs/research/2026-12-adte-next-level.md](../research/2026-12-adte-next-level.md) (cited below as
"research §N"). Repo facts cite `main` at `510f898`.

## Goal

ADTE accepts alert JSON from sources it has no hand-written adapter for. Each source is described
by a reviewed, versioned YAML mapping file. Scoring stays deterministic, ADTE stays triage-only,
and every existing verdict stays byte-identical.

**Phase 1 scope (decided 2026-12-19, updated 2026-12-30):** O1 (mapping layer + 3 sources) + the rest
of O4 (hardened ingest edge) + O2 (measured triage accuracy). O4's first control, C-1, is done
([PR 35](https://github.com/dlpz-SEC/adte-detection-triage-engine/pull/35)); C-2 to C-4 stay
in Phase 1. Everything else is an optional later phase.

---

## 1. Decision: sources with no user or no device ID

**The problem.** `user` is required, so an alert with no user is rejected with a 422
(`adte/models.py:361`). `device_novelty` (weight 15) does not skip when no device ID exists: it
scores half weight as "unmanaged device" (`adte/engine.py:648-654`). With travel and MFA skipped,
that is about +17 risk for a missing field (research §1, gap 5).

| Option | What it means | Effect on scores | Parity risk | Effort | Hiring signal |
|---|---|---|---|---|---|
| (a) Accept it | Map sources without device IDs anyway; document the inflation | about +17 risk on every device-less alert; false escalations become a known, measured bias | none | lowest | weak: O2's accuracy numbers would carry a known scoring artefact |
| (b) Require user + device | Each mapping declares `require: [user, device_id]`; an alert missing either gets a 422 naming the field | none: only alerts the engine already scores correctly are accepted | none: no change-controlled file | low | good: honest scope, clean numbers |
| (c) `engine.py` waiver | `device_novelty` (and maybe `login_hour_anomaly`) skips and redistributes when the field is absent | correct for every source; widens what Phase 1 can accept | real: needs golden parity on all 8 examples, a rollback tag, a recorded waiver | medium | good, and shows change-control discipline |

### Option (b) tested against CrowdStrike, Elastic and Okta

Field facts were fetched on 2026-12-19. Paths for CrowdStrike are Elastic's integration names
(`crowdstrike.event.*`), so the raw Falcon key names are inferred from them.

| Source | User | Device ID | Other signal fields | Result under (b) |
|---|---|---|---|---|
| CrowdStrike Falcon detection (`DetectionSummaryEvent`) | `UserName` ("User name associated with the detection"), `UserId` | `SensorId` ("Unique ID associated with the Falcon sensor"), `DeviceId` | `LocalIP` is the **host's** IP, not a remote one; `RemoteAddress` exists; time in UNIX ms or s; `Technique`/`Tactic` are names, not IDs; no geo, no auth outcome | **Passes** on paper. Per-event presence is unverified, and Elastic notes FDR sensor events no longer carry `user.name`. Source: https://www.elastic.co/docs/reference/beats/filebeat/exported-fields-crowdstrike , https://www.elastic.co/docs/reference/integrations/crowdstrike |
| Elastic Security alert | `user.name`, copied "if present" | `host.id`, copied "if present" | `source.ip`, `event.outcome` (conditional); source time in `kibana.alert.original_time`; `kibana.alert.severity` | **Passes per alert.** Alerts whose source event lacks a user or host are refused. Technique-ID path under `kibana.alert.rule.threat` is undocumented. Source: https://www.elastic.co/docs/reference/security/fields-and-object-schemas/alert-schema |
| Okta System Log | `actor.alternateId` (path unverified) | **unverified**: `client.device` did not render, and a top-level `device` object was seen only in one example | `client.ipAddress`, geo under `client.geographicalContext` (unverified), `outcome.result` (`FAILURE` seen), `published` ISO time | **At risk.** Okta is the only one of the three that feeds travel and MFA, but its device ID is unconfirmed. Source: https://developer.okta.com/docs/api/openapi/okta-management/management/tags/systemlog/other/listlogevents , https://developer.okta.com/docs/reference/system-log-query/ |

Signals each source would feed under (b) (inference from the table):

| Source | travel | MFA | IP rep | device | login hour |
|---|---|---|---|---|---|
| CrowdStrike | skip (no geo) | skip (no auth outcome) | yes (host IP; private IPs resolve as private) | yes | yes |
| Elastic | skip unless `source.geo` present | yes, when `event.outcome` is on an authentication event | yes | yes | yes |
| Okta | yes | yes | yes | yes, only if the device gate passes | yes |

### Recommendation: (b), enforced per alert, with an Okta gate

- Take **(b)**. It is the only option that changes no change-controlled file, and the only one
  whose O2 accuracy numbers carry no known scoring artefact.
- Enforce it **per alert, not per source**: an alert that lacks user or device ID gets a 422 that
  names the missing field and the mapping. This also covers Elastic's "if present" fields.
- **Okta gate (build step 0).** Before writing the Okta mapping, confirm from Okta's own schema or
  a published sample that authentication events carry a **stable** device ID: a per-device
  identifier, not a device type such as "Computer". If it is confirmed, keep Okta.
- **Fallback if the gate fails: Microsoft Entra ID sign-in logs (Graph `signIn`) replace Okta.**
  This is the recommendation. The other choice, keeping Okta under a documented exception
  (accepting device-less events with the known `device_novelty` inflation), is rejected: it would
  put a known scoring artefact into O2's numbers, which is the thing (b) exists to avoid.
  Why Entra sign-ins (all fetched 2026-12-19 from https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0
  and linked pages):
  - user: `userPrincipalName`, "always in lowercase" (verified);
  - device: `deviceDetail.deviceId`, "Populated for devices registered in Microsoft Entra"
    (verified, https://learn.microsoft.com/en-us/graph/api/resources/devicedetail?view=graph-rest-1.0).
    The sample shows `""` for other devices, which (b) refuses per alert (inference from the sample);
  - geo: `location.geoCoordinates` with latitude and longitude (verified,
    https://learn.microsoft.com/en-us/graph/api/resources/signinlocation?view=graph-rest-1.0);
  - outcome: `status.errorCode`. That `0` means success is **unverified**: the page describes only
    failure codes. The build confirms it before mapping `auth_status`, or leaves `auth_status` unset
    so the MFA signal skips;
  - IP and time: `ipAddress`, `createdDateTime` (UTC); lists come in a `value` envelope with
    `@odata.nextLink` (verified, https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0).
  It keeps Phase 1's only travel source and likely its MFA source too. Cost: it is a second
  Microsoft identity source beside Sentinel, so less breadth. But it arrives as raw Graph JSON,
  not as a Sentinel incident, so it still exercises the envelope, 7-digit fraction and lowercase
  paths. Reading it live needs `AuditLog.Read.All` and an Entra ID P1/P2 licence; Phase 1 only
  maps pasted JSON, so it needs neither.
- Take **(c)** in a later phase (Phase 3 below). It widens coverage to Suricata, Zeek and
  CloudTrail, and it is a separate, reviewable engine change.

---

## 2. Phase 1 design (O1 + O4 + O2)

### 2.1 Ingest edge (O4)

- **C-1 depth and width limits: done in [PR 35](https://github.com/dlpz-SEC/adte-detection-triage-engine/pull/35).**
  `check_json_shape` in `adte/server.py` runs **after** the body is parsed, and before pydantic or the
  unwrapper sees it. It refuses nesting past 64 levels, or more than 10,000 items in any one object or
  array, with a JSON 422. A body too deep for the parser itself gets the same 422. It covers every route
  that reads its body through `get_json`. Phase 1 reuses it. NDJSON lines are not read through
  `get_json`, so the unwrapper must run the same check on each parsed line and turn a parser
  `RecursionError` into the same 422.
- **C-2, C-3 and C-4 stay in Phase 1.** Is Phase 1 unsafe without each one?
  - **C-2, mappings only from reviewed repo files, loaded with `safe_load` and a strict schema: yes,
    unsafe.** A mapping decides which values reach scoring, so a bad or outside file could change verdicts.
  - **C-3, no regex in mappings: not unsafe as designed**, because Phase 1 has no regex. It becomes unsafe
    if one is added: Python's `re` has no timeout, so crafted alert text could tie up a worker thread.
  - **C-4, `unmapped` is size-capped, never scored, and sanitized before any LLM prompt: yes, unsafe.**
    Each path repeats its parent key names, so one body under 1 MB could expand into a huge response. The
    cap must limit both the number of paths and the length of each, while they are collected.
- **Bounded unwrapper** (research §2.1): NDJSON when the body has several lines (line cap), plus a
  fixed list of envelope keys (`value`, `Records`, `hits.hits`, `_source`, `detail`, `result`,
  `alerts`) to the existing depth of 4. Multi-alert bodies keep going to `/api/triage/batch`.
- **Timestamp normalizer**: epoch values above 1e11 are ms, otherwise seconds; ISO with `Z`,
  `+00:00` or `+0000`; fractions trimmed to 6 digits; naive times rejected with a 422, never assumed UTC.
- No regex in mappings (C-3). Mappings load with `yaml.safe_load` only, from the repo only (C-2).

### 2.2 Mapping layer (O1)

One YAML file per source in `adte/data/mappings/` (next to the existing ATT&CK map). Shape:

```yaml
spec_version: 1               # format of this file
mapping: crowdstrike_detection
mapping_version: 1.0.0        # bump on any output change; changelog line below
source: generic               # existing Literal value; "okta" for Okta
detect:                       # declarative, no code; all must hold
  exists: [metadata.eventType, event.SensorId]
  equals: {metadata.eventType: DetectionSummaryEvent}
priority: 10                  # lower first; a tie between two matches is a 422
require: [user, device_id]    # option (b): missing -> 422 naming the field
event:
  type: {const: process}
  user_principal_name: {path: event.UserName}
  device_id: {path: event.SensorId}
  ip_address: {path: event.LocalIP}
  timestamp: {path: metadata.eventCreationTime, as: epoch}
  technique_ids: {path: event.TechniqueId, optional: true}   # path to confirm at build time
changelog:
  - 1.0.0: first version
```

- A pydantic `MappingSpec` (`extra="forbid"`, frozen) validates every file at startup and fails
  closed. Transforms are a closed, discriminated set: `path`, `const`, `as: epoch|iso|lower`,
  `map: {value: value}`. No templates, no expressions, no regex.
- A stdlib dotted-path getter (about 30 lines) supports literal dotted keys and `[n]` indexes.
  No path library.
- Fields are never fabricated: an absent optional field stays `None`, and geo is never defaulted.
- **Where it hooks in.** `_coerce_to_incident` (`adte/server.py:839`) consults the registry
  **before** the Wazuh `rule` branch and inside the `_source` branch. An Elastic alert can carry an
  ECS top-level `rule` object or arrive as a search hit, and both would otherwise reach the Wazuh
  adapter. A test proves that no mapping matches any of the 8 existing example and seed files, so
  their routing is unchanged.
- **Unmapped fields.** The model cannot hold them without a `models.py` waiver. Phase 1 adds an
  `ingest` block to the triage response only when a mapping was used:
  `{mapping, mapping_version, unmapped_paths: [...] (capped, C-4), unmapped_count}`. No signal reads it.
  Responses that did not use a mapping are byte-identical.
- Okta maps with `source: okta` (already a valid value). CrowdStrike and Elastic map with
  `source: generic`, and the mapping name in `ingest` says which.

### 2.3 Measured triage accuracy (O2)

- Golden fixtures per source in `tests/fixtures/sources/<source>/`: `<case>.raw.json` +
  `<case>.expected.json`, plus a `labels.yaml` giving each case `malicious` or `benign` and its
  provenance. All Phase 1 cases are **synthetic**, hand-written from the vendor field docs, and
  say so. IPs come from RFC 5737 TEST-NETs so threat-intel answers are the same in every mode.
  Users and domains are `example.com` or `contoso.com`.
- At least 4 cases per source (2 malicious, 2 benign) = 12. Add the existing identity examples and
  Wazuh malware seeds whose intended label is documented; an example with no clear label (the
  "needs human" one) is left out, not guessed. So **n is about 19-20**, and the report prints the real n.
- `scripts/accuracy_report.py` prints a 3 x 2 matrix (verdict `high_risk`/`medium_risk`/`low_risk`
  against label), per source and overall, with n beside every number. It also prints two headline
  counts: **missed** (malicious scored `low_risk`) and **false escalations** (benign scored
  `high_risk`). It scores through the engine with a fresh database and threat-intel keys stripped,
  as `scripts/parity_probe.py` does.
- A test pins the matrix, so any scoring change that moves it fails CI.
- The README gets one table: "measured on n synthetic labelled alerts" with the real n, never a bare percentage.
- The README also gets this note, verbatim: "Phase 1 accepts alerts with a user and device ID; others return 422 until Phase 3."

---

## 3. Files Phase 1 would touch

| Path | Change |
|---|---|
| `adte/ingest/__init__.py`, `adte/ingest/edge.py` | new: unwrapper (reuses the C-1 check), timestamp normalizer |
| `adte/ingest/mapping.py` | new: `MappingSpec`, path getter, applier, registry loader, detector |
| `adte/data/mappings/{crowdstrike_detection,elastic_alert,okta_system_log}.yaml` | new |
| `adte/server.py` | registry hook in `_coerce_to_incident`; `ingest` block on mapped responses (C-1 is already there) |
| `frontend/src/app.jsx` | triage placeholder text names the new sources |
| `scripts/accuracy_report.py`, `scripts/regen_golden.py` | new (the regen script is cloned from `parity_probe.py`) |
| `tests/test_ingest_edge.py`, `tests/test_ingest_mapping.py`, `tests/test_ingest_golden.py`, `tests/test_ingest_properties.py`, `tests/test_triage_accuracy.py` | new |
| `tests/fixtures/sources/**` | new fixtures + `labels.yaml` |
| `pyproject.toml` | dev-only `hypothesis>=6.177,<7` |
| `docs/EXTENSIONS.md`, `README.md`, `frontend/src/overview.jsx`, `CLAUDE.md`, `CHANGELOG.md` | mapping contract, accuracy table, test-count bump |

**Not touched:** `adte/engine.py`, `adte/models.py`, `adte/adapters/`, `adte/decision_policy.py`.
No waiver is needed for Phase 1.

## 4. Tests

- **Spec:** every shipped mapping loads; an unknown key, an unknown transform or a bad version fails at load.
- **Golden:** for each source case, raw in gives byte-identical normalized out (sorted-key sha256).
- **Option (b):** an alert missing a user or device ID gets a 422 naming the field and the mapping.
- **Routing:** no mapping matches any existing example or seed; a tie between two mappings gets a 422.
- **Parity:** `GOLDEN_SOLO` pins (99/83, 99/85, 5/55, 43/57) and `scripts/parity_probe.py` on all 8 examples are unchanged.
- **Edge:** over-deep and over-wide bodies still get a JSON 422 (`tests/test_json_body_limits.py`, PR 35), and so does an over-deep or over-wide NDJSON line; `unmapped_paths` stays under its cap for a body built to inflate it; NDJSON over the line cap is refused; naive timestamps are refused; ms and s epochs parse the same instant.
- **Properties (Hypothesis, CI profile, `max_examples=50`):** the unwrapper and applier return a model or raise one typed error; unwrapping is idempotent; consumed paths + unmapped paths = all input leaf paths; the same input gives the same output twice; a signal outside a mapping's `require` and declared fields never fires.
- **Accuracy:** the pinned confusion matrix.
- **Gate:** every new test fails on the parent commit (throwaway worktree), and the test-count bump lands in the same PR.

## 5. Later phases (optional, in suggested order)

| Phase | Option | What | Waiver |
|---|---|---|---|
| 2 | O3 | ATT&CK Navigator layer (format 4.5, ATT&CK v20) generated from the technique map + the labelled corpus, labelled "techniques triaged" | no |
| 3 | (c) + more sources | `engine.py` waiver so `device_novelty` skips on a missing device ID; then Suricata, Zeek, CloudTrail mappings | yes (engine) |
| 4 | unmapped in the model | optional `unmapped` and capped `raw_data` on the model, stored in the audit row | yes (models) |
| 5 | O6 | webhook ingest: per-source bearer first, then HMAC + timestamp + replay cache | no |
| 6 | O5 | Sigma rules over normalized events, built in the detection-as-code repo, which ADTE cites | no |
| 7 | O7 | offline LLM-drafted mappings, approved by a human in a PR | no |
| 8 | O10 | live replay harness on the lab VM | no |

## 6. Left out, and why

- **LLM in the live path (O8):** it breaks determinism and the golden pins (research §2.4).
- **Full OCSF as engine input (O9):** release churn on change-controlled files; OCSF is only a bonus in postings (research §2.2, §6).
- **A JSONPath or JMESPath library:** dotted paths are enough, and jsonpath-ng's extension parser compiles regex from path text (research §5).
- **syrupy snapshots:** they would force pytest 8 for little gain over plain JSON pairs (research §4).
- **Mapping upload through the API:** PR review is the change control (control C-2).
- **Git LFS attack datasets in CI:** too large, and mostly Windows telemetry rather than alert JSON (research §3).

---

## 7. Phase 1 build card

**task:** Add source-agnostic ingest to ADTE: a hardened JSON edge, a declarative YAML mapping
layer with CrowdStrike, Elastic Security and Okta mappings under option (b) (user + device ID
required per alert), and a measured triage-accuracy report over a labelled synthetic corpus.

**done means:**
1. Okta gate run first, with the result recorded in the PR. If it fails, Entra ID sign-in logs replace Okta.
2. Three mappings load and validate at startup; alerts from each triage through `/api/triage`.
3. Golden raw-to-normalized fixtures pass for all 3 sources.
4. Alerts missing a user or device ID get a 422 naming the field, and the README carries the Phase 1 scope note.
5. Over-deep and over-wide bodies get a JSON 422 (done in PR 35), NDJSON lines included.
6. All 8 existing examples are byte-identical (`GOLDEN_SOLO` + `parity_probe.py`).
7. `scripts/accuracy_report.py` prints the per-source matrix with n, pinned by a test.
8. Every new test fails on the parent commit.
9. The full suite passes, and README, `overview.jsx` and CLAUDE.md carry the new count.

**touch only:** `adte/ingest/`, `adte/data/mappings/`, `adte/server.py`, `frontend/src/app.jsx`
(placeholder text), `scripts/accuracy_report.py`, `scripts/regen_golden.py`, new
`tests/test_ingest_*.py` and `tests/test_triage_accuracy.py`, `tests/fixtures/sources/`,
`pyproject.toml` (dev dependency), `docs/EXTENSIONS.md`, `README.md`, `frontend/src/overview.jsx`,
`CLAUDE.md` (test count only), `CHANGELOG.md`.

**don't touch:** `adte/engine.py`, `adte/models.py`, `adte/adapters/`, `adte/decision_policy.py`,
existing tests' assertions, `examples/`, `.github/workflows/`, Railway settings, LESSONS.md
(except a new lesson, if one comes up).

**size:** risky. About 4-6 days. A plan review happens first, and a fresh reviewer checks the diff
before the PR.

**landing:** a feature branch from `origin/main`, with local commits per step. Ask David before
pushing. Open a PR; `main` is branch-protected and needs both CI checks green. Auto-merge
(`gh pr merge --auto --squash`) only on David's go. Lessons go in this repo's LESSONS.md.
