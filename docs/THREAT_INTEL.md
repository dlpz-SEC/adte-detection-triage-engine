# Threat intelligence

How ADTE looks up an IP address or a file hash, and what bounds each lookup. Code:
`adte/intel/aggregator.py`, `adte/intel/threat_intel.py`, `adte/intel/virustotal.py`.

## Keys

All keys are optional. Set them in `.env` (gitignored) or in the shell.

| Variable | Source | Without it |
|----------|--------|------------|
| `ADTE_ABUSEIPDB_KEY` | [AbuseIPDB](https://www.abuseipdb.com) | not queried |
| `ADTE_VT_API_KEY` | [VirusTotal](https://www.virustotal.com) | not queried |
| `ADTE_OTX_KEY` | [AlienVault OTX](https://otx.alienvault.com) | queried without a key once any other key is set (`aggregator.py:446-448`) |

With no keys at all, a deterministic built-in sample feed answers, so tests and continuous
integration (CI) run offline. A key variable that is set but blank counts as not set.

## What the Threat Intel view and the API return

`GET /api/intel?ip=...` (analyst, 30 per minute) returns the merged answer plus:

- `providers`: one row per provider with `status` of `answered`, `error`, `rate_limited` or
  `not_configured`, the provider's own verdict and confidence, tags, and a short reason when it gave
  no answer. The rows are display only; the scoring engine never reads them.
- `resolution`: where the answer came from: `live`, `synthetic` (built-in sample), `private`,
  `documentation` or `shared_address`. For a hash it is null when VirusTotal was asked and did not
  answer; `is_malicious` and `confidence` are null then too.

`GET /api/intel/hash?hash=...` (analyst, 4 per minute per client address) takes an MD5, SHA-1 or
SHA-256 digest (trimmed, lowercased, checked as 32, 40 or 64 hex characters; a bad value gets a fixed
400 that never echoes it) and returns the same `providers` and `resolution` fields. Hash lookups use
VirusTotal only; AbuseIPDB and OTX are IP feeds.

## How an IP answer is made

- **Concurrency:** the configured providers are queried at the same time for each IP, and up to 5 of
  an alert's IPs are looked up in parallel (`MAX_PARALLEL_LOOKUPS`, `threat_intel.py:47`).
- **Confidence:** averaged across the sources that answered without error.
- **`is_malicious`:** true if any source flags the IP, or if the average confidence is 0.5 or higher.
- **Fallback:** if every configured source errors, or every daily quota is spent, the built-in sample
  answers and a warning is logged.
- **Private IPs:** `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16` answer
  `private-ip` with no API call (`aggregator.py:62-67`, `:511`).
- **Documentation IPs:** the RFC 5737 blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
  always answer from the built-in sample, even with live keys, and spend no quota.
- **Shared address space:** RFC 6598 `100.64.0.0/10` (carrier-grade NAT, overlay networks such as
  Tailscale) is never sent to a live provider. With live keys it gets a neutral `shared-address-space`
  answer; without keys the built-in sample answers it.

## Limits and deadlines

Threat-intel code must never block the request thread. VirusTotal public keys allow 4 requests per
minute. When a lookup would land inside that window, the VirusTotal client **abstains** for that
observable and returns an error result that the aggregator leaves out of the average, so the other
providers still answer (`virustotal.py:45`, `:221`; see P32-2 in [SECURITY_REVIEW.md](SECURITY_REVIEW.md)).

- **File hashes go first.** IP and hash lookups share that one VirusTotal call per 15 seconds. Files have
  no other source, so an alert's hashes are looked up before its IPs (`TriageEngine.enrich_files`). The
  cost: a new IP in the same alert is answered by AbuseIPDB and OTX only, and that answer is cached for up
  to 1 hour, so an IP that only VirusTotal flags is missed for that long. The spacing covers the whole
  app, so in a batch or a queue refresh an earlier alert can still take the call.
- At most 25 live IP lookups per alert (`MAX_LIVE_LOOKUPS_PER_ALERT`, `threat_intel.py:42`); IPs over
  the cap get a neutral `lookup-cap` answer.
- On `/api/triage`, lookups not started by 20 seconds get a neutral `lookup-deadline` answer
  (`server.py:1142`). Batch triage runs under a 45 second budget (`server.py:1329`).
- Capped and deadline-skipped IPs are listed in the output's `threat_intel_coverage`
  (`server.py:1090-1108`).
- Daily quotas per provider, set with `ADTE_TI_QUOTA_<PROVIDER>`; defaults AbuseIPDB 1000, VirusTotal
  500, OTX 10000. A hash call skipped by the 15 second spacing gives its slot back (`aggregator.py:438-448`).
- A time-to-live (TTL) cache of 1 hour and 1024 entries (`aggregator.py:153`), shared by the Threat
  Intel view and triage.
- Every outbound call carries a timeout: 10 seconds per provider.

## A failed hash lookup is reported as "not checked"

If VirusTotal is configured but does not answer for a file hash (rate limit, error, or daily quota
spent), nobody checked that file, and ADTE says so (`_unchecked_hash` in `aggregator.py`):

- **The answer:** source `virustotal-error`, null verdict, and a provider row with the reason.
- **Never cached:** the next lookup asks VirusTotal again, once the 15 seconds have passed or the quota
  has reset at 00:00 UTC. A real answer is then cached for 1 hour as usual.
- **Triage:** no points and no confidence, the same as an alert with no hash. The reason reads "File hash
  not checked (VirusTotal rate limit hit), signal skipped", and the evidence for that hash carries
  `not_checked`. A `confirmed` file event keeps its 15-point floor.
- **Low risk is held:** a `low_risk` alert with an unchecked file recommends `recheck_file_hash` instead
  of auto-close and sets `human_review_required`.
- **The limit of 5:** only an alert's first 5 distinct hashes are considered for a lookup, scanned or not
  (`_MAX_HASH_LOOKUPS` in `engine.py`). A later hash with no embedded verdict is also "not checked", with
  the reason "lookup limit reached". A re-run meets the same limit, so look that hash up on its own.
- **EICAR is the exception:** its three digests are a published test file, so the built-in sample still
  calls them malicious, with a "VirusTotal not checked" tag. This answer is not cached either.

The built-in sample table (`_mock.py:140-164`) still answers in two cases, both cached for 1 hour. A hash
that is not in it comes back as `synthetic-no-match` with confidence 0, and scores 0 like a clean file:

- **No VirusTotal key.**
- **A hash VirusTotal does not know** (HTTP 404). Its provider row still reads `error`, "request failed".
