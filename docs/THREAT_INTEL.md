# Threat intelligence

How ADTE looks up an IP address or a file hash, and what bounds each lookup. Code:
`adte/intel/aggregator.py`, `adte/intel/threat_intel.py`, `adte/intel/virustotal.py`.

## Keys

All keys are optional. Set them in `.env` (gitignored) or in the shell.

| Variable | Source | Without it |
|----------|--------|------------|
| `ADTE_ABUSEIPDB_KEY` | [AbuseIPDB](https://www.abuseipdb.com) | not queried |
| `ADTE_VT_API_KEY` | [VirusTotal](https://www.virustotal.com) | not queried |
| `ADTE_OTX_KEY` | [AlienVault OTX](https://otx.alienvault.com) | queried without a key once any other key is set (`aggregator.py:399-401`) |

With no keys at all, a deterministic built-in sample feed answers, so tests and continuous
integration (CI) run offline. A key variable that is set but blank counts as not set.

## What the Threat Intel view and the API return

`GET /api/intel?ip=...` (analyst, 30 per minute) returns the merged answer plus:

- `providers`: one row per provider with `status` of `answered`, `error`, `rate_limited` or
  `not_configured`, the provider's own verdict and confidence, tags, and a short reason when it gave
  no answer. The rows are display only; the scoring engine never reads them.
- `resolution`: where the answer came from: `live`, `synthetic` (built-in sample), `private`,
  `documentation` or `shared_address`.

`GET /api/intel/hash?hash=...` (analyst, 4 per minute per client address) takes an MD5, SHA-1 or
SHA-256 digest (trimmed, lowercased, checked as 32, 40 or 64 hex characters; a bad value gets a fixed
400 that never echoes it) and returns the same `providers` and `resolution` fields. Hash lookups use
VirusTotal only; AbuseIPDB and OTX are IP feeds.

## How an IP answer is made

- **Concurrency:** the configured providers are queried at the same time for each IP, and up to 5 of
  an alert's IPs are looked up in parallel (`MAX_PARALLEL_LOOKUPS`, `threat_intel.py:47`).
- **Confidence:** averaged across the sources that answered without error.
- **`is_malicious`:** true if any source flags the IP, or if the average confidence is 0.5 or higher.
- **Tags:** merged and deduplicated. **Source:** the answering providers' names, comma-joined.
- **Fallback:** if every configured source errors, or every daily quota is spent, the built-in sample
  answers and a warning is logged.
- **Private IPs:** `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16` answer
  `private-ip` with no API call (`aggregator.py:57-60`, `:464`).
- **Documentation IPs:** the RFC 5737 blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
  always answer from the built-in sample, even with live keys, and spend no quota. The bundled examples
  use them so they score the same in every mode.
- **Shared address space:** RFC 6598 `100.64.0.0/10` (carrier-grade NAT, overlay networks such as
  Tailscale) is never sent to a live provider. With live keys it gets a neutral `shared-address-space`
  answer; without keys the built-in sample answers it.

## Limits and deadlines

Threat-intel code must never block the request thread. VirusTotal public keys allow 4 requests per
minute. When a lookup would land inside that window, the VirusTotal client **abstains** for that
observable and returns an error result that the aggregator leaves out of the average, so the other
providers still answer (`virustotal.py:45`, `:164`). Sleeping through the window would hold a request
thread for minutes on an alert with many observables.

- At most 25 live IP lookups per alert (`MAX_LIVE_LOOKUPS_PER_ALERT`, `threat_intel.py:42`); IPs over
  the cap get a neutral `lookup-cap` answer.
- On `/api/triage`, lookups not started by 20 seconds get a neutral `lookup-deadline` answer
  (`server.py:1039`). Batch triage runs under a 45 second budget (`server.py:1226`).
- Capped and deadline-skipped IPs are listed in the output's `threat_intel_coverage`
  (`server.py:987-1001`).
- Daily quotas per provider, set with `ADTE_TI_QUOTA_<PROVIDER>`; defaults AbuseIPDB 1000, VirusTotal
  500, OTX 10000 (`aggregator.py:391-401`).
- A time-to-live (TTL) cache of 1 hour and 1024 entries (`aggregator.py:147`), shared by the Threat
  Intel view and triage.
- Every outbound call carries a timeout: 10 seconds per provider.

## A failed hash lookup is cached as "no detections"

If a file-hash lookup is rate-limited, errors, or finds VirusTotal's daily quota spent, ADTE answers
from the built-in sample table (`aggregator.py:631-648`). A hash that is not in that table (it holds
the EICAR test file in three digest forms and one demo hash, `_mock.py:140-164`) comes back as
`is_malicious=false`, confidence 0, source `synthetic-no-match` (`_mock.py:206-217`). That answer is
stored in the same cache for 1 hour (`aggregator.py:638`, `:654`), so a later call inside the hour does
not ask VirusTotal again, and a file can look clean when VirusTotal never checked it. Triage reads only
`is_malicious` from this answer (`engine.py:861-868`), so it scores 0, the same as a clean file.
The Threat Intel view and `/api/intel/hash` mark such an answer `resolution: synthetic` with a
`rate_limited` or `error` row for VirusTotal.
