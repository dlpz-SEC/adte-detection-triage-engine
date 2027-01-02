"""Threat intelligence aggregator — combines results from multiple providers.

``ThreatIntelAggregator`` queries all configured threat intel sources and
returns a single normalised ``ThreatIntelResult`` (IP lookups via
``check()``) or ``FileReputationResult`` (file-hash lookups via
``check_hash()``).  It is instantiated via ``from_env()`` which reads
``ADTE_ABUSEIPDB_KEY``, ``ADTE_VT_API_KEY``, and ``ADTE_OTX_KEY`` from the
environment.

Fallback behaviour (IP lookups):
  - If no keys at all are set, the deterministic mock lookup is used.  A
    key variable that is set but blank counts as not set.
  - If at least one key is set, only live API clients are queried.
  - If all live clients return errors, the mock lookup is used as a last
    resort and a warning is logged.
  - Private and loopback IPs are short-circuited without any API call.
  - RFC 5737 documentation addresses (the three TEST-NETs) always answer
    from the deterministic mock, even with live keys.  They are not publicly
    routable, so a live provider has no reputation to report, and the
    bundled examples that use them must score the same in every mode.
  - RFC 6598 shared address space (100.64.0.0/10, carrier-grade NAT and
    overlay networks such as Tailscale) is never sent to a live provider.
    With live keys it gets a neutral result rather than the mock's synthetic
    label, because real hosts do use these addresses; with no keys it is
    answered by the mock like any other address.

Fallback behaviour (file-hash lookups): hash reputation is VirusTotal-only
(AbuseIPDB and OTX are IP-only feeds), so there is no multi-source
averaging step.  A failed lookup is reported as not checked and never
cached; the built-in sample answers only when there is no VirusTotal key, or
for a hash VirusTotal does not know — see ``check_hash()``.

NIST 800-61 Phase: Detection & Analysis — aggregates threat context from
multiple feeds to produce a single weighted enrichment signal.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import logging
import os
import threading
import time
from datetime import date, datetime, timezone
from typing import Any, Literal

from adte.intel._mock import _mock_hash_lookup, _mock_lookup
from adte.intel.abuseipdb import AbuseIPDBClient
from adte.intel.otx import OTXClient
from adte.intel.virustotal import (
    HASH_NOT_FOUND,
    HASH_NOT_SENT,
    VirusTotalClient,
    _neutral_hash,
)
from adte.models import FileReputationResult, ProviderAnswer, ThreatIntelResult

_log = logging.getLogger(__name__)

# RFC 1918 + loopback ranges — never query external APIs for these.
_PRIVATE_NETWORKS: list[ipaddress.IPv4Network] = [
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
]


def _is_private(ip: str) -> bool:
    """Return True if *ip* belongs to a private or loopback range.

    Args:
        ip: Pre-validated IPv4 address string.

    Returns:
        ``True`` if the address is in a private or loopback range.
    """
    addr = ipaddress.IPv4Address(ip)
    return any(addr in net for net in _PRIVATE_NETWORKS)


# Explicit lists, not ipaddress.is_private/is_reserved: those flags differ
# across Python versions (3.11 in production) and would route the TEST-NETs
# into the neutral private branch, which is not the mock.
#
# RFC 5737 documentation addresses: answered by the mock in every mode.
_DOCUMENTATION_NETWORKS: list[ipaddress.IPv4Network] = [
    ipaddress.IPv4Network("192.0.2.0/24"),  # TEST-NET-1
    ipaddress.IPv4Network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),  # TEST-NET-3
]
# RFC 6598 shared address space: never sent to a live provider.
_SHARED_ADDRESS_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")


def _is_documentation(ip: str) -> bool:
    """Return True if *ip* is an RFC 5737 documentation address.

    Args:
        ip: Pre-validated IPv4 address string.

    Returns:
        ``True`` if the address is in ``_DOCUMENTATION_NETWORKS``.
    """
    addr = ipaddress.IPv4Address(ip)
    return any(addr in net for net in _DOCUMENTATION_NETWORKS)


def _is_shared_address(ip: str) -> bool:
    """Return True if *ip* is in RFC 6598 shared address space.

    Args:
        ip: Pre-validated IPv4 address string.

    Returns:
        ``True`` if the address is in ``100.64.0.0/10``.
    """
    return ipaddress.IPv4Address(ip) in _SHARED_ADDRESS_NETWORK


def env_key(name: str) -> str | None:
    """Read an API key variable, treating blank as not set.

    Without this, a variable that exists with an empty or whitespace value
    switches the aggregator into live mode with no usable key.  The startup
    log and ``/api/config`` read the keys through this same function, so
    they always agree with what the aggregator actually does.

    Args:
        name: Environment variable name.

    Returns:
        The stripped value, or ``None`` when unset or blank.
    """
    return (os.environ.get(name) or "").strip() or None


class _TTLCache:
    """Bounded per-IP result cache with time-based expiry.

    Dict-compatible for the operations the aggregator uses (``get``,
    ``__setitem__``, ``__contains__``, ``__len__``), so a plain ``dict``
    can still be substituted in tests.  Thread-safe: Flask worker threads
    hit the shared aggregator concurrently.

    Attributes:
        _ttl: Seconds an entry stays valid.
        _max: Maximum number of entries; the oldest inserted entry is
            evicted when full (insertion order via dict ordering).
    """

    def __init__(self, ttl_seconds: float = 3600.0, max_size: int = 1024) -> None:
        """Create the cache.

        Args:
            ttl_seconds: Entry lifetime in seconds (default 1 hour).
            max_size: Entry cap before oldest-first eviction (default 1024).
        """
        self._ttl = ttl_seconds
        self._max = max_size
        self._data: dict[str, tuple[ThreatIntelResult, float]] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> ThreatIntelResult | None:
        """Return the live entry for *key*, or None if absent/expired."""
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return None
            result, expires_at = item
            if time.monotonic() >= expires_at:
                del self._data[key]
                return None
            return result

    def __setitem__(self, key: str, value: ThreatIntelResult) -> None:
        """Store *value* under *key*, evicting the oldest entry when full."""
        with self._lock:
            if key not in self._data and len(self._data) >= self._max:
                self._data.pop(next(iter(self._data)))
            self._data[key] = (value, time.monotonic() + self._ttl)

    def __contains__(self, key: str) -> bool:
        """Return True when a live (non-expired) entry exists for *key*."""
        return self.get(key) is not None

    def __len__(self) -> int:
        """Return the number of stored (possibly stale) entries."""
        with self._lock:
            return len(self._data)


class _DailyQuota:
    """Per-provider daily API budget with UTC-midnight reset.

    In-memory only — the counter restarts with the process, which is
    acceptable: it exists to stop a single process from silently burning a
    provider's free-tier daily quota.

    Attributes:
        limit: Calls permitted per UTC day.
    """

    def __init__(self, limit: int) -> None:
        """Create the counter.

        Args:
            limit: Calls permitted per UTC day (0 disables the provider).
        """
        self.limit = limit
        self._count = 0
        self._day: date | None = None
        self._lock = threading.Lock()

    def try_acquire(self) -> bool:
        """Consume one call slot if the daily budget allows it.

        Returns:
            True when the call may proceed; False when today's budget is
            exhausted.
        """
        today = datetime.now(timezone.utc).date()
        with self._lock:
            if self._day != today:
                self._day = today
                self._count = 0
            if self._count >= self.limit:
                return False
            self._count += 1
            return True

    def refund(self, charged_on: date) -> None:
        """Give back one slot for a call that was never sent.

        Does nothing once the UTC day has changed: the count it was charged
        to is gone, and the new day must not gain a free call.

        Args:
            charged_on: The UTC day the slot was charged.
        """
        with self._lock:
            if self._day == charged_on and self._count > 0:
                self._count -= 1


def _quota_limit(provider: str, default: int) -> int:
    """Read a provider's daily quota from ``ADTE_TI_QUOTA_<PROVIDER>``.

    Args:
        provider: Uppercase provider name (e.g. ``"VIRUSTOTAL"``).
        default: Fallback limit when the env var is absent or malformed.

    Returns:
        The configured daily call limit.
    """
    raw = os.environ.get(f"ADTE_TI_QUOTA_{provider}", "")
    try:
        return int(raw) if raw else default
    except ValueError:
        return default


_PROVIDER_CLASSES = {
    "abuseipdb": AbuseIPDBClient,
    "virustotal": VirusTotalClient,
    "otx": OTXClient,
}
_BUDGET_SPENT = "daily budget used up"
_FAILURE_DETAIL = {"rate_limited": "rate limit hit", "error": "request failed"}
_VT_NOT_CONFIGURED = ProviderAnswer(provider="virustotal", status="not_configured")


def _row(client: Any, result: ThreatIntelResult | FileReputationResult | None) -> ProviderAnswer:
    """Build one provider's display row.  Rows never feed back into scoring.

    Args:
        client: The provider client that was (or would have been) queried.
        result: Its result, or ``None`` when its daily budget skipped the call.

    Returns:
        The provider's row: answered, error, or rate limited.
    """
    name = next((n for n, cls in _PROVIDER_CLASSES.items() if isinstance(client, cls)), None)
    if result is None:
        return ProviderAnswer(
            provider=name or "unknown", status="rate_limited", detail=_BUDGET_SPENT
        )
    name = name or result.source.removesuffix("-error") or "unknown"
    if result.source.endswith("-error"):
        status = result.failure or "error"
        return ProviderAnswer(provider=name, status=status, detail=_FAILURE_DETAIL[status])
    return ProviderAnswer(
        provider=name,
        status="answered",
        is_malicious=result.is_malicious,
        confidence=result.confidence,
        tags=result.tags,
    )


def _ip_rows(outcomes: list[tuple[Any, ThreatIntelResult | None]]) -> list[ProviderAnswer]:
    """Rows for an IP lookup: the three known providers in fixed order, then any others.

    Args:
        outcomes: ``(client, result)`` pairs; ``result`` is ``None`` for a skipped client.

    Returns:
        One row per known provider (``not_configured`` when it has no client), then
        rows for clients of an unrecognised type.
    """
    rows = [_row(client, result) for client, result in outcomes]
    known = [
        next((r for r in rows if r.provider == name), None)
        or ProviderAnswer(provider=name, status="not_configured")
        for name in _PROVIDER_CLASSES
    ]
    return known + [r for r in rows if r.provider not in _PROVIDER_CLASSES]


def _synthetic(ip: str, outcomes: list[tuple[Any, ThreatIntelResult | None]]) -> ThreatIntelResult:
    """The built-in sample answer for *ip*, with the rows that explain why it was used."""
    return _mock_lookup(ip).model_copy(
        update={"resolution": "synthetic", "providers": _ip_rows(outcomes)}
    )


def _synthetic_hash(
    file_hash: str,
    hash_type: Literal["md5", "sha1", "sha256"],
    row: ProviderAnswer,
) -> FileReputationResult:
    """The built-in sample answer for a hash, with a row saying why VirusTotal did not answer.

    Args:
        file_hash: Pre-validated, lowercase hex digest string.
        hash_type: The digest algorithm implied by *file_hash*'s length.
        row: VirusTotal's row.

    Returns:
        The sample result with ``resolution="synthetic"``.
    """
    return _mock_hash_lookup(file_hash, hash_type).model_copy(
        update={"resolution": "synthetic", "providers": [row]}
    )


def _unchecked_hash(
    file_hash: str,
    hash_type: Literal["md5", "sha1", "sha256"],
    row: ProviderAnswer,
) -> FileReputationResult:
    """The answer for a hash VirusTotal was meant to check but did not.  Never cached.

    A hash the sample calls malicious (EICAR, a published test file) keeps that
    verdict, tagged with the reason.  Any other hash is simply not checked: the
    result is neutral, with ``source="virustotal-error"`` and no ``resolution``.

    Args:
        file_hash: Pre-validated, lowercase hex digest string.
        hash_type: The digest algorithm implied by *file_hash*'s length.
        row: VirusTotal's row, which carries the reason.

    Returns:
        The tagged sample result, or the neutral one.
    """
    sample = _synthetic_hash(file_hash, hash_type, row)
    if sample.is_malicious:
        return sample.model_copy(
            update={"tags": [*sample.tags, f"VirusTotal not checked: {row.detail}"]}
        )
    failure = "rate_limited" if row.status == "rate_limited" else "error"
    return _neutral_hash(file_hash, hash_type, failure).model_copy(update={"providers": [row]})


class ThreatIntelAggregator:
    """Combines results from multiple threat intelligence providers.

    Instantiates only the clients whose API keys are present.  When no keys
    are configured the deterministic mock is used exclusively (suitable for
    offline testing and CI).

    Aggregation rules:
      - Confidence: average across all sources that respond without error.
      - ``is_malicious``: ``True`` if any source flags the IP, or if the
        average confidence ≥ 0.5.
      - Tags: union-merged and deduplicated (insertion order preserved).
      - ``source``: comma-joined provider names.

    Results are cached per IP for the lifetime of the aggregator instance to
    avoid redundant API calls within a single triage run.

    Attributes:
        _use_mock: Whether to use the deterministic mock exclusively.
        _clients: Live API client instances to query (IP lookups).
        _cache: Per-instance result cache, keyed by bare IP string for
            ``check()`` and by ``"hash:<value>"`` for ``check_hash()`` — the
            prefix keeps the two lookup kinds from colliding in the same
            cache store.
        _vt_client: Direct reference to the configured ``VirusTotalClient``,
            or ``None`` when VirusTotal is not configured.  File-hash
            lookups are VT-only, so ``check_hash()`` needs this without
            scanning ``_clients`` by type.
        _vt_quota: Direct reference to the VirusTotal ``_DailyQuota``, or
            ``None`` when VirusTotal is not configured.
    """

    def __init__(
        self,
        abuseipdb_key: str | None = None,
        vt_key: str | None = None,
        otx_key: str | None = None,
    ) -> None:
        """Initialise the aggregator with optional API keys.

        When all three keys are ``None`` the aggregator operates in pure mock
        mode and makes no network calls.  OTX is always included when at
        least one key is provided because it functions without authentication.

        Args:
            abuseipdb_key: AbuseIPDB API key, or ``None``.
            vt_key: VirusTotal API key, or ``None``.
            otx_key: OTX API key, or ``None`` (OTX works without a key).
        """
        self._use_mock = abuseipdb_key is None and vt_key is None and otx_key is None
        self._clients: list[AbuseIPDBClient | VirusTotalClient | OTXClient] = []
        self._cache: _TTLCache = _TTLCache()
        self._quotas: list[_DailyQuota] = []
        # Direct references to the VirusTotal client/quota — file-hash
        # reputation is VT-only, so check_hash() needs them without
        # scanning self._clients by type.  None when VT is not configured.
        self._vt_client: VirusTotalClient | None = None
        self._vt_quota: _DailyQuota | None = None

        if not self._use_mock:
            if abuseipdb_key:
                self._clients.append(AbuseIPDBClient(abuseipdb_key))
                self._quotas.append(_DailyQuota(_quota_limit("ABUSEIPDB", 1000)))
            if vt_key:
                vt_client = VirusTotalClient(vt_key)
                vt_quota = _DailyQuota(_quota_limit("VIRUSTOTAL", 500))
                self._clients.append(vt_client)
                self._quotas.append(vt_quota)
                self._vt_client = vt_client
                self._vt_quota = vt_quota
            # OTX works unauthenticated; always include when in live mode.
            self._clients.append(OTXClient(otx_key))
            self._quotas.append(_DailyQuota(_quota_limit("OTX", 10000)))

    @classmethod
    def from_env(cls) -> "ThreatIntelAggregator":
        """Create an aggregator populated from ADTE environment variables.

        Reads ``ADTE_ABUSEIPDB_KEY``, ``ADTE_VT_API_KEY``, and
        ``ADTE_OTX_KEY``; a blank value counts as not set.

        Returns:
            A configured ``ThreatIntelAggregator``.
        """
        return cls(
            abuseipdb_key=env_key("ADTE_ABUSEIPDB_KEY"),
            vt_key=env_key("ADTE_VT_API_KEY"),
            otx_key=env_key("ADTE_OTX_KEY"),
        )

    def needs_live_lookup(self, ip: str) -> bool:
        """Return True if ``check(ip)`` would call a live provider now.

        False in mock mode, for private, documentation and shared-address
        IPs, and for an IP already cached.  ``threat_intel`` uses it to
        charge the per-alert lookup budget only for real provider calls.

        Args:
            ip: Pre-validated IPv4 address string.

        Returns:
            ``True`` when a live provider call would be made.
        """
        if self._use_mock or _is_private(ip) or _is_documentation(ip) or _is_shared_address(ip):
            return False
        return self._cache.get(ip) is None

    def check(self, ip: str) -> ThreatIntelResult:
        """Query all configured providers and return an aggregated result.

        Resolution order:
          1. Return cached result if this IP was already queried.
          2. Return a neutral result for private/loopback IPs without
             making any API calls.
          3. Return the deterministic mock result, uncached, for RFC 5737
             documentation IPs, in every mode.  Not cached, so lookups of
             synthetic addresses never evict live entries from the cache.
          4. Return the deterministic mock result if no keys are configured.
          5. Live mode, RFC 6598 shared address space: return a neutral
             result, uncached, without calling any provider.
          6. Query live API clients, aggregate, and cache the result.
             Falls back to the mock if all clients return errors.

        Args:
            ip: Pre-validated IPv4 address string.

        Returns:
            An aggregated ``ThreatIntelResult``.
        """
        # 1. Cache hit (get-once: entries can expire between checks).
        cached = self._cache.get(ip)
        if cached is not None:
            return cached

        # 2. Private / loopback short-circuit.
        if _is_private(ip):
            result = ThreatIntelResult(
                ip=ip,
                is_malicious=False,
                confidence=0.0,
                source="private-ip",
                tags=["private"],
                queried_at=datetime.now(timezone.utc),
                resolution="private",
            )
            self._cache[ip] = result
            return result

        # 3. Documentation addresses: deterministic mock in every mode, no
        #    API call, no quota, not cached.
        if _is_documentation(ip):
            return _mock_lookup(ip).model_copy(update={"resolution": "documentation"})

        # 4. Mock-only mode.
        if self._use_mock:
            result = _synthetic(ip, [])
            self._cache[ip] = result
            return result

        # 5. Live mode, shared address space: no provider has a reputation
        #    for a non-routable address, so answer neutrally (not cached).
        if _is_shared_address(ip):
            return ThreatIntelResult(
                ip=ip,
                is_malicious=False,
                confidence=0.0,
                source="shared-address-space",
                tags=["cgnat"],
                queried_at=datetime.now(timezone.utc),
                resolution="shared_address",
            )

        # 6. Live API clients — queried in parallel to minimise latency.
        # Providers whose daily quota is exhausted are skipped for the day
        # (tolerate hand-constructed aggregators without _quotas — tests
        # build instances via __new__).
        quotas = getattr(self, "_quotas", [])
        if len(quotas) == len(self._clients):
            live_clients = []
            for client, quota in zip(self._clients, quotas):
                if quota.try_acquire():
                    live_clients.append(client)
                else:
                    _log.info(
                        "ThreatIntelAggregator: daily quota exhausted for %s; "
                        "skipping provider until UTC midnight",
                        type(client).__name__,
                    )
        else:
            live_clients = list(self._clients)

        skipped = [(client, None) for client in self._clients if client not in live_clients]

        if not live_clients:
            _log.warning(
                "ThreatIntelAggregator: all provider daily quotas exhausted; "
                "serving mock result for %s until UTC midnight",
                ip,
            )
            result = _synthetic(ip, skipped)
            self._cache[ip] = result
            return result

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(live_clients)) as pool:
            futures = [pool.submit(client.check, ip) for client in live_clients]
        # ThreadPoolExecutor context manager waits for all futures before
        # exiting, so f.result() here never blocks.
        raw_results = [f.result() for f in futures]
        outcomes = skipped + list(zip(live_clients, raw_results))
        # Each client signals failure by returning source="<name>-error";
        # filter those out before aggregating confidence and tags.
        good = [r for r in raw_results if not r.source.endswith("-error")]

        if not good:
            _log.warning(
                "ThreatIntelAggregator: all sources failed for %s; falling back to mock", ip
            )
            result = _synthetic(ip, outcomes)
            self._cache[ip] = result
            return result

        avg_confidence = sum(r.confidence for r in good) / len(good)
        any_malicious = any(r.is_malicious for r in good)
        # Flag malicious if any source says so OR if average confidence
        # crosses the 0.5 threshold — two conservative criteria, not one.
        is_malicious = any_malicious or avg_confidence >= 0.5

        seen: set[str] = set()
        merged_tags: list[str] = []
        for r in good:
            for tag in r.tags:
                if tag not in seen:
                    seen.add(tag)
                    merged_tags.append(tag)

        result = ThreatIntelResult(
            ip=ip,
            is_malicious=is_malicious,
            confidence=avg_confidence,
            source=",".join(r.source for r in good),
            tags=merged_tags,
            queried_at=datetime.now(timezone.utc),
            resolution="live",
            providers=_ip_rows(outcomes),
        )
        self._cache[ip] = result
        return result

    def check_hash(
        self, file_hash: str, hash_type: Literal["md5", "sha1", "sha256"]
    ) -> FileReputationResult:
        """Query VirusTotal for a file hash and return a reputation result.

        File-hash reputation is VirusTotal-only (AbuseIPDB and OTX are
        IP-only feeds), so there is no cross-source averaging step here —
        unlike ``check()``, VirusTotal answers or nobody does.

        Resolution order:
          1. Return the cached result if this hash was already queried.
          2. Return the deterministic mock result if no keys are configured
             at all (pure mock mode).
          3. Return the mock result if VirusTotal specifically is not
             configured.
          4. Query VirusTotal and cache its answer.  A hash it does not know
             (404) gets the mock result, cached like any other answer.
          5. If the daily quota is used up, or the call failed or was skipped,
             return a "not checked" result (``_unchecked_hash``), uncached, so
             the next lookup tries again.  A skipped call costs no quota.

        Args:
            file_hash: Pre-validated, lowercase hex digest string.
            hash_type: The digest algorithm implied by *file_hash*'s length.

        Returns:
            A ``FileReputationResult``.
        """
        cache_key = f"hash:{file_hash}"

        # 1. Cache hit (get-once: entries can expire between checks).
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached

        # 2. Pure mock mode.
        if self._use_mock:
            result = _synthetic_hash(file_hash, hash_type, _VT_NOT_CONFIGURED)
            self._cache[cache_key] = result
            return result

        # 3. VirusTotal not configured
        # (tolerate hand-constructed aggregators without _vt_client/_vt_quota
        # — tests build instances via __new__, mirroring check()'s handling
        # of a missing _quotas list).
        vt_client = getattr(self, "_vt_client", None)
        vt_quota = getattr(self, "_vt_quota", None)
        if vt_client is None or vt_quota is None:
            _log.info(
                "ThreatIntelAggregator: VirusTotal not configured for hash lookup "
                "of %s; serving mock result",
                file_hash,
            )
            result = _synthetic_hash(file_hash, hash_type, _VT_NOT_CONFIGURED)
            self._cache[cache_key] = result
            return result
        # Read before charging: if midnight falls in between, the refund below
        # does nothing, which only ever errs towards one call too few.
        today = datetime.now(timezone.utc).date()
        if not vt_quota.try_acquire():
            _log.info(
                "ThreatIntelAggregator: VirusTotal daily budget used up; hash %s not checked",
                file_hash,
            )
            return _unchecked_hash(file_hash, hash_type, _row(vt_client, None))

        # 4. Live VirusTotal lookup.
        live_result = vt_client.check_hash(file_hash, hash_type)
        if HASH_NOT_FOUND in live_result.tags:
            result = _synthetic_hash(file_hash, hash_type, _row(vt_client, live_result))
        elif live_result.source.endswith("-error"):
            # 5. No answer.  Not cached: it would hide the real one for an hour.
            if HASH_NOT_SENT in live_result.tags:
                vt_quota.refund(today)
            _log.warning("ThreatIntelAggregator: VirusTotal did not check hash %s", file_hash)
            return _unchecked_hash(file_hash, hash_type, _row(vt_client, live_result))
        else:
            result = live_result.model_copy(
                update={"resolution": "live", "providers": [_row(vt_client, live_result)]}
            )

        self._cache[cache_key] = result
        return result
