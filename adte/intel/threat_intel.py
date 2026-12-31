"""Threat intelligence lookups for IP reputation and file-hash reputation.

Public entry point for IP and file-hash reputation checks.  Delegates to
``ThreatIntelAggregator``, which queries live threat intel APIs when keys
are configured (``ADTE_ABUSEIPDB_KEY``, ``ADTE_VT_API_KEY``,
``ADTE_OTX_KEY``) and falls back to a deterministic mock when no keys are
set — suitable for development, testing, and dry-run triage without
requiring external API access.  File-hash reputation is VirusTotal-only
(``ADTE_VT_API_KEY``); AbuseIPDB and OTX are IP-only feeds.

NIST 800-61 Phase: Detection & Analysis — enriches observables with
threat context to support triage decisions.
"""

from __future__ import annotations

import concurrent.futures
import contextvars
import ipaddress
import logging
import re
import threading
import time
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Literal

from adte.intel.aggregator import ThreatIntelAggregator
from adte.models import FileReputationResult, ThreatIntelResult

_log = logging.getLogger(__name__)

# Module-level singleton — reused across requests so the per-IP result cache
# persists and clients are not re-instantiated on every triage call.
_aggregator: ThreatIntelAggregator | None = None
_aggregator_lock = threading.Lock()

# Most distinct IPs one alert may send to live providers.  Without a cap, a
# single request listing hundreds of public IPs spends every provider's daily
# quota and holds a server thread while the lookups run one after another.
MAX_LIVE_LOOKUPS_PER_ALERT: int = 25

# Most live lookups one alert runs at the same time.  Each lookup already asks
# its providers in parallel; this fans out across the alert's IPs, so a cold
# alert waits about ceil(k / 5) provider round trips instead of k.
MAX_PARALLEL_LOOKUPS: int = 5

# [live lookups left, IPs over the cap, deadline, IPs past the deadline] for
# the alert triaged in the current context.  The deadline is a
# time.monotonic() value, or None for no deadline.  None for the whole budget
# (the default) means uncapped: the CLI, and /api/intel's single lookup.
_lookup_budget: contextvars.ContextVar[list[Any] | None] = contextvars.ContextVar(
    "adte_ti_lookup_budget", default=None
)


@contextmanager
def lookup_budget(
    limit: int = MAX_LIVE_LOOKUPS_PER_ALERT, *, deadline: float | None = None
) -> Iterator[None]:
    """Cap live threat-intel lookups for the alert triaged inside this block.

    Only calls that would reach a live provider are charged (see
    ``ThreatIntelAggregator.needs_live_lookup``); cached, private and
    reserved IPs are free.  An IP over the cap gets a neutral ``lookup-cap``
    result, and one asked for after the deadline a neutral
    ``lookup-deadline`` result; both are visible in the triage evidence and
    count as not malicious.  Context-local: enter it in the thread that runs
    the engine, because a context variable does not follow work into another
    thread.

    Args:
        limit: Live lookups allowed inside the block.
        deadline: ``time.monotonic()`` value after which no new live lookup
            starts, or None for no deadline.  It is what makes a route's time
            limit hold: a lookup can take a provider's full 10 s timeout.

    Yields:
        Nothing; the previous budget is restored when the block exits.
    """
    token = _lookup_budget.set([limit, 0, deadline, 0])
    try:
        yield
    finally:
        _lookup_budget.reset(token)


def _not_looked_up(ip: str, source: str) -> ThreatIntelResult:
    """Return the neutral result for an IP the budget kept from a provider.

    Args:
        ip: The skipped IPv4 address.
        source: ``"lookup-cap"`` or ``"lookup-deadline"``.

    Returns:
        A not-malicious, zero-confidence ``ThreatIntelResult``.
    """
    return ThreatIntelResult(
        ip=ip,
        is_malicious=False,
        confidence=0.0,
        source=source,
        tags=["not-looked-up"],
        queried_at=datetime.now(timezone.utc),
    )


def _past_deadline(budget: list[Any]) -> bool:
    """Return True if *budget* has a deadline and it has passed.

    Args:
        budget: The current context's budget list.

    Returns:
        ``True`` once ``time.monotonic()`` reaches the deadline.
    """
    return budget[2] is not None and time.monotonic() >= budget[2]


# Hex-digest length -> digest algorithm name.
_HASH_TYPE_BY_LENGTH: dict[int, Literal["md5", "sha1", "sha256"]] = {
    32: "md5",
    40: "sha1",
    64: "sha256",
}


def _get_aggregator() -> ThreatIntelAggregator:
    """Return the module-level aggregator, creating it on first call.

    Thread-safe: the lock ensures only one instance is created even under
    concurrent Flask requests.

    Returns:
        The shared ``ThreatIntelAggregator`` instance.
    """
    global _aggregator
    if _aggregator is None:
        with _aggregator_lock:
            if _aggregator is None:
                _aggregator = ThreatIntelAggregator.from_env()
    return _aggregator


def is_lookup_ip(ip: str) -> bool:
    """Return True if *ip* is an address ``check_threat_intel`` accepts.

    The one definition of a lookup-able address: IPv4 only.  The triage
    routes call it to reject an unsupported ``ip_address`` with a 422 before
    the engine runs, so the two checks cannot drift apart.

    Args:
        ip: Candidate address string.

    Returns:
        True for a valid IPv4 address; False for IPv6, hostnames and any
        other string.
    """
    try:
        ipaddress.IPv4Address(ip)
    except ipaddress.AddressValueError:
        return False
    return True


def check_threat_intel(ip: str) -> ThreatIntelResult:
    """Look up an IP address against threat intelligence feeds.

    Validates the IP, then delegates to the module-level
    ``ThreatIntelAggregator`` singleton which selects live API sources based
    on configured environment variables or falls back to a deterministic mock
    when none are set.  Results are cached per IP for the lifetime of the
    server process.

    Args:
        ip: IPv4 address string to check (e.g. ``"198.51.100.14"``).

    Returns:
        A ``ThreatIntelResult`` with reputation data.

    Raises:
        ValueError: If *ip* is not a valid IPv4 address.
    """
    if not is_lookup_ip(ip):
        raise ValueError(f"Invalid IPv4 address: {ip!r}")

    aggregator = _get_aggregator()
    budget = _lookup_budget.get()
    if budget is not None and aggregator.needs_live_lookup(ip):
        if _past_deadline(budget):
            budget[3] += 1
            if budget[3] == 1:  # once per alert, so the log cannot be flooded
                _log.info(
                    "Threat-intel lookup deadline reached; further IPs in this alert "
                    "are not looked up"
                )
            return _not_looked_up(ip, "lookup-deadline")
        if budget[0] <= 0:
            budget[1] += 1
            if budget[1] == 1:  # once per alert, so the log cannot be flooded
                _log.info(
                    "Threat-intel lookup cap reached; further IPs in this alert are not looked up"
                )
            return _not_looked_up(ip, "lookup-cap")
        budget[0] -= 1
    return aggregator.check(ip)


def prefetch_threat_intel(ips: Iterable[str]) -> None:
    """Run an alert's live IP lookups in parallel, ahead of ``enrich()``.

    The budget is charged here, in the calling thread and in the order given,
    exactly as calling ``check_threat_intel`` on each IP in turn would charge
    it, so the same IPs are looked up and the same ones are capped.  Only the
    provider calls run in worker threads, at most ``MAX_PARALLEL_LOOKUPS`` at
    a time.  Their results land in the aggregator cache, where ``enrich()``
    reads them back for free.

    When the budget's deadline passes, this returns without waiting for the
    lookups still running.  Those keep going in the background (no thread
    can be stopped) and only fill the cache; ``enrich()`` finds them
    uncached and marks them ``lookup-deadline`` rather than starting them
    again.  Lookups not yet started are cancelled.

    Free IPs (cached, private, reserved, mock mode) and anything that is not
    IPv4 are skipped: ``enrich()`` answers or rejects them itself.

    Args:
        ips: The alert's IPs, most important first (the routes pass newest
            first).

    Raises:
        Exception: Whatever a finished lookup raised, as a sequential lookup
            would have raised it.
    """
    aggregator = _get_aggregator()
    budget = _lookup_budget.get()
    if budget is not None and _past_deadline(budget):
        return
    live: list[str] = []
    for ip in dict.fromkeys(ips):
        if not is_lookup_ip(ip) or not aggregator.needs_live_lookup(ip):
            continue
        if budget is not None:
            if budget[0] <= 0:
                break  # over the cap: enrich() marks the rest lookup-cap
            budget[0] -= 1
        live.append(ip)
    if not live:
        return
    deadline = budget[2] if budget is not None else None
    if len(live) == 1 and deadline is None:
        aggregator.check(live[0])  # nothing to overlap and nothing to bound
        return

    pool = concurrent.futures.ThreadPoolExecutor(
        max_workers=min(MAX_PARALLEL_LOOKUPS, len(live)), thread_name_prefix="adte-ti"
    )
    try:
        futures = [pool.submit(aggregator.check, ip) for ip in live]
        timeout = None if deadline is None else max(0.0, deadline - time.monotonic())
        done, _ = concurrent.futures.wait(futures, timeout=timeout)
        for future in futures:
            if future in done:
                future.result()
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def check_file_hash(file_hash: str) -> FileReputationResult:
    """Look up a file hash against threat intelligence feeds.

    Validates the hash as a hex-encoded MD5, SHA-1, or SHA-256 digest,
    determines the digest algorithm from its length, then delegates to the
    module-level ``ThreatIntelAggregator`` singleton which queries
    VirusTotal (the only hash-capable configured source) or falls back to a
    deterministic mock when no VirusTotal key is set.  Answers are cached
    per hash for an hour; a failed lookup is not cached.

    Args:
        file_hash: Hex-encoded MD5 (32 chars), SHA-1 (40 chars), or SHA-256
            (64 chars) digest string.  Case-insensitive; normalised to
            lowercase before lookup.

    Returns:
        A ``FileReputationResult`` with reputation data, or one with
        ``source="virustotal-error"`` when VirusTotal did not check the hash.

    Raises:
        ValueError: If *file_hash* is not a valid MD5/SHA-1/SHA-256 hex
            digest.
    """
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", file_hash) is None:
        raise ValueError(f"Invalid file hash: {file_hash!r}")

    normalized = file_hash.lower()
    hash_type = _HASH_TYPE_BY_LENGTH[len(normalized)]

    return _get_aggregator().check_hash(normalized, hash_type)
