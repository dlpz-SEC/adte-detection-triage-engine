"""Core triage engine: enrichment, scoring, and verdict pipeline.

Orchestrates the full NIST 800-61 Detection & Analysis workflow:

1. **Enrich** — pull in threat intel, FP registry, user history, and
   geographic context for every observable in the incident.
2. **Score** — evaluate each signal class and accumulate a weighted
   risk score.
3. **Decide** — classify the risk score into a verdict and derive
   a recommended action.
4. **Output** — produce a structured JSON-serialisable report.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone, tzinfo
from typing import Any
from zoneinfo import ZoneInfo

from adte.decision_policy import (
    SIGNAL_WEIGHTS,
    ClusterContext,
    Verdict,
    classify_verdict,
    compute_confidence,
)
from adte.intel.sigma_fp_registry import FPRegistry
from adte.intel.threat_intel import _HASH_TYPE_BY_LENGTH, check_file_hash, check_threat_intel
from adte.models import (
    FileReputationResult,
    NormalizedIncident,
    ThreatIntelResult,
    UserProfile,
)
from adte.report import generate_report
from adte.utils.geo import (
    calculate_travel_speed,
    haversine_distance,
    is_impossible_travel,
)

# ---------------------------------------------------------------------------
# Internal types
# ---------------------------------------------------------------------------

# Each signal method returns (score, rationale, confidence).
#   score      – weighted points contributed (0 .. weight_max)
#   rationale  – human-readable explanation
#   confidence – per-signal confidence 0.0 .. 1.0
SignalResult = tuple[float, str, float]


def _ensure_aware(dt: datetime) -> datetime:
    """Return *dt* as a timezone-aware datetime (assume UTC if naive).

    Args:
        dt: A datetime that may or may not carry tzinfo.

    Returns:
        The same instant as a UTC-aware datetime.
    """
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _baseline_zone(name: str) -> tuple[tzinfo, str]:
    """Resolve a baseline's IANA zone name, falling back to UTC.

    Args:
        name: Zone name from ``LoginHourRange.timezone``.

    Returns:
        ``(zone, label)``.  An unknown name gives UTC and a label that says so,
        so the rationale never names a zone that was not used.
    """
    try:
        return ZoneInfo(name), name
    except (KeyError, ValueError, OSError):
        # OSError: Python 3.11 raises it for a folder name such as "America".
        # Not ZoneInfo("UTC"): that also raises when no zone data is installed.
        return timezone.utc, f"UTC; unknown time zone {name!r}"


# MFA fatigue detection parameters.
_MFA_DENIAL_THRESHOLD: int = 3
_MFA_WINDOW_MINUTES: float = 10.0

# File-reputation (Phase 32) hash-lookup guards.
#   _MAX_HASH_LOOKUPS caps live VirusTotal /files calls per incident so a
#   hostile many-file alert cannot blow the route deadline; _HASH_RE keeps
#   malformed hashes out of check_file_hash (which would raise ValueError).
_MAX_HASH_LOOKUPS: int = 5
_LOOKUP_LIMIT: str = "lookup limit reached"  # why a hash past that cap is not checked
_HASH_RE: re.Pattern[str] = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}")

# Recommended actions keyed by verdict.
_RECOMMENDED_ACTIONS: dict[Verdict, str] = {
    "high_risk": "Immediately disable account, revoke sessions, escalate to Tier-2",
    "medium_risk": "Escalate to analyst for manual review within SLA",
    "low_risk": "Auto-close as benign — log for baseline update",
}


def _not_checked(result: FileReputationResult) -> str | None:
    """Say why a hash was not checked.

    Args:
        result: A hash lookup result.

    Returns:
        The cause (e.g. ``"VirusTotal rate limit hit"``), or ``None`` when the
        result is an answer.
    """
    if result.source == "lookup-cap":
        return _LOOKUP_LIMIT
    if result.source != "virustotal-error":
        return None
    detail = result.providers[0].detail if result.providers else "request failed"
    return f"VirusTotal {detail}"


def _severity_from_score(risk_score: int) -> str:
    """Map the engine's 0–100 risk score to a display severity band.

    Severity is engine-assigned (never taken from input): it is derived
    from the computed risk score so the report/CLI display reflects the
    engine's own judgement rather than any caller-supplied value.

    Args:
        risk_score: Aggregated risk score from signal evaluation (0–100).

    Returns:
        One of ``"Low"``, ``"Medium"``, ``"High"``, ``"Critical"``.
    """
    if risk_score >= 90:
        return "Critical"
    if risk_score > 70:
        return "High"
    if risk_score >= 30:
        return "Medium"
    return "Low"


class TriageEngine:
    """Stateful triage pipeline for a single normalised incident.

    Typical usage::

        engine = TriageEngine(incident, user_profile, fp_registry)
        output = engine.enrich().score().decide().to_output()

    Each pipeline stage mutates internal state and returns ``self``
    so calls can be chained fluently.

    Five core signals produce the 0-100 base score.  Two ADDITIVE signals
    then sit on top (each capped, the total capped at 100), both
    aggravators that never lower the core score:

    - ``cluster_context`` (+15 max) when the caller supplies correlated-case
      context (Phase 31);
    - ``file_reputation`` (+40 max) when the incident carries file/malware
      evidence, resolved during ``enrich()`` (Phase 32).

    Each additive signal is registered only when applicable — absent its
    input it never enters the signal set, so the output is byte-identical
    to the five-signal engine (parity proven on the bundled examples).
    """

    def __init__(
        self,
        incident: NormalizedIncident,
        user_profile: UserProfile,
        fp_registry: FPRegistry,
        *,
        cluster_context: ClusterContext | None = None,
    ) -> None:
        """Initialise the triage engine.

        Args:
            incident: The normalised incident to triage.
            user_profile: Behavioural baseline for the primary user.
            fp_registry: Known-benign false-positive registry.
            cluster_context: Read-only correlated-case snapshot taken
                before scoring (``peek_correlation_context``), or ``None``
                when the alert has no correlated siblings — the
                ``cluster_context`` signal is then not applicable.
        """
        self._incident = incident
        self._profile = user_profile
        self._fp_registry = fp_registry
        self._cluster_context = cluster_context

        # Enrichment artefacts (populated by enrich()).
        self._threat_intel_results: dict[str, ThreatIntelResult] = {}
        self._fp_matches: dict[str, str | None] = {}
        # File-hash reputation results, keyed by hash (Phase 32).  Populated
        # only for file events whose embedded verdict is absent — an empty
        # dict on every non-file incident keeps solo output unchanged.
        self._file_reputation_results: dict[str, FileReputationResult] = {}
        self._files_enriched = False
        # Why file hashes went unchecked; empty when every hash has an answer.
        # Set by score(), read by decide() and _build_safety().
        self._unchecked_cause = ""

        # Signal results (populated by score()).
        self._signals: dict[str, SignalResult] = {}
        self._skipped_signals: set[str] = set()
        self._risk_score: int = 0
        self._confidence: int = 0

        # Decision artefacts (populated by decide()).
        self._verdict: Verdict = "medium_risk"
        self._recommended_action: str = ""
        self._actions: list[str] = []

        # LLM enrichment artefact (populated by llm_enrich(), advisory only).
        self._llm_enrichment: dict[str, Any] | None = None

    # ------------------------------------------------------------------
    # Pipeline stages
    # ------------------------------------------------------------------

    def enrich(self) -> "TriageEngine":
        """Run enrichment lookups for every observable in the incident.

        Populates:
        - ``_threat_intel_results``: IP → ThreatIntelResult
        - ``_fp_matches``: IP → matching pattern_type or None
        - ``_file_reputation_results``: hash → FileReputationResult (Phase 32,
          only for file events whose alert embeds no VirusTotal verdict)

        Returns:
            ``self`` for fluent chaining.
        """
        self.enrich_files()  # before the IPs: see its docstring

        seen_ips: set[str] = set()
        for event in self._incident.events:
            ip = event.ip_address
            if not ip:
                continue
            if ip in seen_ips:
                continue
            seen_ips.add(ip)
            self._threat_intel_results[ip] = check_threat_intel(ip)
            _, ptype = self._fp_registry.is_known_benign_any(ip)
            self._fp_matches[ip] = ptype
        return self

    def enrich_files(self) -> None:
        """Look up the incident's file hashes; runs once per engine.

        ``enrich()`` calls this before any IP lookup, and the server calls it
        before its parallel IP prefetch.  VirusTotal allows one call per 15 s,
        shared by IPs and hashes: IPs also have AbuseIPDB and OTX, files have
        nothing else.  Once only, because a second try would find that window
        shut and replace the real reason for a failure with "rate limit hit".
        """
        if self._files_enriched:
            return
        self._files_enriched = True

        # File-hash reputation (Phase 32).  The embedded Wazuh/VirusTotal
        # verdict (event.file.vt_positives/vt_total) always wins and costs
        # zero API calls — a live lookup runs only as a fallback when no
        # embedded verdict is present, bounded by _MAX_HASH_LOOKUPS.
        seen_hashes: set[str] = set()
        for event in self._incident.events:
            artifact = event.file
            if artifact is None:
                continue
            file_hash = (artifact.sha256 or artifact.sha1 or artifact.md5).lower()
            if not file_hash or file_hash in seen_hashes:
                continue
            over_limit = len(seen_hashes) >= _MAX_HASH_LOOKUPS
            if not over_limit:
                seen_hashes.add(file_hash)
            # Embedded verdict present → no lookup needed (the signal reads
            # it straight off the artifact).
            if artifact.vt_positives is not None and artifact.vt_total:
                continue
            if _HASH_RE.fullmatch(file_hash):
                if over_limit:  # never looked up: recorded as not checked, not dropped
                    self._file_reputation_results[file_hash] = FileReputationResult(
                        file_hash=file_hash,
                        hash_type=_HASH_TYPE_BY_LENGTH[len(file_hash)],
                        is_malicious=False,
                        confidence=0.0,
                        source="lookup-cap",
                    )
                    continue
                try:
                    self._file_reputation_results[file_hash] = check_file_hash(file_hash)
                except ValueError:
                    # Malformed hash slipped past the regex guard — never
                    # let enrichment raise; the signal simply has no lookup.
                    pass

    def llm_enrich(self) -> "TriageEngine":
        """Run LLM-based enrichment on the normalised incident.

        Calls ``adte.llm.enrichment.enrich_alert()`` with the incident
        serialised as a plain dict.  Stores the result in
        ``_llm_enrichment``.  If enrichment raises any exception, stores
        ``None`` and continues — this stage is advisory only and must
        never interrupt the pipeline.

        NIST 800-61 Phase: Detection & Analysis — context enrichment.

        Returns:
            ``self`` for fluent chaining.
        """
        try:
            from adte.llm.enrichment import enrich_alert  # lazy import

            self._llm_enrichment = enrich_alert(self._incident.model_dump(mode="json"))
        except Exception:
            self._llm_enrichment = None
        return self

    def score(self) -> "TriageEngine":
        """Evaluate all signal classes and compute the aggregate risk score.

        Returns:
            ``self`` for fluent chaining.
        """
        self._signals["impossible_travel"] = self._compute_impossible_travel()
        self._signals["mfa_fatigue"] = self._compute_mfa_fatigue()
        self._signals["ip_reputation"] = self._compute_ip_reputation()
        self._signals["device_novelty"] = self._compute_device_novelty()
        self._signals["login_hour_anomaly"] = self._compute_login_hour_anomaly()

        # Aggregate risk score with proportional weight redistribution for
        # skipped signals (signals that had no evaluable data).
        raw_sum = sum(s[0] for s in self._signals.values())
        skipped_weight = sum(SIGNAL_WEIGHTS[name] for name in self._skipped_signals)
        available_weight = 100 - skipped_weight
        if available_weight <= 0:
            self._risk_score = 0
        elif available_weight < 100:
            self._risk_score = max(0, min(100, round(raw_sum * 100 / available_weight)))
        else:
            self._risk_score = max(0, min(100, round(raw_sum)))

        # Cluster context (Phase 31) is ADDITIVE, registered only after the
        # core normalization above so it never enters the 100-point base:
        # correlated-case membership adds up to +15 on top (capped at 100).
        # Doctrine: context is an aggravator, never a mitigator.  Without
        # context the signal is not applicable — it never enters
        # ``self._signals``, keeping solo output byte-identical.
        if self._cluster_context is not None:
            cluster_result = self._compute_cluster_context()
            self._signals["cluster_context"] = cluster_result
            self._risk_score = min(100, self._risk_score + round(cluster_result[0]))

        # File reputation (Phase 32) is likewise ADDITIVE, registered only
        # when the incident carries file/malware evidence — so it never
        # enters the core 100-point base and non-file alerts stay
        # byte-identical.  Malware is an aggravator: up to +40 on top
        # (capped at 100), 0 on a clean scan, never a reduction.
        file_result = self._compute_file_reputation()
        if file_result is not None:
            self._signals["file_reputation"] = file_result
            self._risk_score = min(100, self._risk_score + round(file_result[0]))

        # Confidence: coverage × agreement.
        # Skipped signals do not contribute to coverage; coverage is over
        # the APPLICABLE signals (len(self._signals)): the 5 core signals,
        # plus cluster_context only when correlated context exists.
        fired = [s for s in self._signals.values() if s[0] > 0]
        non_fired = [s for s in self._signals.values() if s[0] == 0]
        signals_present = len(self._signals) - len(self._skipped_signals)
        if fired:
            avg_confidence = sum(s[2] for s in fired) / len(fired)
        elif non_fired:
            avg_confidence = sum(s[2] for s in non_fired) / len(non_fired)
        else:
            avg_confidence = 0.0

        self._confidence = compute_confidence(
            signals_present=signals_present,
            signals_total=len(self._signals),
            signal_agreement=avg_confidence,
        )

        # No file could be checked, so there is nothing to score: say so.
        # Registered after confidence so that it cannot move it.
        if file_result is None and self._unchecked_cause:
            self._signals["file_reputation"] = (
                0.0,
                f"File hash not checked ({self._unchecked_cause}), signal skipped",
                0.0,
            )
        return self

    def decide(self) -> "TriageEngine":
        """Derive a verdict and recommended actions from the risk score.

        Returns:
            ``self`` for fluent chaining.
        """
        self._verdict = classify_verdict(self._risk_score)
        self._recommended_action = _RECOMMENDED_ACTIONS[self._verdict]

        self._actions = []
        if self._verdict == "high_risk":
            self._actions = [
                "disable_account",
                "revoke_sessions",
                "notify_soc_tier2",
                "create_ticket_p1",
            ]
        elif self._verdict == "medium_risk":
            self._actions = [
                "notify_soc_tier1",
                "request_user_verification",
                "create_ticket_p3",
            ]
        elif self._unchecked_cause:
            # A missing check is not evidence of safety: hold, never auto-close.
            # A re-run meets the same limit, so only a failed lookup can clear on one.
            hint = "Look up the hash" if _LOOKUP_LIMIT in self._unchecked_cause else "Re-run triage"
            self._recommended_action = (
                f"Do not auto-close: file hash not checked ({self._unchecked_cause}). "
                f"{hint} or review by hand"
            )
            self._actions = ["recheck_file_hash"]
        else:
            self._actions = [
                "auto_close_incident",
                "update_baseline",
            ]

        # File-reputation recommendations (Phase 32).  Appended only when the
        # malware signal actually contributed points, so the base verdict
        # action lists stay byte-identical for every non-malware alert.  These
        # are RECOMMENDATIONS ONLY — ADTE is triage-only; Wazuh's active
        # response is the executor that quarantines/deletes.
        file_result = self._signals.get("file_reputation")
        if file_result is not None and file_result[0] > 0:
            self._actions += [
                "quarantine_file",
                "preserve_forensic_copy",
                "hash_sweep_fleet",
            ]
            if self._verdict == "high_risk":
                self._actions.append("isolate_host")
        return self

    def to_output(self, *, use_llm: bool = False) -> dict[str, Any]:
        """Serialise the triage result into the canonical output schema.

        Args:
            use_llm: If True and an API key is available, use the LLM
                to generate a polished narrative summary.

        Returns:
            A JSON-serialisable dict with keys:

            - ``verdict``, ``source``, ``risk_score``, ``confidence``,
              ``recommended_action``, ``actions``, ``rationale``,
              ``evidence``, ``safety`` — the authoritative decision
              fields; all set before ``report`` is built.  ``source`` is
              the incident's origin platform, carried through for the
              audit log / verdict export.
            - ``report`` — narrative-only display fields
              (``incident_id``, ``user``, ``severity``,
              ``signal_summary``, ``one_paragraph_summary``,
              ``analyst_notes``).  Never read by the engine for
              decisions; safe to drop when consuming the API
              programmatically.
        """
        output = {
            "verdict": self._verdict,
            "source": self._incident.source,
            "risk_score": self._risk_score,
            "confidence": self._confidence,
            "recommended_action": self._recommended_action,
            "actions": self._actions,
            "rationale": [
                {"signal": name, "score": round(result[0], 1), "detail": result[1]}
                for name, result in self._signals.items()
            ],
            "evidence": self._build_evidence(),
            "safety": self._build_safety(),
            "report": self._build_report(),
            "llm_enrichment": self._llm_enrichment,
        }
        output["report"] = generate_report(output, use_llm=use_llm)
        return output

    # ------------------------------------------------------------------
    # Signal computation methods
    # ------------------------------------------------------------------

    def _compute_impossible_travel(self) -> SignalResult:
        """Evaluate impossible-travel signal.

        Compares consecutive sign-in locations (and the user's
        ``last_seen_location``) to detect physically implausible
        movement speeds.

        Returns:
            ``(score, rationale, confidence)`` tuple.
        """
        weight = SIGNAL_WEIGHTS["impossible_travel"]
        events = self._incident.events

        # Filter to events that have location data.
        located_events = [e for e in events if e.location is not None]

        if len(located_events) < 2 and not self._profile.last_seen_location:
            if not located_events:
                # No location data at all — skip the signal entirely and
                # redistribute its weight proportionally to the remaining signals.
                self._skipped_signals.add("impossible_travel")
                return (
                    0.0,
                    "Location data unavailable — signal skipped; "
                    "weight redistributed proportionally to remaining signals",
                    0.0,
                )
            return (0.0, "Insufficient location data for travel analysis", 0.3)

        max_speed: float = 0.0
        worst_pair: str = ""

        # Build comparison pairs: include last_seen → first located event if available.
        pairs: list[tuple[str, float, float, datetime, str, float, float, datetime]] = []

        if self._profile.last_seen_location and self._profile.last_seen_at and located_events:
            first = located_events[0]
            pairs.append(
                (
                    f"{self._profile.last_seen_location.city or 'last_seen'}",
                    self._profile.last_seen_location.lat,
                    self._profile.last_seen_location.lon,
                    _ensure_aware(self._profile.last_seen_at),
                    f"{first.location.city or first.ip_address}",  # type: ignore[union-attr]
                    first.location.lat,  # type: ignore[union-attr]
                    first.location.lon,  # type: ignore[union-attr]
                    _ensure_aware(first.timestamp),
                )
            )

        for i in range(len(located_events) - 1):
            a, b = located_events[i], located_events[i + 1]
            if a.ip_address == b.ip_address:
                continue
            pairs.append(
                (
                    f"{a.location.city or a.ip_address}",  # type: ignore[union-attr]
                    a.location.lat,  # type: ignore[union-attr]
                    a.location.lon,  # type: ignore[union-attr]
                    _ensure_aware(a.timestamp),
                    f"{b.location.city or b.ip_address}",  # type: ignore[union-attr]
                    b.location.lat,  # type: ignore[union-attr]
                    b.location.lon,  # type: ignore[union-attr]
                    _ensure_aware(b.timestamp),
                )
            )

        for label_a, lat_a, lon_a, ts_a, label_b, lat_b, lon_b, ts_b in pairs:
            dist = haversine_distance(lat_a, lon_a, lat_b, lon_b)
            delta_min = (ts_b - ts_a).total_seconds() / 60.0
            if delta_min <= 0:
                continue
            speed = calculate_travel_speed(dist, delta_min)
            if speed > max_speed:
                max_speed = speed
                worst_pair = (
                    f"{label_a} -> {label_b}: "
                    f"{dist:.0f} km in {delta_min:.0f} min = {speed:.0f} km/h"
                )

        if is_impossible_travel(max_speed):
            confidence = min(1.0, max_speed / 2000.0 + 0.5)
            return (
                float(weight),
                f"Impossible travel detected — {worst_pair}",
                confidence,
            )

        if max_speed > 500:
            partial = weight * (max_speed - 500) / 300.0
            return (
                min(float(weight), partial),
                f"Borderline travel speed — {worst_pair}",
                0.5,
            )

        return (0.0, f"Travel speed within normal range ({max_speed:.0f} km/h)", 0.8)

    def _compute_mfa_fatigue(self) -> SignalResult:
        """Evaluate MFA fatigue / push-spray signal.

        Counts MFA denials within a sliding window.  Three or more
        denials in a 10-minute window are flagged.

        Returns:
            ``(score, rationale, confidence)`` tuple.
        """
        weight = SIGNAL_WEIGHTS["mfa_fatigue"]
        events = self._incident.events
        # MFA fatigue is an authentication-only concept: consider only
        # authentication-type events that carry an auth outcome.  Events with
        # auth_status=None (no MFA outcome — e.g. network/file events, or a
        # sign-in where MFA was never attempted) do not count toward the
        # signal, so an incident with no such events skips it entirely.
        auth_events = [e for e in events if e.type == "authentication"]
        denied = [e for e in auth_events if e.auth_status == "failure"]
        total_mfa = [e for e in auth_events if e.auth_status is not None]

        if not total_mfa:
            # No MFA data at all — skip the signal and redistribute its weight.
            self._skipped_signals.add("mfa_fatigue")
            return (
                0.0,
                "No MFA events to evaluate — signal skipped; "
                "weight redistributed proportionally to remaining signals",
                0.0,
            )

        # Sliding window: find the worst burst.
        max_denials_in_window: int = 0
        for i, start_event in enumerate(denied):
            window_end = start_event.timestamp.timestamp() + _MFA_WINDOW_MINUTES * 60
            count = sum(1 for d in denied[i:] if d.timestamp.timestamp() <= window_end)
            max_denials_in_window = max(max_denials_in_window, count)

        # Check if a denial burst was eventually followed by a success
        # (the hallmark of fatigue capitulation).
        # Use min() to find the earliest denial regardless of list ordering —
        # Wazuh returns events descending so denied[0] would be the newest.
        if denied:
            earliest_denial_ts = min(e.timestamp for e in denied)
            fatigue_success = len(denied) >= _MFA_DENIAL_THRESHOLD and any(
                e.auth_status == "success" for e in auth_events if e.timestamp > earliest_denial_ts
            )
        else:
            fatigue_success = False

        if max_denials_in_window >= _MFA_DENIAL_THRESHOLD:
            confidence = min(1.0, max_denials_in_window / 10.0 + 0.3)
            detail = (
                f"{max_denials_in_window} MFA denials in "
                f"{_MFA_WINDOW_MINUTES:.0f}-min window "
                f"({len(denied)}/{len(total_mfa)} total denied)"
            )
            if fatigue_success:
                detail += " — followed by approval (fatigue capitulation likely)"
                confidence = min(1.0, confidence + 0.2)
            return (float(weight), detail, confidence)

        denial_ratio = len(denied) / len(total_mfa) if total_mfa else 0.0
        return (
            0.0,
            f"MFA denial rate {denial_ratio:.0%} ({len(denied)}/{len(total_mfa)}) "
            f"below fatigue threshold",
            0.7,
        )

    def _compute_ip_reputation(self) -> SignalResult:
        """Evaluate IP reputation signal.

        Checks each unique IP against threat intel and the FP registry.
        IPs that match a known-benign pattern are excluded from the
        malicious count.

        Returns:
            ``(score, rationale, confidence)`` tuple.
        """
        weight = SIGNAL_WEIGHTS["ip_reputation"]

        if not self._threat_intel_results:
            return (0.0, "No IPs to evaluate", 0.0)

        malicious_ips: list[str] = []
        benign_overrides: list[str] = []
        worst_confidence: float = 0.0
        worst_tags: list[str] = []

        for ip, result in self._threat_intel_results.items():
            fp_match = self._fp_matches.get(ip)
            if fp_match:
                benign_overrides.append(f"{ip} (known {fp_match})")
                continue
            if result.is_malicious:
                malicious_ips.append(ip)
                if result.confidence > worst_confidence:
                    worst_confidence = result.confidence
                    worst_tags = result.tags

        if malicious_ips:
            tag_str = ", ".join(worst_tags) if worst_tags else "unknown"
            detail = (
                f"{len(malicious_ips)} malicious IP(s): "
                f"{', '.join(malicious_ips)} [tags: {tag_str}]"
            )
            if benign_overrides:
                detail += f"; {len(benign_overrides)} FP-suppressed"
            return (float(weight), detail, worst_confidence)

        parts: list[str] = ["No malicious IPs detected"]
        if benign_overrides:
            parts.append(f"{len(benign_overrides)} matched FP registry")
        return (0.0, "; ".join(parts), 0.8)

    def _compute_device_novelty(self) -> SignalResult:
        """Evaluate device-novelty signal.

        Compares device IDs in the incident against the user's
        ``known_devices`` inventory.

        Returns:
            ``(score, rationale, confidence)`` tuple.
        """
        weight = SIGNAL_WEIGHTS["device_novelty"]
        events = self._incident.events

        if not events:
            return (0.0, "No sign-in events to evaluate", 0.3)

        known_ids = {d.device_id for d in self._profile.known_devices}
        incident_devices: dict[str, str] = {}
        for event in events:
            if event.device_id and event.device_id not in incident_devices:
                incident_devices[event.device_id] = event.device_name

        if not incident_devices:
            # No device IDs at all — unmanaged devices are suspicious.
            return (
                float(weight) * 0.5,
                "Sign-in events have no device IDs (unmanaged devices)",
                0.4,
            )

        novel = {did: name for did, name in incident_devices.items() if did not in known_ids}

        if novel:
            names = ", ".join(f"{name} ({did})" for did, name in novel.items())
            confidence = min(1.0, 0.5 + len(novel) * 0.15)
            return (
                float(weight),
                f"{len(novel)} unknown device(s): {names}",
                confidence,
            )

        known_names = ", ".join(f"{name} ({did})" for did, name in incident_devices.items())
        return (0.0, f"All devices recognised: {known_names}", 0.9)

    def _compute_login_hour_anomaly(self) -> SignalResult:
        """Evaluate login-hour anomaly signal.

        Converts each timestamp to the baseline's time zone, then compares
        its clock time against the user's login-hour window.

        Returns:
            ``(score, rationale, confidence)`` tuple.
        """
        weight = SIGNAL_WEIGHTS["login_hour_anomaly"]
        events = self._incident.events
        baseline = self._profile.baseline_login_hours

        if not events:
            return (0.0, "No sign-in events to evaluate", 0.3)

        zone, zone_label = _baseline_zone(baseline.timezone)
        outside_count = 0
        for event in events:
            try:
                event_time = _ensure_aware(event.timestamp).astimezone(zone).time()
            except OverflowError:
                # Caller-supplied date too close to year 1 or 9999 to convert.
                event_time = event.timestamp.time()
            if baseline.start <= baseline.end:
                in_window = baseline.start <= event_time <= baseline.end
            else:
                # Wraps midnight (e.g. 22:00 – 06:00).
                in_window = event_time >= baseline.start or event_time <= baseline.end
            if not in_window:
                outside_count += 1

        if outside_count == 0:
            return (
                0.0,
                f"All {len(events)} events within baseline hours "
                f"({baseline.start.strftime('%H:%M')}–{baseline.end.strftime('%H:%M')} "
                f"{zone_label})",
                0.8,
            )

        ratio = outside_count / len(events)
        score = float(weight) * ratio
        confidence = 0.4 + ratio * 0.3
        return (
            score,
            f"{outside_count}/{len(events)} events outside baseline hours "
            f"({baseline.start.strftime('%H:%M')}–{baseline.end.strftime('%H:%M')} "
            f"{zone_label})",
            confidence,
        )

    def _compute_cluster_context(self) -> SignalResult:
        """Evaluate the additive correlated-case (cluster) context signal.

        Only called when ``self._cluster_context`` is present (the peek
        found at least one correlated sibling).  Points ride on sibling
        volume and cross-alert kill-chain progression only — sibling risk
        scores and tactic breadth are deliberately NOT scored here because
        the case layer already awards them (``base_max_member`` /
        ``tactic_breadth`` bonuses); scoring them twice would compound the
        accepted double-counting.

        Curve (integer points, additive, capped at the 15-point weight):
        1 sibling → 5, 2 → 8, 3+ → 10; ascending kill chain → +5.

        Returns:
            ``(score, rationale, confidence)`` tuple.
        """
        weight = SIGNAL_WEIGHTS["cluster_context"]
        ctx = self._cluster_context
        assert ctx is not None  # guarded by the caller in score()

        points = {1: 5, 2: 8}.get(ctx.sibling_count, 10)
        if ctx.kill_chain_detected:
            points += 5
        score = float(min(weight, points))

        confidence = min(0.9, 0.6 + 0.1 * (ctx.sibling_count - 1))
        if ctx.kill_chain_detected:
            confidence = min(1.0, confidence + 0.1)

        rationale = (
            f"Correlated case context — {ctx.case_id}: {ctx.sibling_count} "
            f"related alert(s) in the last {ctx.window_minutes} min"
        )
        if ctx.distinct_sibling_tactics > 1:
            rationale += f", {ctx.distinct_sibling_tactics} distinct ATT&CK tactics across siblings"
        if ctx.kill_chain_detected:
            rationale += ", ascending kill-chain progression detected"
        rationale += f" (max sibling risk {round(ctx.max_sibling_risk_score)})"

        return (score, rationale, confidence)

    def _compute_file_reputation(self) -> SignalResult | None:
        """Evaluate the additive file-hash / malware reputation signal (Phase 32).

        Scores the best malware evidence across the incident's file events,
        preferring the verdict embedded in the source alert (Wazuh's
        VirusTotal integration) over ADTE's own hash lookup (populated in
        ``enrich()``) — the embedded verdict costs zero API calls.

        Scoring is **best-evidence**: the embedded verdict, the ADTE hash
        lookup, and the confirmed-FIM floor are evaluated independently for
        each event and the highest-scoring candidate wins; the best event
        then represents the incident.  Capped at the 40-point weight (an
        aggravator — a clean scan registers 0, never a reduction):

        - embedded VT ratio ≥ 0.5 → full 40
        - embedded VT 0 < ratio < 0.5 → 20
        - embedded verdict ignored when malformed (``vt_total`` ≤ 0, or
          ``vt_positives`` outside ``0..vt_total``).  NOTE this does NOT fall
          through to a hash lookup: ``enrich()`` skips the lookup for any
          non-``None`` ``vt_positives``, so a malformed verdict suppresses
          that candidate too and only the floor can still apply.
        - ADTE hash lookup malicious → full 40; 0 < confidence < 0.5 → 20
        - a ``file`` event marked ``event_risk == "confirmed"`` → a 15-point
          floor ("unverified malware claim"), applied even when a scan
          verdict is present but came back clean
        - clean scan / clean lookup → 0 points, but the signal still fires
          (negative evidence is applicable)
        - hash lookup that failed, or that ``_MAX_HASH_LOOKUPS`` ruled out → no
          candidate at all: it is not a clean scan.  Its cause goes to
          ``_unchecked_cause`` and into the rationale, unless another event
          carries a scan of the same hash

        ``vt_malicious`` deliberately carries **no** weight: it is an
        unvalidated, caller-supplied boolean, and honouring it made the
        graduated ratio tier unreachable (a 1/72 false positive scored
        identically to a 58/72 conviction).

        Returns:
            ``(score, rationale, confidence)`` when the incident carries any
            scoreable file evidence, else ``None`` — the signal is then not
            applicable and never enters the scored signal set (parity on
            non-file alerts).
        """
        weight = SIGNAL_WEIGHTS["file_reputation"]
        best_points: float | None = None
        best_confidence = 0.0
        best_label = ""
        best_note = ""
        best_hash = ""
        malicious_labels: list[str] = []
        scanned_hashes: set[str] = set()  # hashes with a usable embedded verdict

        for event in self._incident.events:
            artifact = event.file
            file_hash = ""
            if artifact is not None:
                file_hash = (artifact.sha256 or artifact.sha1 or artifact.md5).lower()
            label = ""
            if artifact is not None:
                label = artifact.path or (file_hash[:12] if file_hash else "")
            label = label or "unknown file"

            # Best-evidence scoring: every source of malware evidence is
            # scored independently and the strongest wins.  An exclusive
            # if/elif ladder made the confirmed-FIM floor unreachable behind
            # a clean embedded scan, so a genuine confirmed alert carrying an
            # embedded 0/N verdict scored 0.
            candidates: list[tuple[float, float, str]] = []  # (points, confidence, note)

            # 1. Embedded VirusTotal verdict (Wazuh rule 87105) — ratio-driven.
            #    A malformed count is IGNORED rather than raised on: this runs
            #    on the /api/triage request thread over caller-controlled JSON,
            #    and the whole enrichment path is written never to raise.
            #    `vt_total > 0` is load-bearing: without it a caller-supplied
            #    0/0 passes the range check and divides by zero.
            if (
                artifact is not None
                and artifact.vt_positives is not None
                and artifact.vt_total is not None
                and artifact.vt_total > 0
                and 0 <= artifact.vt_positives <= artifact.vt_total
            ):
                scanned_hashes.add(file_hash)
                ratio = artifact.vt_positives / artifact.vt_total
                note = (
                    f"VirusTotal {artifact.vt_positives}/{artifact.vt_total} "
                    f"engines flagged it malicious (embedded verdict)"
                )
                if ratio >= 0.5:
                    candidates.append((float(weight), min(1.0, 0.5 + ratio), note))
                elif ratio > 0:
                    candidates.append((20.0, min(1.0, 0.4 + ratio), note))
                else:
                    # "0/72 engines flagged it malicious" is self-contradictory
                    # prose, and it now surfaces most often nested inside the
                    # floor's non-corroboration note.  Only the zero-detection
                    # wording changes — the ratio > 0 string above is left
                    # byte-identical so the pinned examples keep their parity.
                    candidates.append(
                        (
                            0.0,
                            0.8,
                            f"VirusTotal scan clean — 0/{artifact.vt_total} "
                            f"engines flagged it (embedded verdict)",
                        )
                    )

            # 2. ADTE's own hash lookup (populated in enrich(), which skips
            #    the call entirely when an embedded verdict is present — so
            #    this candidate is rarely co-present with candidate 1).
            #    A lookup that failed is not a candidate: nothing was scanned.
            result = self._file_reputation_results.get(file_hash)
            cause = _not_checked(result) if result else None
            if result and not cause:
                tag_str = ", ".join(result.tags) if result.tags else "no tags"
                note = (
                    f"hash reputation {result.source} "
                    f"(confidence {result.confidence:.2f}; {tag_str})"
                )
                if result.is_malicious:
                    candidates.append((float(weight), result.confidence, note))
                elif result.confidence > 0:
                    candidates.append((20.0, result.confidence, note))
                else:
                    candidates.append((0.0, 0.7, note))

            # 3. Confirmed-FIM floor.  BOTH conjuncts are load-bearing: two of
            #    the four golden-pin examples carry event_risk="confirmed" on
            #    AUTHENTICATION events, and only the type check keeps them out
            #    of this signal.  The 0.4 confidence is also load-bearing — it
            #    is why a lifted alert's risk rises while its confidence falls.
            if event.type == "file" and event.event_risk == "confirmed":
                if candidates:
                    # The floor can only ever win over a candidate that scored
                    # 0 (15 beats nothing else), so the scan demonstrably
                    # failed to corroborate what the source confirmed.
                    prior = max(candidates, key=lambda c: c[0])
                    floor_note = (
                        "source flagged confirmed malware; 15-point floor applied — "
                        f"scan evidence did not corroborate: {prior[2]}"
                    )
                elif cause:
                    floor_note = (
                        "source flagged confirmed malware; 15-point floor applied — "
                        f"file hash not checked ({cause})"
                    )
                else:
                    floor_note = "source flagged confirmed malware (no hash to verify)"
                candidates.append((15.0, 0.4, floor_note))

            if not candidates:
                continue  # this event carried no scoreable file evidence
            # max() returns the FIRST maximum, preserving the pre-existing
            # precedence on a tie: embedded > lookup > floor.
            points, confidence, note = max(candidates, key=lambda c: c[0])
            points = min(float(weight), points)

            if points >= float(weight):
                malicious_labels.append(label)
            if best_points is None or points > best_points:
                best_points, best_confidence = points, confidence
                best_label, best_note, best_hash = label, note, file_hash

        unchecked = {
            h: cause
            for h, r in self._file_reputation_results.items()
            if h not in scanned_hashes and (cause := _not_checked(r))
        }
        self._unchecked_cause = ", ".join(dict.fromkeys(unchecked.values()))

        if best_points is None:
            return None  # not applicable — no file evidence in the incident

        rationale = f"Malware reputation — {best_label}: {best_note}"
        if len(malicious_labels) > 1:
            rationale += f"; {len(malicious_labels)} malicious file(s) total"
        # best_note already covers its own hash (the confirmed-FIM floor).
        others = [cause for h, cause in unchecked.items() if h != best_hash]
        if others:
            rationale += (
                f"; {len(others)} other file hash(es) not checked "
                f"({', '.join(dict.fromkeys(others))})"
            )
        return (best_points, rationale, best_confidence)

    # ------------------------------------------------------------------
    # Output helpers
    # ------------------------------------------------------------------

    def _build_evidence(self) -> dict[str, Any]:
        """Compile raw evidence artefacts for the output report.

        Returns:
            Dict of evidence sections keyed by category.  File sections
            (``files`` / ``file_reputation``) are added ONLY when file
            evidence exists — an unconditional key would change every
            solo alert's serialized output and break sha256 parity.
        """
        evidence: dict[str, Any] = {
            "threat_intel": {
                ip: {
                    "is_malicious": r.is_malicious,
                    "confidence": r.confidence,
                    "source": r.source,
                    "tags": r.tags,
                }
                for ip, r in self._threat_intel_results.items()
            },
            "fp_matches": {ip: ptype for ip, ptype in self._fp_matches.items() if ptype},
            "sign_in_count": len(self._incident.events),
            "unique_ips": list(self._threat_intel_results.keys()),
            "user": self._incident.user,
            "incident_id": self._incident.incident_id,
        }

        # File observables (Phase 32) — conditional, see docstring.
        file_artifacts = [
            (event.file, event) for event in self._incident.events if event.file is not None
        ]
        if file_artifacts:
            evidence["files"] = [
                {
                    "path": fa.path,
                    "sha256": fa.sha256,
                    "sha1": fa.sha1,
                    "md5": fa.md5,
                    "fim_action": fa.fim_action,
                    "vt_positives": fa.vt_positives,
                    "vt_total": fa.vt_total,
                    "vt_permalink": fa.vt_permalink,
                }
                for fa, _event in file_artifacts
            ]
        if self._file_reputation_results:
            evidence["file_reputation"] = {
                h: {
                    "is_malicious": r.is_malicious,
                    "confidence": r.confidence,
                    "positives": r.positives,
                    "total": r.total,
                    "source": r.source,
                    "tags": r.tags,
                    "permalink": r.permalink,
                    # A failed lookup has no verdict: null, never False.
                    **(
                        {"is_malicious": None, "confidence": None, "not_checked": cause}
                        if (cause := _not_checked(r))
                        else {}
                    ),
                }
                for h, r in self._file_reputation_results.items()
            }
        return evidence

    def _build_safety(self) -> dict[str, Any]:
        """Compile safety metadata for the output report.

        ADTE is triage-only and executes no automated actions; these fields
        surface reserved safety-gate env vars for analyst visibility and
        whether human review is required.

        Returns:
            Dict with safety-related flags and checks.
        """
        return {
            "human_review_required": self._verdict != "low_risk" or bool(self._unchecked_cause),
            "automated_actions_permitted": self._verdict == "high_risk",
            "kill_switch_note": (
                "ADTE_KILL_SWITCH is reserved for a future execution layer "
                "and gates nothing today (ADTE is triage-only)."
            ),
            "dry_run_note": (
                "ADTE_DRY_RUN/ADTE_EXECUTION_ENABLED are reserved for a future "
                "execution layer and gate nothing today (ADTE is triage-only)."
            ),
        }

    def _build_report(self) -> dict[str, Any]:
        """Compile the NIST 800-61 structured report section.

        Returns:
            Dict with NIST-aligned report metadata.
        """
        return {
            "nist_phase": "Detection & Analysis",
            "incident_id": self._incident.incident_id,
            "severity": _severity_from_score(self._risk_score),
            "user": self._incident.user,
            "verdict": self._verdict,
            "risk_score": self._risk_score,
            "confidence": self._confidence,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "signal_summary": {
                name: {
                    "score": round(result[0], 1),
                    "max_possible": SIGNAL_WEIGHTS[name],
                    "confidence": round(result[2], 2),
                    "detail": result[1],
                }
                for name, result in self._signals.items()
            },
        }
