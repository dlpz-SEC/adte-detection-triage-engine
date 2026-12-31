"""Tests for adte.engine — full triage pipeline."""

from __future__ import annotations

import sys
import zoneinfo
from collections.abc import Iterator
from datetime import datetime, time, timezone

import pytest

from adte.engine import TriageEngine
from adte.intel.sigma_fp_registry import FPRegistry
from adte.models import (
    GeoLocation,
    LoginHourRange,
    NormalizedIncident,
    SignInMetadata,
    UserProfile,
)
from adte.store.user_history import get_user_profile

# Required keys in every triage output.
_OUTPUT_KEYS = {
    "verdict",
    "risk_score",
    "confidence",
    "recommended_action",
    "actions",
    "rationale",
    "evidence",
    "safety",
    "report",
}

_REPORT_KEYS = {
    "nist_phase",
    "incident_id",
    "severity",
    "user",
    "verdict",
    "risk_score",
    "confidence",
    "timestamp",
    "signal_summary",
}

_SAFETY_KEYS = {
    "human_review_required",
    "automated_actions_permitted",
    "kill_switch_note",
    "dry_run_note",
}


def _run_pipeline(
    incident: NormalizedIncident,
    fp_registry: FPRegistry,
) -> dict:
    """Run the full triage pipeline and return the output dict."""
    profile = get_user_profile(incident.user)
    engine = TriageEngine(incident, profile, fp_registry)
    return engine.enrich().score().decide().to_output()


class TestEngineVerdicts:
    """Test that each example incident produces the expected verdict."""

    def test_engine_true_positive(
        self,
        incident_true_positive: NormalizedIncident,
        fp_registry: FPRegistry,
    ) -> None:
        """Impossible travel + MFA fatigue → high_risk."""
        output = _run_pipeline(incident_true_positive, fp_registry)
        assert output["verdict"] == "high_risk"
        assert output["risk_score"] > 70
        assert output["confidence"] > 50

    def test_engine_false_positive(
        self,
        incident_false_positive: NormalizedIncident,
        fp_registry: FPRegistry,
    ) -> None:
        """Benign VPN travel → low_risk."""
        output = _run_pipeline(incident_false_positive, fp_registry)
        assert output["verdict"] == "low_risk"
        assert output["risk_score"] < 30

    def test_engine_needs_human(
        self,
        incident_ambiguous: NormalizedIncident,
        fp_registry: FPRegistry,
    ) -> None:
        """Ambiguous borderline travel + new device → medium_risk."""
        output = _run_pipeline(incident_ambiguous, fp_registry)
        assert output["verdict"] == "medium_risk"
        assert 30 <= output["risk_score"] <= 70


class TestEngineOutputSchema:
    """Test that the output dict conforms to the expected schema."""

    def test_engine_output_schema(
        self,
        incident_true_positive: NormalizedIncident,
        fp_registry: FPRegistry,
    ) -> None:
        """Output contains all required top-level keys."""
        output = _run_pipeline(incident_true_positive, fp_registry)
        assert _OUTPUT_KEYS.issubset(output.keys())

    def test_engine_llm_enrichment_key_present(
        self,
        incident_true_positive: NormalizedIncident,
        fp_registry: FPRegistry,
    ) -> None:
        """to_output() always contains 'llm_enrichment'; value is dict or None."""
        output = _run_pipeline(incident_true_positive, fp_registry)
        assert "llm_enrichment" in output
        assert isinstance(output["llm_enrichment"], (dict, type(None)))

    def test_engine_report_schema(
        self,
        incident_true_positive: NormalizedIncident,
        fp_registry: FPRegistry,
    ) -> None:
        """Report section contains all required keys."""
        output = _run_pipeline(incident_true_positive, fp_registry)
        assert _REPORT_KEYS.issubset(output["report"].keys())

    def test_engine_safety_schema(
        self,
        incident_true_positive: NormalizedIncident,
        fp_registry: FPRegistry,
    ) -> None:
        """Safety section contains all required keys."""
        output = _run_pipeline(incident_true_positive, fp_registry)
        assert _SAFETY_KEYS.issubset(output["safety"].keys())

    def test_engine_rationale_structure(
        self,
        incident_true_positive: NormalizedIncident,
        fp_registry: FPRegistry,
    ) -> None:
        """Rationale is a list of dicts with signal/score/detail."""
        output = _run_pipeline(incident_true_positive, fp_registry)
        rationale = output["rationale"]
        assert isinstance(rationale, list)
        assert len(rationale) == 5  # one per signal
        for entry in rationale:
            assert "signal" in entry
            assert "score" in entry
            assert "detail" in entry

    def test_engine_risk_score_bounded(
        self,
        incident_true_positive: NormalizedIncident,
        incident_false_positive: NormalizedIncident,
        incident_ambiguous: NormalizedIncident,
        fp_registry: FPRegistry,
    ) -> None:
        """Risk score is always in [0, 100] range."""
        for inc in [incident_true_positive, incident_false_positive, incident_ambiguous]:
            output = _run_pipeline(inc, fp_registry)
            assert 0 <= output["risk_score"] <= 100
            assert 0 <= output["confidence"] <= 100


class TestEngineSignals:
    """Test individual signal detection in context."""

    def test_true_positive_fires_travel_mfa_ip(
        self,
        incident_true_positive: NormalizedIncident,
        fp_registry: FPRegistry,
    ) -> None:
        """True positive should fire impossible_travel, mfa_fatigue, ip_reputation."""
        output = _run_pipeline(incident_true_positive, fp_registry)
        scores = {r["signal"]: r["score"] for r in output["rationale"]}
        assert scores["impossible_travel"] > 0
        assert scores["mfa_fatigue"] > 0
        assert scores["ip_reputation"] > 0

    def test_false_positive_no_major_signals(
        self,
        incident_false_positive: NormalizedIncident,
        fp_registry: FPRegistry,
    ) -> None:
        """False positive should not fire travel, MFA, IP, or device signals."""
        output = _run_pipeline(incident_false_positive, fp_registry)
        scores = {r["signal"]: r["score"] for r in output["rationale"]}
        assert scores["impossible_travel"] == 0
        assert scores["mfa_fatigue"] == 0
        assert scores["ip_reputation"] == 0
        assert scores["device_novelty"] == 0

    def test_ambiguous_fires_travel_and_device(
        self,
        incident_ambiguous: NormalizedIncident,
        fp_registry: FPRegistry,
    ) -> None:
        """Ambiguous incident fires borderline travel and device novelty."""
        output = _run_pipeline(incident_ambiguous, fp_registry)
        scores = {r["signal"]: r["score"] for r in output["rationale"]}
        assert scores["impossible_travel"] > 0
        assert scores["device_novelty"] > 0
        assert scores["ip_reputation"] == 0


# ---------------------------------------------------------------------------
# Signal skip & weight redistribution tests
# ---------------------------------------------------------------------------


def _make_sign_in(
    *,
    ip: str,
    device_id: str = "",
    auth_status: str | None = None,
    event_type: str = "authentication",
    location: GeoLocation | None = None,
    ts: str = "2024-06-15T12:00:00+00:00",
) -> SignInMetadata:
    """Helper: build a minimal SignInMetadata for skip/redistribution tests."""
    return SignInMetadata(
        user_principal_name="wazuh-host@test.local",
        ip_address=ip,
        type=event_type,  # type: ignore[arg-type]
        location=location,
        device_id=device_id,
        device_name="test-device",
        auth_status=auth_status,  # type: ignore[arg-type]
        timestamp=datetime.fromisoformat(ts),
    )


def _make_incident(sign_ins: list[SignInMetadata]) -> NormalizedIncident:
    """Helper: wrap events into a NormalizedIncident."""
    return NormalizedIncident(
        incident_id="TEST-SKIP-001",
        user="wazuh-host@test.local",
        events=sign_ins,
        created_time=datetime(2024, 6, 15, 12, 0, 0, tzinfo=timezone.utc),
    )


class TestSignalSkipAndRedistribution:
    """Test skip-and-redistribute behaviour for signals without evaluable data."""

    def test_no_geo_skips_travel_signal(self, fp_registry: FPRegistry) -> None:
        """All sign-in events with location=None → impossible_travel skipped."""
        incident = _make_incident([_make_sign_in(ip="10.0.0.1", auth_status="success")])
        profile = get_user_profile(incident.user)
        engine = TriageEngine(incident, profile, fp_registry)
        engine.enrich().score()
        assert "impossible_travel" in engine._skipped_signals
        scores = {name: result[0] for name, result in engine._signals.items()}
        assert scores["impossible_travel"] == 0.0
        detail = engine._signals["impossible_travel"][1]
        assert "skipped" in detail.lower()

    def test_no_mfa_events_skips_mfa_signal(self, fp_registry: FPRegistry) -> None:
        """No authentication event carries an MFA outcome → mfa_fatigue skipped."""
        incident = _make_incident(
            [
                _make_sign_in(
                    ip="10.0.0.1",
                    auth_status=None,
                    location=GeoLocation(lat=40.0, lon=-74.0, city="New York", country="US"),
                )
            ]
        )
        profile = get_user_profile(incident.user)
        engine = TriageEngine(incident, profile, fp_registry)
        engine.enrich().score()
        assert "mfa_fatigue" in engine._skipped_signals
        scores = {name: result[0] for name, result in engine._signals.items()}
        assert scores["mfa_fatigue"] == 0.0
        detail = engine._signals["mfa_fatigue"][1]
        assert "skipped" in detail.lower()

    def test_both_skipped_redistributes_weight(self, fp_registry: FPRegistry) -> None:
        """No geo + no MFA: IP rep (20) + device novelty (15) → score 78, high_risk.

        available_weight = 100 - 30 (travel) - 25 (mfa) = 45
        round(35 * 100 / 45) = round(77.78) = 78
        """
        incident = _make_incident(
            [
                _make_sign_in(
                    ip="198.51.100.23",  # malicious C2 IP → IP rep fires (20 pts)
                    device_id="unknown-wazuh-device-xyz",  # unknown → device novelty fires (15 pts)
                    auth_status=None,
                    location=None,
                )
            ]
        )
        profile = get_user_profile(incident.user)  # unknown user, empty known_devices
        engine = TriageEngine(incident, profile, fp_registry)
        output = engine.enrich().score().decide().to_output()
        assert "impossible_travel" in engine._skipped_signals
        assert "mfa_fatigue" in engine._skipped_signals
        assert output["risk_score"] == 78
        assert output["verdict"] == "high_risk"

    def test_partial_geo_uses_available_pairs(self, fp_registry: FPRegistry) -> None:
        """One event with location, one without → travel still evaluates."""
        sign_ins = [
            _make_sign_in(
                ip="72.229.28.185",
                auth_status="success",
                location=GeoLocation(lat=40.7128, lon=-74.0060, city="New York", country="US"),
                ts="2024-06-15T10:00:00+00:00",
            ),
            _make_sign_in(
                ip="198.51.100.23",
                auth_status="success",
                location=None,  # no geo for second event
                ts="2024-06-15T10:30:00+00:00",
            ),
        ]
        incident = _make_incident(sign_ins)
        profile = get_user_profile(incident.user)
        engine = TriageEngine(incident, profile, fp_registry)
        engine.enrich().score()
        # impossible_travel should NOT be skipped — one valid event exists but
        # no pair can be formed (only 1 located event), so falls through to
        # "Insufficient location data" (not skipped, just score 0).
        assert "impossible_travel" not in engine._skipped_signals


_NEW_YORK = LoginHourRange(start=time(8, 0), end=time(18, 0), timezone="America/New_York")
_NEW_YORK_NIGHT = LoginHourRange(start=time(22, 0), end=time(6, 0), timezone="America/New_York")
_TOKYO = LoginHourRange(start=time(10, 0), end=time(22, 0), timezone="Asia/Tokyo")


def _login_hour(baseline: LoginHourRange, *stamps: str) -> tuple[float, str, float]:
    """Return the login-hour signal for events at *stamps* against *baseline*."""
    incident = _make_incident([_make_sign_in(ip="10.0.0.1", ts=ts) for ts in stamps])
    profile = UserProfile(upn=incident.user, baseline_login_hours=baseline)
    engine = TriageEngine(incident, profile, FPRegistry({}))
    return engine.score()._signals["login_hour_anomaly"]


@pytest.fixture()
def no_system_zones() -> Iterator[None]:
    """Hide the system time zone files, leaving only the ``tzdata`` package."""
    zoneinfo.reset_tzpath(to=())
    zoneinfo.ZoneInfo.clear_cache()
    yield
    zoneinfo.reset_tzpath()
    zoneinfo.ZoneInfo.clear_cache()


class TestLoginHourTimeZone:
    """Event times are converted to the baseline's zone before the comparison."""

    @pytest.mark.parametrize(
        ("baseline", "stamp", "outside"),
        [
            pytest.param(_NEW_YORK, "2026-01-15T22:30:00+00:00", False, id="new-york-17:30"),
            pytest.param(_NEW_YORK, "2026-01-15T12:30:00+00:00", True, id="new-york-07:30"),
            pytest.param(_TOKYO, "2026-01-15T02:00:00+00:00", False, id="tokyo-11:00"),
            pytest.param(_TOKYO, "2026-01-15T14:00:00+00:00", True, id="tokyo-23:00"),
            pytest.param(_NEW_YORK_NIGHT, "2026-01-15T08:00:00+00:00", False, id="wrap-03:00"),
            pytest.param(_NEW_YORK_NIGHT, "2026-01-15T23:00:00+00:00", True, id="wrap-18:00"),
            pytest.param(_NEW_YORK, "2026-01-15T22:30:00", False, id="naive-is-utc-17:30"),
            pytest.param(_NEW_YORK, "2026-01-15T16:00:00+09:00", True, id="offset-02:00"),
        ],
    )
    def test_event_is_compared_in_the_baseline_zone(
        self, baseline: LoginHourRange, stamp: str, outside: bool
    ) -> None:
        """Every case gives the opposite answer when the zone is ignored."""
        score, detail, _ = _login_hour(baseline, stamp)
        assert score == (10.0 if outside else 0.0)
        assert detail.endswith(f" {baseline.timezone})")

    @pytest.mark.parametrize("clock", ["22:30", "12:30"])
    def test_daylight_saving_change_moves_the_window(self, clock: str) -> None:
        """New York clocks change on 2026-03-08, so one UTC time gives two answers.

        22:30 UTC is 17:30 on the 7th and 18:30 on the 8th; 12:30 UTC is 07:30
        and then 08:30.  A fixed offset would treat both days alike.
        """
        score, detail, _ = _login_hour(
            _NEW_YORK, f"2026-03-07T{clock}:00+00:00", f"2026-03-08T{clock}:00+00:00"
        )
        assert score == 5.0
        assert detail.startswith("1/2 events outside")

    @pytest.mark.parametrize("name", ["Not/AZone", "", "../etc/passwd", "America"])
    def test_bad_zone_falls_back_to_utc_and_says_so(self, name: str) -> None:
        """A bad zone never raises: the hours are read as UTC, and the reason says it."""
        baseline = _NEW_YORK.model_copy(update={"timezone": name})
        note = f"(08:00–18:00 UTC; unknown time zone {name!r})"
        inside = _login_hour(baseline, "2026-01-15T12:30:00+00:00")
        outside = _login_hour(baseline, "2026-01-15T22:30:00+00:00")
        assert (inside[0], outside[0]) == (0.0, 10.0)
        assert inside[1].endswith(note)
        assert outside[1].endswith(note)

    def test_no_zone_data_at_all_falls_back_to_utc(
        self, no_system_zones: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """With no zone data even ``ZoneInfo("UTC")`` raises; triage still runs."""
        # A loaded subpackage is found without its parent, so block all three.
        for module in ("tzdata", "tzdata.zoneinfo", "tzdata.zoneinfo.America"):
            monkeypatch.setitem(sys.modules, module, None)
        with pytest.raises(zoneinfo.ZoneInfoNotFoundError):
            zoneinfo.ZoneInfo("UTC")

        # 22:30 UTC is 17:30 in New York: outside only if compared in UTC.
        score, detail, _ = _login_hour(_NEW_YORK, "2026-01-15T22:30:00+00:00")
        assert score == 10.0
        assert detail.endswith("(08:00–18:00 UTC; unknown time zone 'America/New_York')")

    def test_tzdata_package_alone_supplies_zones(self, no_system_zones: None) -> None:
        """Windows has no system zone files, so the declared package must be enough."""
        assert zoneinfo.ZoneInfo("America/New_York").key == "America/New_York"

    @pytest.mark.parametrize(
        ("baseline", "stamp"),
        [
            pytest.param(_NEW_YORK, "0001-01-01T00:00:00+00:00", id="year-1"),
            pytest.param(_TOKYO, "9999-12-31T23:59:59+00:00", id="year-9999"),
        ],
    )
    def test_date_too_extreme_to_convert_does_not_crash(
        self, baseline: LoginHourRange, stamp: str
    ) -> None:
        """Caller-supplied dates at the calendar's edge keep their own clock time."""
        assert _login_hour(baseline, stamp)[0] == 10.0
