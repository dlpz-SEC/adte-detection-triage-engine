"""A failed VirusTotal hash lookup is "not checked", never a clean scan (Waiver #5).

When VirusTotal gave no answer (rate limit, network error, daily budget used up)
the built-in sample table answered instead, so an unknown hash scored like a
clean scan, raised confidence, and was cached for an hour.  These tests drive
the real client, aggregator, engine and routes; only ``requests.get`` is faked.
"""

from __future__ import annotations

import json
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import requests

from adte.engine import TriageEngine
from adte.intel import aggregator as agg_mod
from adte.intel import threat_intel as ti
from adte.intel.aggregator import ThreatIntelAggregator, _DailyQuota
from adte.intel.sigma_fp_registry import FPRegistry
from adte.intel.virustotal import VirusTotalClient
from adte.models import NormalizedIncident
from adte.store.audit_log import init_db
from adte.store.user_history import get_user_profile

UNKNOWN = "ab" * 32  # valid sha256 shape, in no table
OTHER = "cd" * 32
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
SAMPLE_SUSPICIOUS = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
NEW_PUBLIC_IP = "45.45.45.45"

RATE = "VirusTotal rate limit hit"
REQUEST = "VirusTotal request failed"
BUDGET = "VirusTotal daily budget used up"
# mode -> the cause the analyst must see
FAILURES = {"spacing": RATE, "429": RATE, "network": REQUEST, "quota": BUDGET}
INTERNAL_TAGS = ("not-sent", "not-found")

each_failure = pytest.mark.parametrize("mode,cause", FAILURES.items(), ids=list(FAILURES))


def _response(status: int = 200, body: dict[str, Any] | None = None) -> requests.Response:
    """A real ``requests.Response`` carrying *body* as JSON."""
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps(body or {}).encode()
    return response


class FakeNetwork:
    """Stands in for ``requests.get``.  VirusTotal is healthy until told otherwise."""

    def __init__(self) -> None:
        self.vt_calls: list[str] = []
        self.file_status = 200
        self.raises = False
        self.malicious = 0
        self.per_hash: dict[str, int] = {}

    def get(self, url: str, **_kwargs: Any) -> requests.Response:
        """Answer one provider request."""
        if "virustotal.com" not in url:
            # AbuseIPDB and OTX: both answer, and neither flags the IP.
            return _response(body={"data": {"abuseConfidenceScore": 0}, "pulse_info": {"count": 0}})
        self.vt_calls.append(url)
        if "/files/" not in url:
            return _response(body=_stats(0))
        if self.raises:
            raise requests.ConnectionError("no route")
        if self.file_status != 200:
            return _response(self.file_status)
        return _response(body=_stats(self.per_hash.get(url.rsplit("/", 1)[1], self.malicious)))


def _stats(malicious: int, total: int = 70) -> dict[str, Any]:
    """A VirusTotal v3 body with *malicious* of *total* engines flagging it."""
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": malicious, "undetected": total - malicious}
            }
        }
    }


@pytest.fixture()
def net(monkeypatch: pytest.MonkeyPatch):
    """Fake network plus an open VirusTotal window, restored afterwards."""
    fake = FakeNetwork()
    monkeypatch.setattr(requests, "get", fake.get)
    VirusTotalClient._last_call_time = 0.0
    yield fake
    VirusTotalClient._last_call_time = 0.0


def _install(
    monkeypatch: pytest.MonkeyPatch, budget: int = 100, **keys: str
) -> ThreatIntelAggregator:
    """Install a fresh aggregator with a VirusTotal key as the process singleton."""
    aggregator = ThreatIntelAggregator(vt_key="test-key", **keys)
    aggregator._vt_quota.limit = budget
    monkeypatch.setattr(ti, "_aggregator", aggregator)
    return aggregator


def _fail(mode: str, net: FakeNetwork, monkeypatch: pytest.MonkeyPatch) -> ThreatIntelAggregator:
    """Install an aggregator whose next hash lookup fails in the given *mode*."""
    if mode == "spacing":
        _close_window()
    elif mode == "429":
        net.file_status = 429
    elif mode == "network":
        net.raises = True
    return _install(monkeypatch, budget=0 if mode == "quota" else 100)


def _close_window() -> None:
    """Pretend a VirusTotal call was just made."""
    VirusTotalClient._last_call_time = time.time()


def _open_window() -> None:
    """Pretend the last VirusTotal call was long ago."""
    VirusTotalClient._last_call_time = 0.0


def _event(
    file_hash: str | None = UNKNOWN,
    *,
    risk: str = "none",
    ip: str = "192.168.1.77",
    device: str = "novel-device-xyz",
    positives: int | None = None,
    path: str = "/tmp/sample",
) -> dict[str, Any]:
    """One host file event; ``file_hash=None`` leaves the file out."""
    event: dict[str, Any] = {
        "user_principal_name": "host@test.local",
        "ip_address": ip,
        "type": "file",
        "device_id": device,
        "event_risk": risk,
        "timestamp": "2024-06-15T15:00:00+00:00",
    }
    if file_hash is not None:
        event["file"] = {"path": path, "sha256": file_hash}
        if positives is not None:
            event["file"] |= {"vt_positives": positives, "vt_total": 72}
    return event


def _payload(*events: dict[str, Any], user: str = "host@test.local") -> dict[str, Any]:
    """A canonical incident body for ``/api/triage``."""
    return {
        "incident_id": "HASH-FAIL-001",
        "user": user,
        "source": "wazuh",
        "created_time": "2024-06-15T15:00:00+00:00",
        "events": list(events),
    }


def _triage(*events: dict[str, Any], user: str = "host@test.local") -> dict[str, Any]:
    """Run the engine pipeline on an incident made of *events*."""
    incident = NormalizedIncident(**_payload(*events, user=user))
    engine = TriageEngine(incident, get_user_profile(incident.user), FPRegistry.load())
    return engine.enrich().score().decide().to_output()


def _reason(output: dict[str, Any]) -> str:
    """The file-reputation reason text, or an empty string."""
    return next((r["detail"] for r in output["rationale"] if r["signal"] == "file_reputation"), "")


def _numbers(output: dict[str, Any]) -> tuple[int, int]:
    """``(risk_score, confidence)``."""
    return output["risk_score"], output["confidence"]


# --------------------------------------------------------------------------- #
# Lookup                                                                       #
# --------------------------------------------------------------------------- #


class TestLookup:
    @each_failure
    def test_failure_is_not_checked_and_not_cached(self, mode, cause, net, monkeypatch) -> None:
        aggregator = _fail(mode, net, monkeypatch)
        result = ti.check_file_hash(UNKNOWN)
        assert result.source == "virustotal-error"
        assert result.resolution is None
        assert f"VirusTotal {result.providers[0].detail}" == cause
        assert len(aggregator._cache) == 0

    @each_failure
    def test_next_lookup_gets_the_live_answer_and_caches_it(
        self, mode, cause, net, monkeypatch
    ) -> None:
        """Recovery: the failure leaves nothing behind that hides the real answer."""
        aggregator = _fail(mode, net, monkeypatch)
        ti.check_file_hash(UNKNOWN)
        net.raises, net.file_status, net.malicious = False, 200, 58
        aggregator._vt_quota.limit = 100
        _open_window()
        calls = len(net.vt_calls)
        live = ti.check_file_hash(UNKNOWN)
        assert (live.resolution, live.is_malicious) == ("live", True)
        assert ti.check_file_hash(UNKNOWN) == live  # served from the cache
        assert len(net.vt_calls) == calls + 1

    def test_skipped_call_costs_no_quota(self, net, monkeypatch) -> None:
        """Retries inside the 15 s spacing send nothing, so they must cost nothing."""
        aggregator = _fail("spacing", net, monkeypatch)
        for _ in range(3):
            ti.check_file_hash(UNKNOWN)
        assert net.vt_calls == []
        assert aggregator._vt_quota._count == 0

    @pytest.mark.parametrize("mode", ["429", "network"])
    def test_sent_call_that_fails_costs_one(self, mode, net, monkeypatch) -> None:
        """VirusTotal may count a call it refused, so ours stays charged."""
        aggregator = _fail(mode, net, monkeypatch)
        ti.check_file_hash(UNKNOWN)
        assert len(net.vt_calls) == 1
        assert aggregator._vt_quota._count == 1

    def test_unknown_hash_answers_and_caches_as_before(self, net, monkeypatch) -> None:
        """404 is a real answer ("never seen it"), not a failed lookup."""
        aggregator = _install(monkeypatch)
        net.file_status = 404
        result = ti.check_file_hash(UNKNOWN)
        assert (result.source, result.resolution) == ("synthetic-no-match", "synthetic")
        assert f"hash:{UNKNOWN}" in aggregator._cache
        ti.check_file_hash(UNKNOWN)
        assert len(net.vt_calls) == 1

    @each_failure
    def test_eicar_keeps_its_verdict_with_a_tag(self, mode, cause, net, monkeypatch) -> None:
        """EICAR is a published test file, so its verdict does not need VirusTotal."""
        aggregator = _fail(mode, net, monkeypatch)
        result = ti.check_file_hash(EICAR)
        assert result.is_malicious
        assert cause.replace("VirusTotal ", "VirusTotal not checked: ") in result.tags
        assert len(aggregator._cache) == 0

    @each_failure
    def test_other_sample_entry_is_not_checked(self, mode, cause, net, monkeypatch) -> None:
        """The invented "suspicious" sample is demo data, not a stand-in for VirusTotal."""
        _fail(mode, net, monkeypatch)
        assert ti.check_file_hash(SAMPLE_SUSPICIOUS).source == "virustotal-error"

    @pytest.mark.parametrize(
        "file_hash,source",
        [
            (UNKNOWN, "synthetic-no-match"),
            (EICAR, "synthetic-vt-file-feed"),
            (SAMPLE_SUSPICIOUS, "synthetic-vt-file-feed"),
        ],
    )
    def test_no_key_is_unchanged(self, file_hash, source, net) -> None:
        """Sample mode (the conftest's keyless aggregator) still answers from the table."""
        result = ti.check_file_hash(file_hash)
        assert (result.source, result.resolution) == (source, "synthetic")
        assert not any("not checked" in tag for tag in result.tags)
        assert net.vt_calls == []


class TestRefund:
    TODAY = datetime.now(timezone.utc).date()

    def test_refund_gives_the_call_back(self) -> None:
        quota = _DailyQuota(1)
        assert quota.try_acquire()
        quota.refund(quota._day)
        assert quota.try_acquire()

    def test_never_below_zero(self) -> None:
        quota = _DailyQuota(5)
        quota.try_acquire()
        quota.refund(quota._day)
        quota.refund(quota._day)
        assert quota._count == 0

    def test_refund_before_any_charge_does_nothing(self) -> None:
        quota = _DailyQuota(5)
        quota.refund(self.TODAY)
        assert quota._count == 0

    def test_day_change_leaves_the_new_day_alone(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Charged before 00:00 UTC, refunded after: the new day must not gain a call."""
        clock = {"now": datetime(2026, 3, 1, 23, 59, 59, tzinfo=timezone.utc)}

        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):  # noqa: ANN001, ANN206
                return clock["now"]

        monkeypatch.setattr(agg_mod, "datetime", Clock)
        quota = _DailyQuota(5)
        quota.try_acquire()
        charged_on = date(2026, 3, 1)
        clock["now"] += timedelta(seconds=2)
        quota.try_acquire()  # someone else's call, on the new day
        quota.refund(charged_on)
        assert quota._count == 1


# --------------------------------------------------------------------------- #
# Engine                                                                       #
# --------------------------------------------------------------------------- #


class TestTriage:
    @each_failure
    def test_reason_and_evidence_name_the_cause(self, mode, cause, net, monkeypatch) -> None:
        _fail(mode, net, monkeypatch)
        output = _triage(_event())
        assert _reason(output) == f"File hash not checked ({cause}), signal skipped"
        evidence = output["evidence"]["file_reputation"][UNKNOWN]
        assert evidence["not_checked"] == cause
        assert evidence["is_malicious"] is None and evidence["confidence"] is None

    @each_failure
    def test_adds_no_confidence_over_having_no_hash(self, mode, cause, net, monkeypatch) -> None:
        _fail(mode, net, monkeypatch)
        assert _numbers(_triage(_event())) == _numbers(_triage(_event(None))) == (33, 39)

    @each_failure
    def test_confirmed_malware_keeps_its_floor(self, mode, cause, net, monkeypatch) -> None:
        """No scan ran, so the reason must not say that one failed to corroborate."""
        _fail(mode, net, monkeypatch)
        output = _triage(_event(risk="confirmed"))
        assert _numbers(output) == (48, 35)
        assert f"15-point floor applied — file hash not checked ({cause})" in _reason(output)
        assert "corroborate" not in _reason(output)

    @each_failure
    def test_eicar_still_scores_and_says_so(self, mode, cause, net, monkeypatch) -> None:
        _fail(mode, net, monkeypatch)
        output = _triage(_event(EICAR))
        assert _numbers(output) == (73, 53)
        assert "VirusTotal not checked: " in _reason(output)

    def test_other_sample_entry_scores_nothing(self, net, monkeypatch) -> None:
        _fail("spacing", net, monkeypatch)
        assert _numbers(_triage(_event(SAMPLE_SUSPICIOUS))) == (33, 39)

    def test_one_clean_one_unchecked_mentions_both(self, net, monkeypatch) -> None:
        """The second new hash of an alert always lands inside the 15 s spacing."""
        _install(monkeypatch)
        output = _triage(_event(UNKNOWN), _event(OTHER, path="/tmp/second"))
        assert "hash reputation virustotal" in _reason(output)
        assert _reason(output).endswith(f"; 1 other file hash(es) not checked ({RATE})")
        assert "not_checked" not in output["evidence"]["file_reputation"][UNKNOWN]

    def test_confirmed_unchecked_file_is_not_also_counted_as_other(self, net, monkeypatch) -> None:
        _fail("spacing", net, monkeypatch)
        assert "other file hash" not in _reason(_triage(_event(risk="confirmed")))

    def test_embedded_verdict_elsewhere_covers_the_hash(self, net, monkeypatch) -> None:
        """The same hash with a scan in the alert has been checked: nothing to report or hold."""
        _fail("spacing", net, monkeypatch)
        output = _triage(_event(device=""), _event(positives=0, device=""))
        assert "not checked" not in _reason(output)
        assert output["actions"] == ["auto_close_incident", "update_baseline"]

    @pytest.mark.parametrize("positives,numbers", [(58, (73, 55)), (0, (33, 43))])
    def test_embedded_verdict_is_unaffected(self, positives, numbers, net, monkeypatch) -> None:
        aggregator = _fail("spacing", net, monkeypatch)
        output = _triage(_event(positives=positives))
        assert _numbers(output) == numbers
        assert "embedded verdict" in _reason(output)
        assert "not checked" not in json.dumps(output)
        assert aggregator._vt_quota._count == 0

    def test_failed_lookup_is_tried_once_and_keeps_its_reason(self, net, monkeypatch) -> None:
        """A second try would find the window shut and report the wrong cause."""
        _fail("network", net, monkeypatch)
        incident = NormalizedIncident(**_payload(_event()))
        engine = TriageEngine(incident, get_user_profile(incident.user), FPRegistry.load())
        engine.enrich_files()
        output = engine.enrich().score().decide().to_output()
        assert len(net.vt_calls) == 1
        assert REQUEST in _reason(output)


class TestLowRiskHold:
    @each_failure
    def test_low_risk_with_an_unchecked_file_is_held(self, mode, cause, net, monkeypatch) -> None:
        _fail(mode, net, monkeypatch)
        output = _triage(_event(device=""))
        assert output["verdict"] == "low_risk"
        assert _numbers(output) == (17, 24)
        assert output["recommended_action"] == (
            f"Do not auto-close: file hash not checked ({cause}). Re-run triage or review by hand"
        )
        assert output["actions"] == ["recheck_file_hash"]
        assert output["safety"]["human_review_required"] is True
        assert "consider auto-closing" not in json.dumps(output["report"])

    def test_quiet_alert_with_an_unchecked_file_is_not_called_benign(
        self, net, monkeypatch
    ) -> None:
        """Known device, normal hours: nothing fires, but the file is still unknown."""
        _fail("spacing", net, monkeypatch)
        output = _triage(_event(device="dev-001"), user="alice@contoso.com")
        assert output["risk_score"] == 0
        assert output["actions"] == ["recheck_file_hash"]
        report = json.dumps(output["report"])
        assert "benign" not in report
        assert "a file hash was not checked" in output["report"]["one_paragraph_summary"]

    def test_checked_low_risk_alert_still_auto_closes(self, net, monkeypatch) -> None:
        _install(monkeypatch)
        output = _triage(_event(device="dev-001"), user="alice@contoso.com")
        assert output["actions"] == ["auto_close_incident", "update_baseline"]
        assert output["safety"]["human_review_required"] is False
        assert "indicators were benign" in output["report"]["one_paragraph_summary"]


class TestLookupLimit:
    """Only an alert's first 5 hashes are considered for a lookup; the rest are not checked."""

    FIVE_CLEAN = [_event(f"{i:064x}", positives=0, device="dev-001") for i in range(5)]

    def _run(self, *events: dict[str, Any]) -> dict[str, Any]:
        return _triage(*self.FIVE_CLEAN, *events, user="alice@contoso.com")

    def test_sixth_file_past_the_limit_is_held(self, net, monkeypatch) -> None:
        """Five clean scans must not auto-close an alert whose sixth file is malicious."""
        _install(monkeypatch)
        net.per_hash[UNKNOWN] = 58
        clean = self._run()
        output = self._run(_event(device="dev-001"))
        assert net.vt_calls == []  # the limit still holds
        assert output["verdict"] == "low_risk"
        assert _numbers(output) == _numbers(clean)
        assert _reason(output).endswith(
            "; 1 other file hash(es) not checked (lookup limit reached)"
        )
        assert output["evidence"]["file_reputation"][UNKNOWN]["not_checked"] == (
            "lookup limit reached"
        )
        assert output["actions"] == ["recheck_file_hash"]
        assert output["safety"]["human_review_required"] is True
        # A re-run meets the same limit, so the advice must not be to re-run.
        assert output["recommended_action"] == (
            "Do not auto-close: file hash not checked (lookup limit reached). "
            "Look up the hash or review by hand"
        )

    @pytest.mark.parametrize("own_verdict", [True, False], ids=["same-event", "later-event"])
    def test_embedded_verdict_past_the_limit_counts_as_checked(
        self, own_verdict, net, monkeypatch
    ) -> None:
        _install(monkeypatch)
        scanned = _event(positives=0, device="dev-001")
        output = self._run(*([scanned] if own_verdict else [_event(device="dev-001"), scanned]))
        assert "not checked" not in _reason(output)
        assert output["actions"] == ["auto_close_incident", "update_baseline"]


# --------------------------------------------------------------------------- #
# Routes, queue and CLI                                                        #
# --------------------------------------------------------------------------- #


@pytest.fixture()
def http(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Flask test client with auth bypassed on an isolated database."""
    import adte.server as srv

    monkeypatch.setattr(srv, "DB_PATH", tmp_path / "hash_fail.db")
    init_db(tmp_path / "hash_fail.db")
    monkeypatch.setitem(srv.app.config, "TESTING", True)
    monkeypatch.setattr(srv.limiter, "enabled", False)
    with srv.app.test_client() as client:
        yield client


def _via_single(http: Any, payload: dict[str, Any], _mp: pytest.MonkeyPatch) -> dict[str, Any]:
    return http.post("/api/triage", json=payload).get_json()


def _via_batch(http: Any, payload: dict[str, Any], _mp: pytest.MonkeyPatch) -> dict[str, Any]:
    return http.post("/api/triage/batch", json={"alerts": [payload]}).get_json()["results"][0]


def _via_queue(http: Any, payload: dict[str, Any], mp: pytest.MonkeyPatch) -> dict[str, Any]:
    import adte.server as srv
    from adte.adapters.wazuh import WazuhAdapter

    mp.setattr(WazuhAdapter, "from_env", classmethod(lambda cls: _Source(payload)))
    mp.setattr(srv, "_queue_cache", {})
    return http.get("/api/queue").get_json()["rows"][0]


def _via_cli(_http: Any, payload: dict[str, Any], mp: pytest.MonkeyPatch) -> dict[str, Any]:
    from typer.testing import CliRunner

    import adte.cli as cli
    from adte.adapters.wazuh import WazuhAdapter

    mp.setattr(WazuhAdapter, "from_env", classmethod(lambda cls: _Source(payload)))
    result = CliRunner().invoke(cli.app, ["triage", "--source", "wazuh"])
    assert result.exit_code == 0, result.output
    parsed = json.loads(result.stdout)
    return parsed[0] if isinstance(parsed, list) else parsed


class _Source:
    """A SIEM adapter stand-in holding one incident."""

    def __init__(self, payload: dict[str, Any]) -> None:
        self._incident = NormalizedIncident(**payload)

    def fetch_incidents(self, **_kwargs: Any) -> list[NormalizedIncident]:
        return [self._incident]


class TestHashGoesFirst:
    """Files have only VirusTotal; IPs also have AbuseIPDB and OTX (Decision 3)."""

    @pytest.mark.parametrize(
        "run",
        [_via_single, _via_batch, _via_queue, _via_cli],
        ids=["single", "batch", "queue", "cli"],
    )
    def test_new_ip_does_not_take_the_files_slot(self, run, http, net, monkeypatch) -> None:
        aggregator = _install(monkeypatch, abuseipdb_key="test-key")
        net.per_hash[UNKNOWN] = 58
        output = run(http, _payload(_event(ip=NEW_PUBLIC_IP)), monkeypatch)
        assert (output["risk_score"], output["verdict"]) == (73, "high_risk")
        assert [url.rsplit("/", 2)[1] for url in net.vt_calls] == ["files"]
        # The IP was still answered, by the two providers that have it.
        assert aggregator._cache.get(NEW_PUBLIC_IP).source == "abuseipdb,otx"


class TestApi:
    @each_failure
    def test_hash_route_gives_null_not_false(self, mode, cause, http, net, monkeypatch) -> None:
        _fail(mode, net, monkeypatch)
        body = http.get(f"/api/intel/hash?hash={UNKNOWN}").get_json()
        assert body["is_malicious"] is None and body["confidence"] is None
        assert body["resolution"] is None
        assert f"VirusTotal {body['providers'][0]['detail']}" == cause

    @pytest.mark.parametrize("file_hash", [UNKNOWN, EICAR])
    @pytest.mark.parametrize("mode", ["spacing", "404"])
    def test_internal_tags_never_leave_the_lookup(
        self, mode, file_hash, http, net, monkeypatch
    ) -> None:
        """``not-sent`` and ``not-found`` are for the aggregator's own decisions only."""
        _fail(mode, net, monkeypatch)
        if mode == "404":
            net.file_status = 404
        shown = http.get(f"/api/intel/hash?hash={file_hash}").get_data(as_text=True)
        shown += http.post("/api/triage", json=_payload(_event(file_hash))).get_data(as_text=True)
        assert not [tag for tag in INTERNAL_TAGS if tag in shown]
