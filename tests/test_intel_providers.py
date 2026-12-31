"""Per-provider answers on threat-intel results (Threat Intel view, step 2: tests first).

The merged IP answer used to hide which of AbuseIPDB / VirusTotal / OTX said
what: a rate-limited VirusTotal, an HTTP 500 and a timeout were all the same
``"<name>-error"`` source, and a CLEAN that came from the built-in sample feed
looked like a live answer.  The change under test adds, ADDITIVELY:

* ``ProviderAnswer`` rows (``providers``) plus ``resolution`` on both result
  models, and ``failure`` ("rate_limited" | "error") on a client's neutral
  ``-error`` result;
* the three clients record WHY they failed;
* the aggregator builds one row per provider next to the existing math and
  never feeds the rows back into it.

Two kinds of test live here.  New-behaviour tests fail before the change.  The
``TestMergedAnswerParity`` and ``TestEvidenceDoesNotLeak`` classes are
characterization tests: they pin today's scoring-relevant output, pass before
the change by design, and must still pass after it (scoring must not move).
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests
import responses as resp
from pydantic import ValidationError

import adte.intel.threat_intel as ti
from adte.engine import TriageEngine
from adte.intel._mock import _mock_hash_lookup, _mock_lookup
from adte.intel.abuseipdb import _BASE_URL as ABUSE_URL
from adte.intel.abuseipdb import AbuseIPDBClient
from adte.intel.aggregator import ThreatIntelAggregator, _DailyQuota, _TTLCache
from adte.intel.otx import _BASE_URL as OTX_URL
from adte.intel.otx import OTXClient
from adte.intel.sigma_fp_registry import FPRegistry
from adte.intel.virustotal import _BASE_URL as VT_IP_URL
from adte.intel.virustotal import _FILES_BASE_URL as VT_FILE_URL
from adte.intel.virustotal import VirusTotalClient
from adte.models import FileReputationResult, ThreatIntelResult
from adte.store.user_history import get_user_profile

IP = "185.220.101.45"  # public, not reserved; inside the mock's Tor-exit range
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"
UNKNOWN_SHA256 = "0" * 64
ROW_KEYS = {"provider", "status", "is_malicious", "confidence", "tags", "detail"}
BUDGET = "daily budget used up"


# --------------------------------------------------------------------------- #
# helpers                                                                      #
# --------------------------------------------------------------------------- #


def _ip_result(
    source: str,
    confidence: float,
    *,
    malicious: bool | None = None,
    tags: tuple[str, ...] = (),
    failure: str | None = None,
) -> ThreatIntelResult:
    """Build what a client returns: an answer, or a neutral ``-error`` result."""
    extra: dict[str, Any] = {"failure": failure} if failure else {}
    return ThreatIntelResult(
        ip=IP,
        is_malicious=confidence >= 0.5 if malicious is None else malicious,
        confidence=confidence,
        source=source,
        tags=list(tags),
        queried_at=datetime.now(timezone.utc),
        **extra,
    )


def _failed(source: str, failure: str | None) -> ThreatIntelResult:
    """A client's neutral failure result."""
    return _ip_result(f"{source}-error", 0.0, malicious=False, failure=failure)


def _hash_result(
    source: str, confidence: float, failure: str | None = None
) -> FileReputationResult:
    """What ``VirusTotalClient.check_hash`` returns."""
    extra: dict[str, Any] = {"failure": failure} if failure else {}
    return FileReputationResult(
        file_hash=UNKNOWN_SHA256,
        hash_type="sha256",
        is_malicious=confidence >= 0.5,
        confidence=confidence,
        positives=None if source.endswith("-error") else 7,
        total=None if source.endswith("-error") else 70,
        source=source,
        tags=[],
        permalink="",
        queried_at=datetime.now(timezone.utc),
        **extra,
    )


def _client(cls: type, result: Any) -> MagicMock:
    """A stub that passes ``isinstance(stub, cls)`` and answers ``check``."""
    stub = MagicMock(spec=cls)
    stub.check.return_value = result
    return stub


def _live(clients: list[Any], quotas: list[_DailyQuota] | None = None) -> ThreatIntelAggregator:
    """Hand-built live-mode aggregator (the pattern the existing tests use)."""
    agg = ThreatIntelAggregator.__new__(ThreatIntelAggregator)
    agg._use_mock = False
    agg._clients = clients
    agg._quotas = quotas if quotas is not None else [_DailyQuota(10_000) for _ in clients]
    agg._cache = _TTLCache()
    return agg


def _rows(result: Any) -> dict[str, Any]:
    """Provider rows keyed by provider name."""
    return {row.provider: row for row in result.providers}


def _hash_agg(vt: Any = None, quota: _DailyQuota | None = None) -> ThreatIntelAggregator:
    """Hand-built live-mode aggregator for file-hash lookups."""
    agg = ThreatIntelAggregator.__new__(ThreatIntelAggregator)
    agg._use_mock = False
    agg._clients = []
    agg._quotas = []
    agg._cache = _TTLCache()
    agg._vt_client = vt
    agg._vt_quota = quota
    return agg


@pytest.fixture(autouse=True)
def _reset_vt_window():
    """VirusTotal's rate-limit window is class state shared across tests."""
    VirusTotalClient._last_call_time = 0.0
    yield
    VirusTotalClient._last_call_time = 0.0


# --------------------------------------------------------------------------- #
# models                                                                       #
# --------------------------------------------------------------------------- #


class TestModels:
    """The new fields are additive: old construction stays valid, new values are checked."""

    def test_old_construction_gets_empty_defaults(self) -> None:
        """A result built the old way has no rows, no resolution, no failure."""
        ip_r = ThreatIntelResult(ip=IP, is_malicious=False, confidence=0.0, source="x")
        file_r = _hash_result("virustotal", 0.0)
        for r in (ip_r, file_r):
            assert r.providers == []
            assert r.resolution is None
            assert r.failure is None

    def test_provider_answer_validates_status(self) -> None:
        """``ProviderAnswer`` accepts the four statuses and rejects anything else."""
        from adte.models import ProviderAnswer

        row = ProviderAnswer(provider="otx", status="answered", is_malicious=False, confidence=0.1)
        assert row.tags == []
        assert row.detail == ""
        for status in ("answered", "error", "rate_limited", "not_configured"):
            assert ProviderAnswer(provider="otx", status=status).status == status
        with pytest.raises(ValidationError):
            ProviderAnswer(provider="otx", status="clean")

    @pytest.mark.parametrize("model", [ThreatIntelResult, FileReputationResult])
    def test_resolution_and_failure_are_closed_sets(self, model: type) -> None:
        """A typo in ``resolution`` or ``failure`` fails loudly instead of rendering wrong."""
        base: dict[str, Any] = (
            {"ip": IP}
            if model is ThreatIntelResult
            else {"file_hash": UNKNOWN_SHA256, "hash_type": "sha256"}
        )
        base.update(is_malicious=False, confidence=0.0, source="x")
        for good in ("live", "synthetic", "private", "documentation", "shared_address"):
            assert model(**base, resolution=good).resolution == good
        for good in ("rate_limited", "error"):
            assert model(**base, failure=good).failure == good
        with pytest.raises(ValidationError):
            model(**base, resolution="mock")
        with pytest.raises(ValidationError):
            model(**base, failure="timeout")


# --------------------------------------------------------------------------- #
# clients record why they failed                                               #
# --------------------------------------------------------------------------- #

_IP_CLIENTS = [
    pytest.param(lambda: AbuseIPDBClient("k"), ABUSE_URL, "abuseipdb", id="abuseipdb"),
    pytest.param(
        lambda: VirusTotalClient("k", rate_limit_sleep=0.0),
        f"{VT_IP_URL}/{IP}",
        "virustotal",
        id="virustotal",
    ),
    pytest.param(lambda: OTXClient("k"), f"{OTX_URL}/{IP}/general", "otx", id="otx"),
]
_OK_BODY = {
    "abuseipdb": {"data": {"abuseConfidenceScore": 10}},
    "virustotal": {
        "data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 9}}}
    },
    "otx": {"pulse_info": {"count": 0, "pulses": []}},
}


class TestClientFailureKinds:
    """429 and VirusTotal's window are ``rate_limited``; every other failure is ``error``."""

    @pytest.mark.parametrize("make,url,name", _IP_CLIENTS)
    @resp.activate
    def test_http_429_is_rate_limited(self, make, url, name) -> None:
        """An HTTP 429 from any provider is reported as rate limited."""
        resp.add(resp.GET, url, status=429)
        result = make().check(IP)
        assert result.source == f"{name}-error"
        assert result.failure == "rate_limited"

    @pytest.mark.parametrize("make,url,name", _IP_CLIENTS)
    @resp.activate
    def test_http_500_is_error(self, make, url, name) -> None:
        """A server error is an error, not a rate limit."""
        resp.add(resp.GET, url, status=500)
        result = make().check(IP)
        assert result.source == f"{name}-error"
        assert result.failure == "error"

    @pytest.mark.parametrize("make,url,name", _IP_CLIENTS)
    @resp.activate
    def test_network_failure_is_error(self, make, url, name) -> None:
        """A connection failure or timeout is an error."""
        resp.add(resp.GET, url, body=requests.ConnectionError("down"))
        assert make().check(IP).failure == "error"

    @pytest.mark.parametrize("make,url,name", _IP_CLIENTS)
    @resp.activate
    def test_success_has_no_failure(self, make, url, name) -> None:
        """An answered lookup carries no failure kind."""
        resp.add(resp.GET, url, json=_OK_BODY[name], status=200)
        result = make().check(IP)
        assert result.source == name
        assert result.failure is None

    @resp.activate
    def test_virustotal_closed_window_is_rate_limited_without_http(self) -> None:
        """Inside VT's 15 s spacing the client abstains and says so."""
        VirusTotalClient._last_call_time = time.time()
        result = VirusTotalClient("k").check(IP)
        assert result.source == "virustotal-error"
        assert result.failure == "rate_limited"
        assert len(resp.calls) == 0

    @pytest.mark.parametrize("cls", [AbuseIPDBClient, VirusTotalClient])
    def test_missing_key_is_error(self, cls) -> None:
        """A client with no key cannot answer; that is an error, not a rate limit."""
        result = cls(None).check(IP)
        assert result.source.endswith("-error")
        assert result.failure == "error"


class TestHashClientFailureKinds:
    """The same split for ``VirusTotalClient.check_hash``."""

    URL = f"{VT_FILE_URL}/{UNKNOWN_SHA256}"

    def _client(self) -> VirusTotalClient:
        return VirusTotalClient("k", rate_limit_sleep=0.0)

    @resp.activate
    def test_http_429_is_rate_limited(self) -> None:
        resp.add(resp.GET, self.URL, status=429)
        result = self._client().check_hash(UNKNOWN_SHA256, "sha256")
        assert result.source == "virustotal-error"
        assert result.failure == "rate_limited"

    @resp.activate
    def test_http_500_is_error(self) -> None:
        resp.add(resp.GET, self.URL, status=500)
        assert self._client().check_hash(UNKNOWN_SHA256, "sha256").failure == "error"

    @resp.activate
    def test_unparseable_body_is_error(self) -> None:
        resp.add(resp.GET, self.URL, body="<html>not json</html>", status=200)
        result = self._client().check_hash(UNKNOWN_SHA256, "sha256")
        assert result.source == "virustotal-error"
        assert result.failure == "error"

    @resp.activate
    def test_closed_window_is_rate_limited_without_http(self) -> None:
        VirusTotalClient._last_call_time = time.time()
        result = VirusTotalClient("k").check_hash(UNKNOWN_SHA256, "sha256")
        assert result.failure == "rate_limited"
        assert len(resp.calls) == 0

    def test_missing_key_is_error(self) -> None:
        assert VirusTotalClient(None).check_hash(UNKNOWN_SHA256, "sha256").failure == "error"

    @resp.activate
    def test_success_has_no_failure(self) -> None:
        body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 3, "harmless": 7}}}}
        resp.add(resp.GET, self.URL, json=body, status=200)
        result = self._client().check_hash(UNKNOWN_SHA256, "sha256")
        assert result.source == "virustotal"
        assert result.failure is None

    @resp.activate
    def test_non_text_threat_label_is_dropped_not_a_validation_error(self) -> None:
        """A numeric label once raised pydantic's ValueError subclass, which the route read as a bad hash."""
        attrs = {
            "last_analysis_stats": {"malicious": 3, "harmless": 7},
            "popular_threat_classification": {"suggested_threat_label": 123},
        }
        resp.add(resp.GET, self.URL, json={"data": {"attributes": attrs}}, status=200)
        result = self._client().check_hash(UNKNOWN_SHA256, "sha256")
        assert result.source == "virustotal"
        assert result.tags == []
        assert result.positives == 3

    @pytest.mark.parametrize(
        "stats",
        [
            {"malicious": 1.5, "harmless": 7},
            {"malicious": 1, "harmless": 2.5},
            {"malicious": -1, "harmless": 5},
            {"malicious": 5, "harmless": -3},
        ],
        ids=[
            "fractional-malicious",
            "fractional-harmless",
            "negative-malicious",
            "negative-harmless",
        ],
    )
    @resp.activate
    def test_counts_the_result_model_rejects_are_an_error_not_a_raise(
        self, stats: dict[str, float]
    ) -> None:
        """A rejected count raised pydantic's ValueError subclass, which the route read as a bad hash."""
        body = {"data": {"attributes": {"last_analysis_stats": stats}}}
        resp.add(resp.GET, self.URL, json=body, status=200)
        result = self._client().check_hash(UNKNOWN_SHA256, "sha256")
        assert result.source == "virustotal-error"
        assert result.failure == "error"


# --------------------------------------------------------------------------- #
# aggregator: one row per provider                                           #
# --------------------------------------------------------------------------- #


class TestRows:
    """``check()`` returns one row per provider, in a fixed order, built from the answers."""

    def test_all_three_answer(self) -> None:
        """Three answers give three ``answered`` rows carrying each provider's own verdict."""
        agg = _live(
            [
                _client(AbuseIPDBClient, _ip_result("abuseipdb", 0.9, tags=("tor-exit",))),
                _client(VirusTotalClient, _ip_result("virustotal", 0.0)),
                _client(OTXClient, _ip_result("otx", 0.3, tags=("scanner",))),
            ]
        )
        result = agg.check(IP)
        assert result.resolution == "live"
        assert [r.provider for r in result.providers] == ["abuseipdb", "virustotal", "otx"]
        assert all(set(r.model_dump()) == ROW_KEYS for r in result.providers)
        rows = _rows(result)
        assert all(r.status == "answered" for r in rows.values())
        assert (rows["abuseipdb"].is_malicious, rows["abuseipdb"].confidence) == (True, 0.9)
        assert rows["abuseipdb"].tags == ["tor-exit"]
        assert (rows["virustotal"].is_malicious, rows["virustotal"].confidence) == (False, 0.0)
        assert (rows["otx"].is_malicious, rows["otx"].confidence) == (False, 0.3)

    def test_row_order_is_fixed_whatever_the_client_order(self) -> None:
        """AbuseIPDB, VirusTotal, OTX, even if the clients were listed otherwise."""
        agg = _live(
            [
                _client(OTXClient, _ip_result("otx", 0.1)),
                _client(VirusTotalClient, _ip_result("virustotal", 0.1)),
                _client(AbuseIPDBClient, _ip_result("abuseipdb", 0.1)),
            ]
        )
        assert [r.provider for r in agg.check(IP).providers] == ["abuseipdb", "virustotal", "otx"]

    def test_one_error_has_no_verdict(self) -> None:
        """A failed provider is ``error`` with no verdict and no confidence: no opinion, not clean."""
        agg = _live(
            [
                _client(AbuseIPDBClient, _ip_result("abuseipdb", 0.8)),
                _client(VirusTotalClient, _ip_result("virustotal", 0.2)),
                _client(OTXClient, _failed("otx", "error")),
            ]
        )
        result = agg.check(IP)
        assert result.resolution == "live"
        row = _rows(result)["otx"]
        assert row.status == "error"
        assert row.is_malicious is None
        assert row.confidence is None
        assert row.detail  # a short human reason, never empty

    def test_failure_kind_becomes_status(self) -> None:
        """``rate_limited`` from a client shows as ``rate_limited``; no kind shows as ``error``."""
        agg = _live(
            [
                _client(AbuseIPDBClient, _failed("abuseipdb", None)),
                _client(VirusTotalClient, _failed("virustotal", "rate_limited")),
                _client(OTXClient, _ip_result("otx", 0.1)),
            ]
        )
        rows = _rows(agg.check(IP))
        assert rows["abuseipdb"].status == "error"
        assert rows["virustotal"].status == "rate_limited"
        assert rows["virustotal"].is_malicious is None
        assert rows["virustotal"].detail
        assert rows["otx"].status == "answered"

    def test_unconfigured_providers_are_listed(self) -> None:
        """Only OTX configured: the other two still appear, as ``not_configured``."""
        agg = _live([_client(OTXClient, _ip_result("otx", 0.1))])
        rows = _rows(agg.check(IP))
        assert [r.provider for r in agg.check(IP).providers] == ["abuseipdb", "virustotal", "otx"]
        assert rows["abuseipdb"].status == rows["virustotal"].status == "not_configured"
        assert rows["abuseipdb"].is_malicious is None
        assert rows["abuseipdb"].confidence is None
        assert rows["otx"].status == "answered"

    def test_spent_daily_budget_skips_the_call_and_says_so(self) -> None:
        """A provider over its daily quota is not called; its row says the budget is used up."""
        abuse = _client(AbuseIPDBClient, _ip_result("abuseipdb", 0.9))
        agg = _live(
            [
                abuse,
                _client(VirusTotalClient, _ip_result("virustotal", 0.1)),
                _client(OTXClient, _ip_result("otx", 0.1)),
            ],
            [_DailyQuota(0), _DailyQuota(10_000), _DailyQuota(10_000)],
        )
        result = agg.check(IP)
        abuse.check.assert_not_called()
        row = _rows(result)["abuseipdb"]
        assert (row.status, row.detail, row.is_malicious) == ("rate_limited", BUDGET, None)
        assert result.resolution == "live"  # two providers still answered

    def test_unrecognised_client_is_named_from_its_source(self) -> None:
        """A client of an unknown class is named from its source, ``-error`` suffix stripped."""
        ok = MagicMock()
        ok.check.return_value = _ip_result("acme", 0.2)
        bad = MagicMock()
        bad.check.return_value = _failed("acme2", "error")
        nameless = MagicMock()
        nameless.check.return_value = _ip_result("", 0.2)
        result = _live([ok, bad, nameless]).check(IP)
        names = {r.provider for r in result.providers}
        assert {"acme", "acme2", "unknown"} <= names

    def test_rows_are_cached_with_the_result(self) -> None:
        """A cache hit returns the same rows, so a repeat lookup does not lose them."""
        agg = _live([_client(OTXClient, _ip_result("otx", 0.1))])
        first = agg.check(IP)
        assert agg.check(IP).providers == first.providers != []


class TestResolution:
    """``resolution`` says where the answer came from, on every exit of ``check()``."""

    def test_keyless_mock_mode_is_synthetic_with_three_not_configured_rows(self) -> None:
        result = ThreatIntelAggregator().check(IP)
        assert result.resolution == "synthetic"
        assert [(r.provider, r.status) for r in result.providers] == [
            ("abuseipdb", "not_configured"),
            ("virustotal", "not_configured"),
            ("otx", "not_configured"),
        ]
        assert result.source == _mock_lookup(IP).source

    @pytest.mark.parametrize("mode", ["keyless", "live"])
    def test_documentation_address(self, mode: str) -> None:
        """TEST-NET addresses are answered by the sample in every mode, with no rows."""
        agg = (
            ThreatIntelAggregator()
            if mode == "keyless"
            else _live([_client(OTXClient, _ip_result("otx", 0.1))])
        )
        result = agg.check("198.51.100.23")
        assert result.resolution == "documentation"
        assert result.providers == []

    @pytest.mark.parametrize("mode", ["keyless", "live"])
    def test_private_address(self, mode: str) -> None:
        agg = (
            ThreatIntelAggregator()
            if mode == "keyless"
            else _live([_client(OTXClient, _ip_result("otx", 0.1))])
        )
        result = agg.check("10.1.2.3")
        assert result.resolution == "private"
        assert result.providers == []

    def test_shared_address_space_in_live_mode(self) -> None:
        otx = _client(OTXClient, _ip_result("otx", 0.1))
        result = _live([otx]).check("100.100.20.30")
        otx.check.assert_not_called()
        assert result.resolution == "shared_address"
        assert result.providers == []

    def test_all_providers_failed_falls_back_to_synthetic_with_the_real_reasons(self) -> None:
        """Every live provider failed: the sample answers, and the rows say why each failed."""
        agg = _live(
            [
                _client(AbuseIPDBClient, _failed("abuseipdb", "error")),
                _client(VirusTotalClient, _failed("virustotal", "rate_limited")),
                _client(OTXClient, _failed("otx", "error")),
            ]
        )
        result = agg.check(IP)
        sample = _mock_lookup(IP)
        assert result.resolution == "synthetic"
        assert (result.source, result.is_malicious, result.confidence) == (
            sample.source,
            sample.is_malicious,
            sample.confidence,
        )
        assert [(r.provider, r.status) for r in result.providers] == [
            ("abuseipdb", "error"),
            ("virustotal", "rate_limited"),
            ("otx", "error"),
        ]

    def test_every_daily_budget_spent_falls_back_to_synthetic(self) -> None:
        agg = _live(
            [
                _client(AbuseIPDBClient, _ip_result("abuseipdb", 0.9)),
                _client(OTXClient, _ip_result("otx", 0.9)),
            ],
            [_DailyQuota(0), _DailyQuota(0)],
        )
        result = agg.check(IP)
        assert result.resolution == "synthetic"
        assert result.source == _mock_lookup(IP).source
        rows = _rows(result)
        assert rows["abuseipdb"].status == rows["otx"].status == "rate_limited"
        assert rows["abuseipdb"].detail == rows["otx"].detail == BUDGET
        assert rows["virustotal"].status == "not_configured"


class TestRealClientsThroughTheAggregator:
    """The real clients and the real aggregator together, with only HTTP stubbed."""

    @resp.activate
    def test_answer_rate_limit_and_unconfigured_in_one_lookup(self) -> None:
        """AbuseIPDB answers, OTX gets a 429, no VirusTotal key: three different rows."""
        resp.add(resp.GET, ABUSE_URL, json={"data": {"abuseConfidenceScore": 90}}, status=200)
        resp.add(resp.GET, f"{OTX_URL}/{IP}/general", status=429)
        result = ThreatIntelAggregator(abuseipdb_key="k").check(IP)
        rows = _rows(result)
        assert (
            rows["abuseipdb"].status,
            rows["abuseipdb"].is_malicious,
            rows["abuseipdb"].confidence,
        ) == (
            "answered",
            True,
            0.9,
        )
        assert rows["virustotal"].status == "not_configured"
        assert rows["otx"].status == "rate_limited"
        assert result.resolution == "live"
        assert (result.is_malicious, result.confidence, result.source) == (True, 0.9, "abuseipdb")

    @resp.activate
    def test_virustotal_window_shows_as_rate_limited(self) -> None:
        """A VT window closed by an earlier call shows as ``rate_limited`` on the next IP lookup."""
        resp.add(resp.GET, ABUSE_URL, json={"data": {"abuseConfidenceScore": 5}}, status=200)
        resp.add(resp.GET, f"{OTX_URL}/{IP}/general", json=_OK_BODY["otx"], status=200)
        agg = ThreatIntelAggregator(abuseipdb_key="k", vt_key="k")
        VirusTotalClient._last_call_time = time.time()
        rows = _rows(agg.check(IP))
        assert rows["virustotal"].status == "rate_limited"
        assert rows["abuseipdb"].status == rows["otx"].status == "answered"

    @resp.activate
    def test_everything_failing_is_synthetic_with_error_rows(self) -> None:
        resp.add(resp.GET, ABUSE_URL, status=500)
        resp.add(resp.GET, f"{OTX_URL}/{IP}/general", body=requests.ConnectionError("down"))
        result = ThreatIntelAggregator(abuseipdb_key="k").check(IP)
        assert result.resolution == "synthetic"
        rows = _rows(result)
        assert rows["abuseipdb"].status == rows["otx"].status == "error"
        assert rows["virustotal"].status == "not_configured"


class TestHashRows:
    """``check_hash`` reports its single VirusTotal row and where the answer came from."""

    def _check(self, agg: ThreatIntelAggregator, h: str = UNKNOWN_SHA256) -> FileReputationResult:
        return agg.check_hash(h, "sha256")

    def test_keyless_is_synthetic_with_not_configured_row(self) -> None:
        result = self._check(ThreatIntelAggregator())
        assert result.resolution == "synthetic"
        assert [(r.provider, r.status) for r in result.providers] == [
            ("virustotal", "not_configured")
        ]

    def test_virustotal_missing_from_a_live_aggregator(self) -> None:
        """Other keys set but none for VirusTotal: the sample answers and the row says why."""
        result = self._check(_hash_agg(vt=None, quota=None))
        assert result.resolution == "synthetic"
        assert _rows(result)["virustotal"].status == "not_configured"

    def test_spent_daily_budget(self) -> None:
        vt = MagicMock(spec=VirusTotalClient)
        result = self._check(_hash_agg(vt, _DailyQuota(0)))
        vt.check_hash.assert_not_called()
        row = _rows(result)["virustotal"]
        assert (row.status, row.detail, row.is_malicious) == ("rate_limited", BUDGET, None)
        # Re-pinned from "synthetic" (Waiver #5): nobody answered, so no sample either.
        assert result.resolution is None

    def test_live_answer(self) -> None:
        vt = MagicMock(spec=VirusTotalClient)
        vt.check_hash.return_value = _hash_result("virustotal", 0.1)
        result = self._check(_hash_agg(vt, _DailyQuota(100)))
        assert result.resolution == "live"
        assert result.source == "virustotal"
        row = _rows(result)["virustotal"]
        assert (row.status, row.is_malicious, row.confidence) == ("answered", False, 0.1)
        assert set(row.model_dump()) == ROW_KEYS

    @pytest.mark.parametrize(
        "failure,status", [("rate_limited", "rate_limited"), ("error", "error"), (None, "error")]
    )
    def test_failed_lookup_is_synthetic_and_carries_the_reason(self, failure, status) -> None:
        """A failed VT call falls back to the sample, but the row keeps the real reason, with no verdict."""
        vt = MagicMock(spec=VirusTotalClient)
        vt.check_hash.return_value = _hash_result("virustotal-error", 0.0, failure)
        result = self._check(_hash_agg(vt, _DailyQuota(100)), EICAR_MD5)
        row = _rows(result)["virustotal"]
        assert result.resolution == "synthetic"
        assert (row.status, row.is_malicious, row.confidence) == (status, None, None)
        assert row.detail
        sample = _mock_hash_lookup(EICAR_MD5, "sha256")  # scoring inputs unchanged
        assert (result.source, result.confidence) == (sample.source, sample.confidence)


# --------------------------------------------------------------------------- #
# characterization: scoring must not move                                      #
# --------------------------------------------------------------------------- #


def _original_merge(good: list[ThreatIntelResult]) -> tuple[bool, float, str, list[str]]:
    """The merge formula as it was before this change, restated independently."""
    avg = sum(r.confidence for r in good) / len(good)
    tags: list[str] = []
    for r in good:
        tags.extend(t for t in r.tags if t not in tags)
    return (
        any(r.is_malicious for r in good) or avg >= 0.5,
        avg,
        ",".join(r.source for r in good),
        tags,
    )


_PARITY_CASES = {
    "all clean": [("abuseipdb", 0.0, None), ("virustotal", 0.0, None), ("otx", 0.1, None)],
    "one flags, low average": [
        ("abuseipdb", 0.9, None),
        ("virustotal", 0.0, None),
        ("otx", 0.0, None),
    ],
    "average crosses 0.5 with nobody flagging": [("abuseipdb", 0.6, False), ("otx", 0.6, False)],
    "error excluded from the average": [
        ("abuseipdb", 0.8, None),
        ("virustotal", None, "error"),
        ("otx", 0.2, None),
    ],
    "rate limit excluded from the average": [
        ("abuseipdb", 0.8, None),
        ("virustotal", None, "rate_limited"),
        ("otx", 0.4, None),
    ],
    "overlapping tags merge in order": [("abuseipdb", 0.7, None), ("otx", 0.7, None)],
    "a single answering provider": [("virustotal", None, "error"), ("otx", 0.05, None)],
}
_CLASSES = {"abuseipdb": AbuseIPDBClient, "virustotal": VirusTotalClient, "otx": OTXClient}


class TestMergedAnswerParity:
    """The merged verdict, confidence, source and tags equal the pre-change formula.

    Passes before the change; must still pass after it.  The rows are derived
    next to this math and never feed back into it.
    """

    @pytest.mark.parametrize("case", list(_PARITY_CASES))
    def test_merge_equals_original_formula(self, case: str) -> None:
        clients, good = [], []
        for name, conf, mode in _PARITY_CASES[case]:
            if mode in ("error", "rate_limited"):
                res = _failed(name, "rate_limited" if mode == "rate_limited" else "error")
            else:
                tags = (
                    ("shared", f"{name}-only") if case == "overlapping tags merge in order" else ()
                )
                res = _ip_result(name, conf, malicious=mode, tags=tags)
                good.append(res)
            clients.append(_client(_CLASSES[name], res))
        result = _live(clients).check(IP)
        is_mal, avg, source, tags = _original_merge(good)
        assert result.is_malicious is is_mal
        assert result.confidence == pytest.approx(avg)
        assert result.source == source
        assert result.tags == tags

    def test_fallback_scoring_inputs_are_the_sample(self) -> None:
        """When every provider fails the scoring inputs are exactly the sample's, as before."""
        agg = _live([_client(OTXClient, _failed("otx", "error"))])
        result = agg.check(IP)
        sample = _mock_lookup(IP)
        assert (result.is_malicious, result.confidence, result.source, result.tags) == (
            sample.is_malicious,
            sample.confidence,
            sample.source,
            sample.tags,
        )


def _all_keys(node: Any) -> set[str]:
    """Every dict key anywhere in a JSON-shaped value."""
    if isinstance(node, dict):
        return set(node) | {k for v in node.values() for k in _all_keys(v)}
    if isinstance(node, list):
        return {k for v in node for k in _all_keys(v)}
    return set()


class TestEvidenceDoesNotLeak:
    """Provider rows stay out of the triage output: evidence keeps exactly four keys per IP.

    The ``keyless`` case passes before the change and must still pass after
    it.  The ``live-stub`` case also asserts that rows exist (so a leak would
    have something to leak); that part cannot hold until the rows do, so it
    fails before the change.  Engine output is change-controlled and
    golden-pinned, so the rows must not reach it.
    """

    @pytest.mark.parametrize("mode", ["keyless", "live-stub"])
    def test_evidence_entries_and_output_carry_no_provider_fields(
        self, mode: str, incident_true_positive, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if mode == "live-stub":
            stub = _client(OTXClient, _ip_result("otx", 0.2))
            stub.check.side_effect = lambda ip: _ip_result("otx", 0.2)
            monkeypatch.setattr(ti, "_aggregator", _live([stub]))
        engine = TriageEngine(
            incident_true_positive,
            get_user_profile(incident_true_positive.user),
            FPRegistry.load(),
        )
        output = engine.enrich().score().decide().to_output()

        entries = output["evidence"]["threat_intel"]
        assert entries, "the example must carry at least one looked-up IP"
        for entry in entries.values():
            assert set(entry) == {"is_malicious", "confidence", "source", "tags"}
        # the lookups did produce rows, so a leak would have something to leak
        if mode == "live-stub":
            assert any(r.providers for r in engine._threat_intel_results.values())
        leaked = {"providers", "resolution", "failure"} & _all_keys(json.loads(json.dumps(output)))
        assert not leaked
