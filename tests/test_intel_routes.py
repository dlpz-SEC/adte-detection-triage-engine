"""Threat Intel routes: per-provider rows on ``/api/intel`` and the new ``/api/intel/hash``.

Step 2 (tests first) of the Threat Intel plan.  ``/api/intel`` had no route
tests, so the first group pins its existing keys (passes today, must still
pass) and the rest asserts the additions.  ``GET /api/intel/hash`` is new:
validation, no echo of input, RBAC, a 4/minute limit that counts failed
authentication, and what the response says when VirusTotal is rate limited.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from unittest.mock import MagicMock

import pytest

import adte.intel.threat_intel as ti
from adte.intel.aggregator import ThreatIntelAggregator, _DailyQuota, _TTLCache
from adte.intel.virustotal import VirusTotalClient
from adte.models import FileReputationResult
from adte.store.audit_log import init_db

PUBLIC_IP = "185.220.101.45"
EICAR = {
    "md5": "44d88612fea8a8f36de82e1278abb02f",
    "sha1": "3395856ce81f2b7382dee72602f798b642f14140",
    "sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
}
UNKNOWN = "ab" * 32  # valid sha256 shape, in no table
OLD_IP_KEYS = {"ip", "is_malicious", "confidence", "source", "tags", "queried_at"}
HASH_KEYS = {
    "hash", "hash_type", "is_malicious", "confidence", "positives", "total", "source",
    "tags", "permalink", "queried_at", "providers", "resolution",
}  # fmt: skip
ROW_KEYS = {"provider", "status", "is_malicious", "confidence", "tags", "detail"}
_KEY_ENVS = (
    "ADTE_API_KEY_ADMIN",
    "ADTE_API_KEY_SENIOR",
    "ADTE_API_KEY_ANALYST",
    "ADTE_API_KEY_READONLY",
    "ADTE_API_KEY_RECRUITER",
)
_ANALYST = {"X-ADTE-Key": "analyst-test-key"}
_READONLY = {"X-ADTE-Key": "readonly-test-key"}
_BAD = {"X-ADTE-Key": "not-a-real-key"}


@pytest.fixture()
def http(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Flask test client with auth bypassed (TESTING) on an isolated audit DB."""
    import adte.server as srv

    monkeypatch.setattr(srv, "DB_PATH", tmp_path / "intel_routes.db")
    init_db(tmp_path / "intel_routes.db")
    monkeypatch.setitem(srv.app.config, "TESTING", True)
    with srv.app.test_client() as client:
        yield client


@pytest.fixture()
def secured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Client with RBAC enforced (analyst and readonly keys) and the limiter ON.

    The conftest turns the limiter off for every test; this turns it back on
    and resets its counters on both sides so nothing leaks into other tests.
    """
    import adte.server as srv

    monkeypatch.setattr(srv, "DB_PATH", tmp_path / "intel_secured.db")
    init_db(tmp_path / "intel_secured.db")
    for env in _KEY_ENVS:
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setenv("ADTE_API_KEY_ANALYST", "analyst-test-key")
    monkeypatch.setenv("ADTE_API_KEY_READONLY", "readonly-test-key")
    monkeypatch.setitem(srv.app.config, "TESTING", False)
    monkeypatch.setattr(srv.limiter, "enabled", True)
    srv.limiter.reset()
    try:
        with srv.app.test_client() as client:
            yield client
    finally:
        srv.limiter.reset()


def _hash_result(
    source: str, confidence: float, failure: str | None = None
) -> FileReputationResult:
    """What ``VirusTotalClient.check_hash`` returns for ``UNKNOWN``."""
    failed = source.endswith("-error")
    extra: dict[str, Any] = {"failure": failure} if failure else {}
    return FileReputationResult(
        file_hash=UNKNOWN,
        hash_type="sha256",
        is_malicious=confidence >= 0.5,
        confidence=confidence,
        positives=None if failed else 41,
        total=None if failed else 70,
        source=source,
        tags=[] if failed else ["trojan"],
        permalink="" if failed else f"https://www.virustotal.com/gui/file/{UNKNOWN}",
        queried_at=datetime.now(timezone.utc),
        **extra,
    )


def _install_hash_aggregator(
    monkeypatch: pytest.MonkeyPatch, vt_result: FileReputationResult | None, budget: int = 100
) -> MagicMock:
    """Install a live-mode aggregator whose VirusTotal client returns ``vt_result``."""
    vt = MagicMock(spec=VirusTotalClient)
    vt.check_hash.return_value = vt_result
    agg = ThreatIntelAggregator.__new__(ThreatIntelAggregator)
    agg._use_mock = False
    agg._clients = []
    agg._quotas = []
    agg._cache = _TTLCache()
    agg._vt_client = vt if vt_result is not None else None
    agg._vt_quota = _DailyQuota(budget) if vt_result is not None else None
    monkeypatch.setattr(ti, "_aggregator", agg)
    return vt


def _statuses(send: Callable[[], Any], times: int) -> list[int]:
    """Send the same request ``times`` times and return the status codes."""
    return [send().status_code for _ in range(times)]


# --------------------------------------------------------------------------- #
# GET /api/intel                                                               #
# --------------------------------------------------------------------------- #


class TestIpRoute:
    """``/api/intel`` keeps every existing key and adds ``providers`` and ``resolution``."""

    def test_existing_keys_and_validation_are_unchanged(self, http) -> None:
        """Characterization: passes before the change and must still pass."""
        body = http.get(f"/api/intel?ip={PUBLIC_IP}").get_json()
        assert OLD_IP_KEYS <= set(body)
        assert body["is_malicious"] is True
        assert body["source"] == "synthetic-tor-list"
        assert http.get("/api/intel").status_code == 400
        assert http.get("/api/intel?ip=not-an-ip").status_code == 400

    def test_keyless_public_ip_is_synthetic_with_three_not_configured_rows(self, http) -> None:
        body = http.get(f"/api/intel?ip={PUBLIC_IP}").get_json()
        assert body["resolution"] == "synthetic"
        assert [(r["provider"], r["status"]) for r in body["providers"]] == [
            ("abuseipdb", "not_configured"),
            ("virustotal", "not_configured"),
            ("otx", "not_configured"),
        ]
        assert all(set(r) == ROW_KEYS for r in body["providers"])

    @pytest.mark.parametrize(
        "ip,resolution",
        [("198.51.100.23", "documentation"), ("10.1.2.3", "private")],
    )
    def test_reserved_addresses_say_so_and_have_no_rows(self, http, ip, resolution) -> None:
        body = http.get(f"/api/intel?ip={ip}").get_json()
        assert body["resolution"] == resolution
        assert body["providers"] == []

    def test_live_rows_reach_the_response(self, http, monkeypatch: pytest.MonkeyPatch) -> None:
        """One provider answers and one is rate limited: both rows come through as JSON."""
        from adte.intel.abuseipdb import AbuseIPDBClient
        from adte.intel.otx import OTXClient
        from adte.models import ThreatIntelResult

        def answer(source: str, conf: float, failure: str | None = None) -> ThreatIntelResult:
            extra: dict[str, Any] = {"failure": failure} if failure else {}
            return ThreatIntelResult(
                ip=PUBLIC_IP, is_malicious=conf >= 0.5, confidence=conf, source=source,
                tags=["tor-exit"] if conf else [], **extra,
            )  # fmt: skip

        abuse = MagicMock(spec=AbuseIPDBClient)
        abuse.check.return_value = answer("abuseipdb", 0.9)
        otx = MagicMock(spec=OTXClient)
        otx.check.return_value = answer("otx-error", 0.0, "rate_limited")
        agg = ThreatIntelAggregator.__new__(ThreatIntelAggregator)
        agg._use_mock = False
        agg._clients = [abuse, otx]
        agg._quotas = [_DailyQuota(100), _DailyQuota(100)]
        agg._cache = _TTLCache()
        monkeypatch.setattr(ti, "_aggregator", agg)

        body = http.get(f"/api/intel?ip={PUBLIC_IP}").get_json()
        rows = {r["provider"]: r for r in body["providers"]}
        assert body["resolution"] == "live"
        assert rows["abuseipdb"]["status"] == "answered"
        assert rows["abuseipdb"]["is_malicious"] is True
        assert rows["abuseipdb"]["tags"] == ["tor-exit"]
        assert rows["otx"]["status"] == "rate_limited"
        assert rows["otx"]["is_malicious"] is None
        assert rows["virustotal"]["status"] == "not_configured"


# --------------------------------------------------------------------------- #
# GET /api/intel/hash                                                          #
# --------------------------------------------------------------------------- #


class TestHashRoute:
    """The file-hash lookup: validation, normalisation and the shape of the answer."""

    @pytest.mark.parametrize("hash_type,value", list(EICAR.items()))
    def test_eicar_in_every_digest_length(self, http, hash_type: str, value: str) -> None:
        resp = http.get(f"/api/intel/hash?hash={value}")
        assert resp.status_code == 200
        body = resp.get_json()
        assert set(body) == HASH_KEYS
        assert body["hash"] == value
        assert body["hash_type"] == hash_type
        assert body["is_malicious"] is True
        assert body["total"] == 70
        assert body["positives"] == round(0.95 * 70)
        assert "eicar-test" in body["tags"]
        assert body["resolution"] == "synthetic"

    def test_keyless_answer_has_one_not_configured_virustotal_row(self, http) -> None:
        body = http.get(f"/api/intel/hash?hash={EICAR['md5']}").get_json()
        assert len(body["providers"]) == 1
        row = body["providers"][0]
        assert set(row) == ROW_KEYS
        assert (row["provider"], row["status"]) == ("virustotal", "not_configured")
        assert row["is_malicious"] is None

    def test_uppercase_and_padding_are_normalised(self, http) -> None:
        body = http.get(f"/api/intel/hash?hash=%20{EICAR['sha1'].upper()}%20").get_json()
        assert body["hash"] == EICAR["sha1"]
        assert body["hash_type"] == "sha1"

    @pytest.mark.parametrize(
        "value",
        [
            "abc",  # wrong length
            "z" * 32,  # right length, not hex
            "a" * 31,
            "a" * 33,
            "a" * 65,
            "a" * 10_000,
            "<script>alert(1)</script>",
            "44d88612fea8a8f36de82e1278abb02f-trailing",
        ],
    )
    def test_bad_input_is_a_400_with_a_fixed_message(self, http, value: str) -> None:
        """Malformed or hostile input gets 400, and the input is never echoed back."""
        resp = http.get("/api/intel/hash", query_string={"hash": value})
        assert resp.status_code == 400
        body = resp.get_json()
        assert set(body) == {"error"}
        assert isinstance(body["error"], str) and body["error"]
        assert value not in resp.get_data(as_text=True)

    @pytest.mark.parametrize("query", ["", "?hash=", "?hash=%20%20"])
    def test_missing_or_blank_hash_is_a_400(self, http, query: str) -> None:
        resp = http.get(f"/api/intel/hash{query}")
        assert resp.status_code == 400
        assert set(resp.get_json()) == {"error"}

    def test_error_message_is_the_same_for_every_kind_of_bad_input(self, http) -> None:
        """One fixed message, so it cannot be used to probe or reflect anything."""
        messages = {
            http.get(f"/api/intel/hash{q}").get_json()["error"]
            for q in ("", "?hash=abc", "?hash=" + "z" * 32, "?hash=<b>x</b>")
        }
        assert len(messages) == 1

    def test_unexpected_failure_is_a_generic_500(
        self, http, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An internal error returns 500 without leaking the exception text."""
        agg = MagicMock(spec=ThreatIntelAggregator)
        agg.check_hash.side_effect = RuntimeError("boom-secret-detail")
        monkeypatch.setattr(ti, "_aggregator", agg)
        resp = http.get(f"/api/intel/hash?hash={EICAR['md5']}")
        assert resp.status_code == 500
        assert "boom-secret-detail" not in resp.get_data(as_text=True)
        assert set(resp.get_json()) == {"error"}


class TestHashRouteWhenVirusTotalMisbehaves:
    """What the response says when the live lookup does not produce a verdict."""

    def test_rate_limited_gives_a_rate_limited_row_and_no_verdict(
        self, http, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The view turns this into 'rate limit hit, try again in a minute' and shows no verdict."""
        _install_hash_aggregator(monkeypatch, _hash_result("virustotal-error", 0.0, "rate_limited"))
        body = http.get(f"/api/intel/hash?hash={UNKNOWN}").get_json()
        row = body["providers"][0]
        assert body["resolution"] is None  # re-pinned from "synthetic" (Waiver #5)
        assert (row["provider"], row["status"]) == ("virustotal", "rate_limited")
        assert row["is_malicious"] is None and row["confidence"] is None
        assert "daily" not in row["detail"]  # a minute's wait, not the day's budget

    def test_daily_budget_spent_says_so(self, http, monkeypatch: pytest.MonkeyPatch) -> None:
        """The view branches on this detail to say 'resets at 00:00 UTC' instead of 'try in a minute'."""
        vt = _install_hash_aggregator(monkeypatch, _hash_result("virustotal", 0.1), budget=0)
        body = http.get(f"/api/intel/hash?hash={UNKNOWN}").get_json()
        vt.check_hash.assert_not_called()
        row = body["providers"][0]
        assert (row["status"], row["detail"]) == ("rate_limited", "daily budget used up")
        assert body["resolution"] is None  # re-pinned from "synthetic" (Waiver #5)

    def test_plain_error_keeps_the_fallback_but_is_labelled_error(
        self, http, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_hash_aggregator(monkeypatch, _hash_result("virustotal-error", 0.0, "error"))
        body = http.get(f"/api/intel/hash?hash={EICAR['sha256']}").get_json()
        assert body["resolution"] == "synthetic"
        assert body["providers"][0]["status"] == "error"
        assert body["source"] == "synthetic-vt-file-feed"

    def test_live_answer_carries_engine_counts_and_permalink(
        self, http, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_hash_aggregator(monkeypatch, _hash_result("virustotal", 41 / 70))
        body = http.get(f"/api/intel/hash?hash={UNKNOWN}").get_json()
        assert body["resolution"] == "live"
        assert (body["positives"], body["total"], body["source"]) == (41, 70, "virustotal")
        assert body["permalink"] == f"https://www.virustotal.com/gui/file/{UNKNOWN}"
        row = body["providers"][0]
        assert (row["status"], row["is_malicious"]) == ("answered", True)

    def test_virustotal_not_configured_in_a_live_aggregator(
        self, http, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_hash_aggregator(monkeypatch, None)
        body = http.get(f"/api/intel/hash?hash={UNKNOWN}").get_json()
        assert body["resolution"] == "synthetic"
        assert body["providers"][0]["status"] == "not_configured"


class TestHashRouteAccessAndLimit:
    """Analyst-only, 4 per minute, and failed authentication spends the limit too."""

    def test_no_key_is_401(self, secured) -> None:
        assert secured.get(f"/api/intel/hash?hash={EICAR['md5']}").status_code == 401

    def test_bad_key_is_401(self, secured) -> None:
        assert secured.get(f"/api/intel/hash?hash={EICAR['md5']}", headers=_BAD).status_code == 401

    def test_readonly_role_is_403(self, secured) -> None:
        """The route needs the analyst role: a read-only key cannot spend the VirusTotal window."""
        resp = secured.get(f"/api/intel/hash?hash={EICAR['md5']}", headers=_READONLY)
        assert resp.status_code == 403

    def test_analyst_key_is_200(self, secured) -> None:
        assert (
            secured.get(f"/api/intel/hash?hash={EICAR['md5']}", headers=_ANALYST).status_code == 200
        )

    def test_fifth_call_in_a_minute_is_429(self, secured) -> None:
        """Calls 1 to 4 pass; the fifth gets the JSON 429, matching VirusTotal's 4/minute key."""
        send = lambda: secured.get(f"/api/intel/hash?hash={EICAR['md5']}", headers=_ANALYST)  # noqa: E731
        codes = _statuses(send, 5)
        assert codes == [200, 200, 200, 200, 429]
        assert send().get_json()["error"] == "Rate limit exceeded"

    def test_failed_authentication_counts_toward_the_limit(self, secured) -> None:
        """The limiter sits outside the role check, so bad keys cannot be guessed without bound."""
        send = lambda: secured.get(f"/api/intel/hash?hash={EICAR['md5']}", headers=_BAD)  # noqa: E731
        assert _statuses(send, 5) == [401, 401, 401, 401, 429]

    def test_bad_input_counts_toward_the_limit(self, secured) -> None:
        send = lambda: secured.get("/api/intel/hash?hash=abc", headers=_ANALYST)  # noqa: E731
        assert _statuses(send, 5) == [400, 400, 400, 400, 429]

    def test_ip_route_limit_is_untouched(self, secured) -> None:
        """/api/intel keeps its 30/minute: the hash route's limit is its own."""
        send = lambda: secured.get(f"/api/intel?ip={PUBLIC_IP}", headers=_ANALYST)  # noqa: E731
        codes = _statuses(send, 31)
        assert codes == [200] * 30 + [429]
