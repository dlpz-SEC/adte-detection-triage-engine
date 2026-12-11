"""Parallel live threat-intel lookups and the time limits that bound them.

An alert's live IP lookups used to run one after another, so a cold alert
waited one provider round trip per IP (25 IPs at 1 s each: 25 s).  They now
fan out across the alert's IPs, and a deadline stops new lookups once a
route's time limit is near.  The routes' own timeouts also answer on time:
``with ThreadPoolExecutor`` waited for the worker on exit, so a "30 s"
triage could answer 504 well after 30 s.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
import responses as resp

from adte.intel.aggregator import ThreatIntelAggregator, _DailyQuota, _TTLCache
from adte.intel.virustotal import VirusTotalClient
from adte.models import ThreatIntelResult
from adte.store.audit_log import init_db

PUBLIC_IPS = [f"1.2.3.{n}" for n in range(1, 31)]  # 30 distinct, non-reserved


class _SlowClient:
    """Live-provider stand-in that takes *delay* seconds per lookup."""

    def __init__(self, delay: float) -> None:
        self.delay = delay
        self.calls: list[str] = []
        self.in_flight = 0
        self.max_in_flight = 0
        self._lock = threading.Lock()

    def check(self, ip: str) -> ThreatIntelResult:
        with self._lock:
            self.calls.append(ip)
            self.in_flight += 1
            self.max_in_flight = max(self.max_in_flight, self.in_flight)
        time.sleep(self.delay)
        with self._lock:
            self.in_flight -= 1
        return ThreatIntelResult(
            ip=ip,
            is_malicious=False,
            confidence=0.0,
            source="stub-live",
            tags=[],
            queried_at=datetime.now(timezone.utc),
        )


def _install(monkeypatch: pytest.MonkeyPatch, delay: float) -> _SlowClient:
    """Install a live-mode aggregator with one slow client."""
    import adte.intel.threat_intel as ti

    client = _SlowClient(delay)
    agg = ThreatIntelAggregator.__new__(ThreatIntelAggregator)
    agg._use_mock = False
    agg._clients = [client]
    agg._quotas = [_DailyQuota(limit=10_000)]
    agg._cache = _TTLCache()
    monkeypatch.setattr(ti, "_aggregator", agg)
    return client


def _many_ip_incident(incident_id: str, ips: list[str]) -> dict[str, Any]:
    """One alert with one authentication event per IP."""
    user = "parallel.test@corp.example"
    return {
        "incident_id": incident_id,
        "user": user,
        "source": "generic",
        "events": [
            {
                "user_principal_name": user,
                "ip_address": ip,
                "type": "authentication",
                "timestamp": f"2026-04-01T10:{i % 60:02d}:00Z",
                "app_display_name": "Microsoft Teams",
            }
            for i, ip in enumerate(ips)
        ],
    }


@pytest.fixture()
def http(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Flask test client on an isolated audit DB."""
    import adte.server as srv

    db_path = tmp_path / "parallel.db"
    monkeypatch.setattr(srv, "DB_PATH", db_path)
    init_db(db_path)
    srv.app.config["TESTING"] = True
    with srv.app.test_client() as client:
        yield client


class TestParallelPrefetch:
    def test_alert_ips_are_looked_up_concurrently(
        self, monkeypatch: pytest.MonkeyPatch, http
    ) -> None:
        """A 10-IP alert has several lookups in flight at once, each IP asked once."""
        live = _install(monkeypatch, delay=0.1)
        body = http.post("/api/triage", json=_many_ip_incident("PAR-1", PUBLIC_IPS[:10]))
        assert body.status_code == 200
        assert live.max_in_flight > 1
        assert sorted(live.calls) == sorted(PUBLIC_IPS[:10])

    def test_fan_out_never_exceeds_the_parallel_cap(
        self, monkeypatch: pytest.MonkeyPatch, http
    ) -> None:
        """At most MAX_PARALLEL_LOOKUPS run together, and the 25-call cap still holds."""
        from adte.intel.threat_intel import MAX_PARALLEL_LOOKUPS

        live = _install(monkeypatch, delay=0.05)
        http.post("/api/triage", json=_many_ip_incident("PAR-2", PUBLIC_IPS))
        assert 1 < live.max_in_flight <= MAX_PARALLEL_LOOKUPS
        assert sorted(live.calls) == sorted(PUBLIC_IPS[5:])  # newest 25, oldest 5 capped


class TestLookupDeadline:
    def test_past_deadline_skips_live_lookup(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """After the deadline a live IP gets a neutral lookup-deadline result, no call."""
        from adte.intel.threat_intel import check_threat_intel, lookup_budget

        live = _install(monkeypatch, delay=0.0)
        with lookup_budget(deadline=time.monotonic() - 1):
            result = check_threat_intel("1.2.3.4")
        assert live.calls == []
        assert result.source == "lookup-deadline"
        assert result.is_malicious is False

    def test_free_ips_are_answered_after_the_deadline(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Documentation, private and cached IPs need no provider, so no deadline applies."""
        from adte.intel.threat_intel import check_threat_intel, lookup_budget

        live = _install(monkeypatch, delay=0.0)
        check_threat_intel("1.2.3.4")  # cached
        with lookup_budget(deadline=time.monotonic() - 1):
            sources = [check_threat_intel(ip).source for ip in ("198.51.100.7", "10.0.0.1")]
            cached = check_threat_intel("1.2.3.4")
        assert "lookup-deadline" not in sources
        assert cached.source == "stub-live"
        assert live.calls == ["1.2.3.4"]

    def test_triage_stops_waiting_at_the_lookup_deadline(
        self, monkeypatch: pytest.MonkeyPatch, http
    ) -> None:
        """/api/triage answers soon after its lookup deadline and says which IPs it skipped."""
        import adte.server as srv

        _install(monkeypatch, delay=2.0)
        monkeypatch.setattr(srv, "_TRIAGE_TI_DEADLINE_SECS", 0.2)
        start = time.monotonic()
        resp_ = http.post("/api/triage", json=_many_ip_incident("DL-1", PUBLIC_IPS[:10]))
        elapsed = time.monotonic() - start
        body = resp_.get_json()
        assert resp_.status_code == 200
        assert elapsed < 1.5, f"triage waited {elapsed:.1f} s for lookups past their deadline"
        coverage = body["threat_intel_coverage"]
        assert coverage["complete"] is False
        assert coverage["not_looked_up"] == sorted(PUBLIC_IPS[:10])
        assert coverage["reason"].startswith("Time limit for live lookups reached")

    def test_batch_stops_lookups_at_its_deadline(
        self, monkeypatch: pytest.MonkeyPatch, http
    ) -> None:
        """/api/triage/batch: lookups stop at the batch deadline, not after every IP."""
        import adte.server as srv

        _install(monkeypatch, delay=1.0)
        monkeypatch.setattr(srv, "_BATCH_DEADLINE_SECS", 0.3)
        start = time.monotonic()
        body = http.post(
            "/api/triage/batch",
            json=[
                _many_ip_incident("DL-2", PUBLIC_IPS[:5]),
                _many_ip_incident("DL-3", PUBLIC_IPS[5:10]),
            ],
        ).get_json()
        elapsed = time.monotonic() - start
        assert elapsed < 2.0, f"batch ran {elapsed:.1f} s past a 0.3 s deadline"
        first, second = body["results"]
        assert first["ok"] is True
        assert first["threat_intel_coverage"]["not_looked_up"] == sorted(PUBLIC_IPS[:5])
        assert second == {"index": 1, "ok": False, "error": "Skipped — batch deadline reached"}


class TestTimeoutAnswersOnTime:
    def test_triage_504_is_not_held_by_the_worker(
        self, monkeypatch: pytest.MonkeyPatch, http
    ) -> None:
        """The 504 goes out when the timeout expires, not when the pipeline ends."""
        import adte.server as srv

        _install(monkeypatch, delay=2.0)
        monkeypatch.setattr(srv, "_TRIAGE_TIMEOUT_SECS", 0.3)
        monkeypatch.setattr(srv, "_TRIAGE_TI_DEADLINE_SECS", 60)
        start = time.monotonic()
        resp_ = http.post("/api/triage", json=_many_ip_incident("TO-1", PUBLIC_IPS[:1]))
        elapsed = time.monotonic() - start
        assert resp_.status_code == 504
        assert elapsed < 1.5, f"504 arrived after {elapsed:.1f} s for a 0.3 s timeout"


class TestVirusTotalWindowUnderConcurrency:
    def teardown_method(self) -> None:
        """Reset the class-level window so other tests are unaffected."""
        VirusTotalClient._last_call_time = 0.0

    @resp.activate
    def test_only_one_of_simultaneous_lookups_gets_the_window(self) -> None:
        """Two threads finding the window open together send one request, not two."""

        def _slow_ok(request: Any) -> tuple[int, dict[str, str], str]:
            time.sleep(0.3)
            return 200, {}, '{"data": {"attributes": {"last_analysis_stats": {}}}}'

        resp.add_callback(
            resp.GET,
            "https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4",
            callback=_slow_ok,
        )
        resp.add_callback(
            resp.GET,
            "https://www.virustotal.com/api/v3/ip_addresses/1.2.3.5",
            callback=_slow_ok,
        )
        VirusTotalClient._last_call_time = 0.0
        client = VirusTotalClient("key")  # default 15 s spacing
        barrier = threading.Barrier(2)
        sources: list[str] = []

        def _lookup(ip: str) -> None:
            barrier.wait()
            sources.append(client.check(ip).source)

        threads = [threading.Thread(target=_lookup, args=(ip,)) for ip in ("1.2.3.4", "1.2.3.5")]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(resp.calls) == 1
        assert sorted(sources) == ["virustotal", "virustotal-error"]
