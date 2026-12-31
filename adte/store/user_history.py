"""User behavioral history store.

Provides mock user profiles with realistic baseline data for
development and dry-run triage.  In production this would be
backed by a database or a directory service API.

NIST 800-61 Phase: Detection & Analysis — supplies historical
behavioral baselines for anomaly comparison.
"""

from __future__ import annotations

from datetime import datetime, time

from adte.models import DeviceInfo, GeoLocation, LoginHourRange, UserProfile

# ---------------------------------------------------------------------------
# Mock user database
# ---------------------------------------------------------------------------

_MOCK_PROFILES: dict[str, UserProfile] = {
    "alice@contoso.com": UserProfile(
        upn="alice@contoso.com",
        known_locations=[
            GeoLocation(lat=40.7128, lon=-74.0060, city="New York", country="US"),
            GeoLocation(lat=42.3601, lon=-71.0589, city="Boston", country="US"),
        ],
        known_devices=[
            DeviceInfo(
                device_id="dev-001",
                display_name="Alice-Laptop",
                os="Windows 11",
                compliant=True,
            ),
            DeviceInfo(
                device_id="dev-002",
                display_name="Alice-iPhone",
                os="iOS 17",
                compliant=True,
            ),
        ],
        baseline_login_hours=LoginHourRange(
            start=time(8, 0),
            end=time(18, 0),
            timezone="America/New_York",
        ),
        last_seen_location=GeoLocation(
            lat=40.7128,
            lon=-74.0060,
            city="New York",
            country="US",
        ),
        last_seen_at=datetime(2025, 1, 15, 14, 30, 0),
        risk_score=0.1,
    ),
    "bob@contoso.com": UserProfile(
        upn="bob@contoso.com",
        known_locations=[
            GeoLocation(lat=51.5074, lon=-0.1278, city="London", country="GB"),
            GeoLocation(lat=48.8566, lon=2.3522, city="Paris", country="FR"),
        ],
        known_devices=[
            DeviceInfo(
                device_id="dev-003",
                display_name="Bob-Surface",
                os="Windows 11",
                compliant=True,
            ),
        ],
        baseline_login_hours=LoginHourRange(
            start=time(9, 0),
            end=time(17, 30),
            timezone="Europe/London",
        ),
        last_seen_location=GeoLocation(
            lat=51.5074,
            lon=-0.1278,
            city="London",
            country="GB",
        ),
        last_seen_at=datetime(2025, 1, 15, 9, 0, 0),
        risk_score=0.05,
    ),
    "eve@contoso.com": UserProfile(
        upn="eve@contoso.com",
        known_locations=[
            GeoLocation(lat=35.6762, lon=139.6503, city="Tokyo", country="JP"),
        ],
        known_devices=[
            DeviceInfo(
                device_id="dev-004",
                display_name="Eve-MacBook",
                os="macOS 14",
                compliant=False,
            ),
        ],
        baseline_login_hours=LoginHourRange(
            start=time(10, 0),
            end=time(22, 0),
            timezone="Asia/Tokyo",
        ),
        last_seen_location=GeoLocation(
            lat=35.6762,
            lon=139.6503,
            city="Tokyo",
            country="JP",
        ),
        last_seen_at=datetime(2025, 1, 14, 20, 0, 0),
        risk_score=0.35,
    ),
}

# ---------------------------------------------------------------------------
# Incident Drill personas (adte/simulation)
# ---------------------------------------------------------------------------
# Baselines so benign drill noise has something to be normal against.  The
# 07:00-19:00 baseline is in UTC because the generator draws its times in UTC
# (the engine converts events to the baseline's zone).  All live in cities
# within two hours of UTC, so it still matches their working day.
# last_seen_at sits well before every drill date (drills start 2026-03-02), so
# impossible travel never pairs a drill event with a stale last-seen position
# at a fake speed.


def _drill_persona(
    upn: str,
    city: str,
    country: str,
    lat: float,
    lon: float,
    devices: list[tuple[str, str]],
) -> UserProfile:
    """Build one drill persona profile.

    Args:
        upn: Lowercase UPN on ``corp.example``.
        city: Home city.
        country: ISO country code.
        lat: Home latitude.
        lon: Home longitude.
        devices: ``(device_id, display_name)`` pairs the user owns.

    Returns:
        The persona's ``UserProfile``.
    """
    home = GeoLocation(lat=lat, lon=lon, city=city, country=country)
    return UserProfile(
        upn=upn,
        known_locations=[home],
        known_devices=[
            DeviceInfo(device_id=did, display_name=name, os="Windows 11", compliant=True)
            for did, name in devices
        ],
        baseline_login_hours=LoginHourRange(start=time(7, 0), end=time(19, 0), timezone="UTC"),
        last_seen_location=home,
        last_seen_at=datetime(2026, 1, 5, 12, 0, 0),
        risk_score=0.05,
    )


_DRILL_PERSONAS: list[UserProfile] = [
    _drill_persona(
        "maria.chen@corp.example",
        "London",
        "GB",
        51.5074,
        -0.1278,
        [("LT-MCHEN-01", "MCHEN-Laptop")],
    ),
    _drill_persona(
        "dev.patel@corp.example",
        "Dublin",
        "IE",
        53.3498,
        -6.2603,
        [("LT-DPATEL-02", "DPATEL-Laptop")],
    ),
    _drill_persona(
        "sam.okafor@corp.example",
        "Amsterdam",
        "NL",
        52.3676,
        4.9041,
        [("LT-SOKAFOR-03", "SOKAFOR-Laptop"), ("PH-SOKAFOR-04", "SOKAFOR-Phone")],
    ),
    _drill_persona(
        "lena.novak@corp.example",
        "Madrid",
        "ES",
        40.4168,
        -3.7038,
        [("LT-LNOVAK-05", "LNOVAK-Laptop")],
    ),
]

DRILL_PERSONA_UPNS: tuple[str, ...] = tuple(p.upn for p in _DRILL_PERSONAS)
_MOCK_PROFILES.update({p.upn: p for p in _DRILL_PERSONAS})


def get_user_profile(upn: str) -> UserProfile:
    """Retrieve the behavioral profile for a user.

    In mock mode this returns pre-built sample data.  Unknown UPNs
    receive a minimal empty profile rather than raising an error, since
    a missing baseline is itself a useful triage signal (new account /
    first-time activity).

    Args:
        upn: User principal name (e.g. ``"alice@contoso.com"``).

    Returns:
        A ``UserProfile`` for the requested user.  If the UPN is not
        found in the mock database a default empty profile is returned.
    """
    if upn in _MOCK_PROFILES:
        # model_copy() returns a shallow copy so callers can't mutate the
        # shared mock profile (e.g. engine.enrich() may modify fields in place).
        return _MOCK_PROFILES[upn].model_copy()

    # Unknown user — return a sparse profile.
    return UserProfile(upn=upn)
