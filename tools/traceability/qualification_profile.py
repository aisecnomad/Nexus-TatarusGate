"""Named Release 1a qualification profiles.

Production keeps ADR 0027. The test-environment profile is ADR 0035.
A missing or unknown profile is refused. Evidence from one profile cannot
satisfy the other.
"""

from __future__ import annotations

PRODUCTION = "production"
TEST_ENVIRONMENT = "test-environment"
PROFILES = (PRODUCTION, TEST_ENVIRONMENT)

# ADR 0035: 60 consecutive UTC minutes, one drill per minute. Nearest-rank
# p99 of 60 samples is the slowest sample. This window does not support
# the 30-day production claim.
TEST_DRILL_MINUTES = 60
PRODUCTION_DRILL_DAYS = 30
PRODUCTION_DRILL_MINUTES = 24 * 60


def require_profile(value: object) -> str:
    if value not in PROFILES:
        raise ValueError("qualification profile must be production or test-environment")
    return str(value)


def drill_window(profile: str) -> tuple[int, int]:
    """Return (day-file count, minutes per day-file) for the profile."""
    require_profile(profile)
    if profile == TEST_ENVIRONMENT:
        return 1, TEST_DRILL_MINUTES
    return PRODUCTION_DRILL_DAYS, PRODUCTION_DRILL_MINUTES


def allows_kind(profile: str) -> bool:
    return require_profile(profile) == TEST_ENVIRONMENT
