"""
AICPA / Big Four Minimum Audit Sample-Size Floor.

Authoritative source for the minimum sample-size floor enforced by
deterministic linter Rule D7 for manual and IT-dependent manual controls.
Continuous and event-driven controls have a minimum floor of 1 (a single event
or test may be the entire population when not using full-population testing).
"""

from __future__ import annotations

from swarm.schema import ControlFrequency

# Absolute AICPA / Big Four minimum sample-size floor by control frequency
# (enforced by deterministic linter Rule D7 for manual / ITDM controls).
AICPA_MIN_SAMPLE_SIZE_BY_FREQUENCY: dict[ControlFrequency, int] = {
    ControlFrequency.ANNUAL: 1,
    ControlFrequency.QUARTERLY: 2,
    ControlFrequency.MONTHLY: 2,
    ControlFrequency.WEEKLY: 5,
    ControlFrequency.DAILY: 20,
    ControlFrequency.MULTIPLE_TIMES_PER_DAY: 25,
    ControlFrequency.CONTINUOUS: 1,
    ControlFrequency.EVENT_DRIVEN: 1,
}


def minimum_sample_size(frequency: ControlFrequency | str) -> int:
    """Return the AICPA minimum sample-size floor for a manual/ITDM control frequency.

    Used by deterministic linter Rule D7 to reject under-sampled manual/ITDM
    controls.
    """
    freq = ControlFrequency(frequency)
    return AICPA_MIN_SAMPLE_SIZE_BY_FREQUENCY[freq]
