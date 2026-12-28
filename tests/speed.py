"""Test helper: how long a function takes, whatever else the machine is doing."""

import time
from collections.abc import Callable
from typing import Any


def best_times(function: Callable[[Any], Any], half: Any, full: Any) -> list[float]:
    """Processor time for ``half`` and for ``full``, each the fastest of five runs.

    Processor time also grows when other programs share the processor, so one run
    can be many times too slow. The two sizes take turns to meet the same load.
    """
    runs: list[tuple[float, ...]] = []
    for _ in range(5):
        times = []
        for value in (half, full):
            start = time.process_time()
            function(value)
            times.append(time.process_time() - start)
        runs.append(tuple(times))
    return [min(times) for times in zip(*runs, strict=True)]
