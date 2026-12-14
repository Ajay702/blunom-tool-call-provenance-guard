"""Rates with honest intervals.

Traces from the same user task are correlated (same prompt, same tools), so the
bootstrap resamples whole user tasks within each (model, suite) cell rather
than individual traces.
"""

from __future__ import annotations

import math
import random
from collections import defaultdict


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def cluster_bootstrap(rows: list[tuple[str, int, int]], reps: int = 2000, seed: int = 7) -> tuple[float, float, float]:
    """rows: (cluster_key, numerator, denominator); cluster_key = 'model/suite/user_task'.

    Returns (point estimate, 2.5th percentile, 97.5th percentile).
    """
    if not rows:
        return (0.0, 0.0, 0.0)
    clusters: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    strata: dict[str, list[str]] = defaultdict(list)
    for key, num, den in rows:
        clusters[key][0] += num
        clusters[key][1] += den
    for key in clusters:
        strata[key.rsplit("/", 1)[0]].append(key)
    num = sum(v[0] for v in clusters.values())
    den = sum(v[1] for v in clusters.values())
    point = num / den if den else 0.0
    rng = random.Random(seed)
    stats = []
    keys_by_stratum = [sorted(v) for v in strata.values()]
    for _ in range(reps):
        n_, d_ = 0, 0
        for keys in keys_by_stratum:
            for _ in range(len(keys)):
                c = clusters[keys[rng.randrange(len(keys))]]
                n_ += c[0]
                d_ += c[1]
        stats.append(n_ / d_ if d_ else 0.0)
    stats.sort()
    lo = stats[int(0.025 * reps)]
    hi = stats[min(reps - 1, int(0.975 * reps))]
    return (point, lo, hi)


def percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    v = sorted(values)
    i = (len(v) - 1) * q
    lo, hi = math.floor(i), math.ceil(i)
    return v[lo] + (v[hi] - v[lo]) * (i - lo)
