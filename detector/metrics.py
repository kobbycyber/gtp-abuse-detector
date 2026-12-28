"""
Metrics collection for the detector.

Produces the evaluation numbers:
  - per-packet processing latency (mean / p50 / p95 / p99)
  - detection counts per rule
  - when ground-truth labels are supplied (eval mode): TP/FP/FN,
    precision, recall, F1, and false-positive rate.
"""
from __future__ import annotations

import json
import random
import time
from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class LatencyTracker:
    """Per-packet cost samples (microseconds).

    Offline evaluation keeps every sample, so percentiles are exact. A live
    sensor can cap memory with max_samples: count, mean and max stay exact and
    percentiles come from a uniform reservoir.
    """
    samples: list = field(default_factory=list)
    max_samples: Optional[int] = None
    count: int = 0
    total: float = 0.0
    peak: float = 0.0
    _rng: random.Random = field(default_factory=lambda: random.Random(0), repr=False)

    def record(self, seconds: float) -> None:
        us = seconds * 1e6  # store as microseconds
        self.count += 1
        self.total += us
        if us > self.peak:
            self.peak = us
        if self.max_samples is None or len(self.samples) < self.max_samples:
            self.samples.append(us)
        else:
            j = self._rng.randrange(self.count)
            if j < self.max_samples:
                self.samples[j] = us

    @staticmethod
    def _pct(s: list, p: float) -> float:
        if not s:
            return 0.0
        k = int(round((p / 100.0) * (len(s) - 1)))
        return s[k]

    def summary(self) -> dict:
        if not self.count:
            return {"count": 0}
        s = sorted(self.samples)
        out = {
            "count": self.count,
            "mean_us": round(self.total / self.count, 2),
            "p50_us": round(self._pct(s, 50), 2),
            "p95_us": round(self._pct(s, 95), 2),
            "p99_us": round(self._pct(s, 99), 2),
            "max_us": round(self.peak, 2),
        }
        if len(s) < self.count:
            out["percentiles_from_reservoir"] = len(s)
        return out


@dataclass
class Scoreboard:
    packets_seen: int = 0
    gtpu_packets: int = 0
    rule_hits: dict = field(default_factory=dict)
    latency: LatencyTracker = field(default_factory=LatencyTracker)

    # eval-mode confusion counts (need labelled input)
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    def add_findings(self, findings: list) -> None:
        for f in findings:
            self.rule_hits[f.rule] = self.rule_hits.get(f.rule, 0) + 1

    def score(self, predicted_malicious: bool, truth_malicious: bool) -> None:
        if predicted_malicious and truth_malicious:
            self.tp += 1
        elif predicted_malicious and not truth_malicious:
            self.fp += 1
        elif not predicted_malicious and truth_malicious:
            self.fn += 1
        else:
            self.tn += 1

    def classification(self) -> dict:
        """Confusion counts and rates. A rate whose denominator is zero is
        undefined and reported as None, not as 0.0."""
        tp, fp, fn, tn = self.tp, self.fp, self.fn, self.tn
        prec = tp / (tp + fp) if (tp + fp) else None
        rec = tp / (tp + fn) if (tp + fn) else None
        if prec is None or rec is None:
            f1 = None
        else:
            f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else None
        r4 = lambda x: None if x is None else round(x, 4)
        return {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": r4(prec), "recall": r4(rec),
            "f1": r4(f1), "false_positive_rate": r4(fpr),
        }

    # Optional detector-state summary (rule errors, TEID state), set by callers.
    extra: dict = field(default_factory=dict)

    def report(self, labelled: bool = False) -> dict:
        r = {
            "packets_seen": self.packets_seen,
            "gtpu_packets": self.gtpu_packets,
            "rule_hits": self.rule_hits,
            "latency": self.latency.summary(),
        }
        if labelled:
            r["classification"] = self.classification()
        if self.extra:
            r["detector_state"] = self.extra
        return r

    def dump(self, path: str, labelled: bool = False) -> None:
        with open(path, "w") as fh:
            json.dump(self.report(labelled), fh, indent=2)
