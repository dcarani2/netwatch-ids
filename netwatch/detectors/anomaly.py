"""Optional anomaly detector (scikit-learn Isolation Forest).

Flags sources whose behavior doesn't match a recorded baseline, even when no
rule fits. Traffic is cut into 10-second buckets; each source in a bucket
becomes five numbers (packets, bytes, distinct destinations, distinct ports,
share of bare SYNs). Training fits the model on normal traffic and records a
cutoff just below the lowest baseline score, so traffic like the baseline
never alerts. Sources with fewer than min_packets in a bucket are skipped.

The model is saved as a pickle, so only load models you trained yourself.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Dict, Iterable, List, Optional

from ..events import Alert, PacketEvent
from .base import Detector

FEATURES = ["packets", "bytes", "distinct_dsts", "distinct_ports", "syn_ratio"]


class _Bucket:
    def __init__(self):
        self.packets = 0
        self.bytes = 0
        self.dsts = set()
        self.ports = set()
        self.syns = 0

    def add(self, e: PacketEvent):
        self.packets += 1
        self.bytes += e.length
        self.dsts.add(e.dst)
        if e.dport is not None:
            self.ports.add(e.dport)
        self.syns += int(e.is_syn)

    def vector(self) -> List[float]:
        return [self.packets, self.bytes, len(self.dsts), len(self.ports),
                self.syns / self.packets if self.packets else 0.0]


def bucket_vectors(events: Iterable[PacketEvent], seconds: float = 10,
                   min_packets: int = 1) -> List[List[float]]:
    """Turn a stream of events into feature vectors, one per source per bucket."""
    out, current, buckets = [], None, defaultdict(_Bucket)

    def close():
        out.extend(bk.vector() for bk in buckets.values() if bk.packets >= min_packets)

    for e in events:
        b = int(e.ts // seconds)
        if current is not None and b != current:
            close()
            buckets = defaultdict(_Bucket)
        current = b
        buckets[e.src].add(e)
    close()
    return out


def train(events: Iterable[PacketEvent], model_path: str, seconds: float = 10,
          min_packets: int = 10, margin: float = 0.02) -> int:
    """Fit a model on baseline traffic and save it. Returns the number of samples used."""
    import joblib
    from sklearn.ensemble import IsolationForest

    X = bucket_vectors(events, seconds, min_packets)
    if len(X) < 20:
        raise ValueError(f"only {len(X)} samples; record a longer baseline (aim for 100+)")
    model = IsolationForest(n_estimators=200, random_state=42)
    model.fit(X)
    cutoff = float(model.score_samples(X).min()) - margin
    joblib.dump({"model": model, "seconds": seconds, "min_packets": min_packets,
                 "cutoff": cutoff, "features": FEATURES}, model_path)
    return len(X)


class AnomalyDetector(Detector):
    name = "anomaly"

    def __init__(self, cfg, cooldown):
        super().__init__(cfg, cooldown)
        import joblib
        bundle = joblib.load(cfg["model_path"])
        self.model = bundle["model"]
        self.seconds = bundle["seconds"]
        self.min_packets = bundle["min_packets"]
        self.cutoff = bundle["cutoff"]
        self.current: Optional[int] = None
        self.buckets: Dict[str, _Bucket] = defaultdict(_Bucket)
        self.last_ts = 0.0

    def _close(self) -> List[Alert]:
        alerts = []
        for src, bk in self.buckets.items():
            if bk.packets < self.min_packets:
                continue
            vec = bk.vector()
            score = float(self.model.score_samples([vec])[0])
            if score < self.cutoff and self.cooldown.ready(src, self.last_ts):
                alerts.append(Alert(self.last_ts, self.name, "low", src, "-",
                                    f"{src} behaved unlike the baseline "
                                    f"(score {score:.2f}, cutoff {self.cutoff:.2f})",
                                    "", dict(zip(FEATURES, vec))))
        self.buckets = defaultdict(_Bucket)
        return alerts

    def process(self, e: PacketEvent) -> Iterable[Alert]:
        b = int(e.ts // self.seconds)
        alerts = []
        if self.current is not None and b != self.current:
            alerts = self._close()
        self.current = b
        self.last_ts = e.ts
        self.buckets[e.src].add(e)
        return alerts

    def flush(self) -> List[Alert]:
        return self._close()
