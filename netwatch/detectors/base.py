"""Shared building blocks for detectors.

SlidingWindow: keeps (timestamp, value) pairs for one key and drops anything older
than the window. Detectors use event timestamps, not the wall clock, so replaying a
pcap gives the same alerts every time.

Cooldown: after a detector alerts on a key, it stays quiet for that key for a while.
Without this, one port scan produces hundreds of identical alerts.
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Hashable, Iterable

from ..events import Alert, PacketEvent


class SlidingWindow:
    def __init__(self, seconds: float):
        self.seconds = seconds
        self._items: dict = defaultdict(deque)

    def add(self, key: Hashable, ts: float, value=None) -> deque:
        q = self._items[key]
        q.append((ts, value))
        while q and ts - q[0][0] > self.seconds:
            q.popleft()
        return q

    def clear(self, key: Hashable) -> None:
        self._items.pop(key, None)


class Cooldown:
    def __init__(self, seconds: float):
        self.seconds = seconds
        self._last: dict = {}

    def ready(self, key: Hashable, ts: float) -> bool:
        last = self._last.get(key)
        if last is not None and ts - last < self.seconds:
            return False
        self._last[key] = ts
        return True


class Detector:
    """Subclasses set `name` and implement process()."""
    name = "detector"

    def __init__(self, cfg: dict, cooldown: float):
        self.cfg = cfg
        self.cooldown = Cooldown(cooldown)

    def process(self, event: PacketEvent) -> Iterable[Alert]:
        raise NotImplementedError

    @staticmethod
    def distinct(values: Iterable) -> int:
        """Count distinct values in a window's (ts, value) pairs."""
        return len({v for _, v in values})
