"""Wires config, detectors, and storage together."""
from __future__ import annotations

import ipaddress
import time
from typing import Iterable, List, Optional

import yaml

from .detectors import RULE_DETECTORS
from .events import Alert, PacketEvent
from .store import AlertStore

SEVERITY_COLOR = {"low": "\033[36m", "medium": "\033[33m", "high": "\033[31m"}


def load_config(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


class Engine:
    def __init__(self, cfg: dict, store: Optional[AlertStore] = None, quiet: bool = False):
        self.cfg = cfg
        self.store = store
        self.quiet = quiet
        cooldown = cfg.get("cooldown_seconds", 60)
        dcfg = cfg.get("detectors", {})

        self.detectors = []
        for cls in RULE_DETECTORS:
            opts = dcfg.get(cls.name, {})
            if opts.get("enabled", True):
                self.detectors.append(cls(opts, cooldown))

        anomaly = dcfg.get("anomaly", {})
        if anomaly.get("enabled"):
            from .detectors.anomaly import AnomalyDetector
            self.detectors.append(AnomalyDetector(anomaly, cooldown))

        self.allow = [ipaddress.ip_network(n, strict=False) for n in cfg.get("allowlist", [])]
        self.packets = 0
        self.alerts: List[Alert] = []

    def allowed(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.allow)

    def handle(self, event: PacketEvent) -> List[Alert]:
        self.packets += 1
        if self.allowed(event.src):
            return []
        raised = []
        for d in self.detectors:
            raised.extend(d.process(event))
        for a in raised:
            self._emit(a)
        return raised

    def finish(self) -> List[Alert]:
        """Flush detectors that hold partial state (the anomaly buckets)."""
        raised = []
        for d in self.detectors:
            if hasattr(d, "flush"):
                raised.extend(d.flush())
        for a in raised:
            self._emit(a)
        return raised

    def run(self, events: Iterable[PacketEvent]) -> List[Alert]:
        for e in events:
            self.handle(e)
        self.finish()
        return self.alerts

    def _emit(self, a: Alert) -> None:
        self.alerts.append(a)
        if self.store:
            self.store.add(a)
        if not self.quiet:
            stamp = time.strftime("%H:%M:%S", time.localtime(a.ts))
            color = SEVERITY_COLOR.get(a.severity, "")
            print(f"{stamp} {color}[{a.severity.upper():6}]\033[0m {a.detector:11} {a.summary}")
