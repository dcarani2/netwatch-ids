"""Rule-based detectors. Each one answers a single question about recent traffic.

Thresholds come from config.yaml. The defaults are starting points for a home or
small-office network; a busy network needs higher numbers and an allowlist.
"""
from __future__ import annotations

import math
from collections import Counter
from typing import Iterable, List

from ..events import Alert, PacketEvent
from .base import Detector, SlidingWindow


class PortScanDetector(Detector):
    """One source sends connection attempts to many different ports.

    Counts distinct (destination, port) pairs per source inside the window.
    Catches TCP SYN scans (nmap -sS) and UDP probes. A slow scan that stays
    under the threshold per window will get through: that's the classic
    trade-off between catching scans and flagging normal traffic.
    """
    name = "port_scan"

    def __init__(self, cfg, cooldown):
        super().__init__(cfg, cooldown)
        self.window = SlidingWindow(cfg.get("window_seconds", 10))
        self.threshold = cfg.get("distinct_ports", 20)

    def process(self, e: PacketEvent) -> Iterable[Alert]:
        if e.dport is None or not (e.is_syn or e.proto == "UDP"):
            return []
        q = self.window.add(e.src, e.ts, (e.dst, e.dport))
        count = self.distinct(q)
        if count >= self.threshold and self.cooldown.ready(e.src, e.ts):
            ports = sorted({p for _, (_, p) in q})
            targets = sorted({d for _, (d, _) in q})
            return [Alert(e.ts, self.name, "medium", e.src, ", ".join(targets[:3]),
                          f"{e.src} probed at least {count} ports in {self.window.seconds:g}s",
                          "T1046", {"ports_sample": ports[:25], "targets": targets})]
        return []


class SynFloodDetector(Detector):
    """One service receives far more connection attempts than it could serve.

    Counts SYNs per (destination, port). Keying on the port matters: a fast
    port scan also sends hundreds of SYNs to one host, but spread across many
    ports, so it belongs to the port scan detector, not this one. Many sources
    at once suggests a distributed flood or spoofed source addresses.
    """
    name = "syn_flood"

    def __init__(self, cfg, cooldown):
        super().__init__(cfg, cooldown)
        self.window = SlidingWindow(cfg.get("window_seconds", 5))
        self.threshold = cfg.get("syn_count", 200)

    def process(self, e: PacketEvent) -> Iterable[Alert]:
        if not e.is_syn:
            return []
        key = (e.dst, e.dport)
        q = self.window.add(key, e.ts, e.src)
        if len(q) >= self.threshold and self.cooldown.ready(key, e.ts):
            sources = self.distinct(q)
            return [Alert(e.ts, self.name, "high", e.src if sources == 1 else f"{sources} sources",
                          e.dst, f"{len(q)} SYNs to {e.dst}:{e.dport} in {self.window.seconds:g}s "
                          f"from {sources} source(s)", "T1498", {"distinct_sources": sources})]
        return []


class BruteForceDetector(Detector):
    """Repeated new connections from one source to a login service.

    Watches auth ports (SSH, RDP, SMB, FTP, Telnet by default). Without
    decrypting traffic we can't see failed logins, so a burst of fresh
    connections to the same service is the network-level signal.
    """
    name = "brute_force"

    def __init__(self, cfg, cooldown):
        super().__init__(cfg, cooldown)
        self.window = SlidingWindow(cfg.get("window_seconds", 60))
        self.threshold = cfg.get("attempts", 15)
        self.ports = set(cfg.get("ports", [21, 22, 23, 445, 3389]))

    def process(self, e: PacketEvent) -> Iterable[Alert]:
        if not e.is_syn or e.dport not in self.ports:
            return []
        key = (e.src, e.dst, e.dport)
        q = self.window.add(key, e.ts)
        if len(q) >= self.threshold and self.cooldown.ready(key, e.ts):
            return [Alert(e.ts, self.name, "high", e.src, e.dst,
                          f"{len(q)} connection attempts to {e.dst}:{e.dport} "
                          f"in {self.window.seconds:g}s", "T1110", {"port": e.dport})]
        return []


class IcmpSweepDetector(Detector):
    """One source pings many hosts: someone mapping which addresses are alive."""
    name = "icmp_sweep"

    def __init__(self, cfg, cooldown):
        super().__init__(cfg, cooldown)
        self.window = SlidingWindow(cfg.get("window_seconds", 10))
        self.threshold = cfg.get("distinct_hosts", 15)

    def process(self, e: PacketEvent) -> Iterable[Alert]:
        if e.proto != "ICMP" or e.icmp_type != 8:   # 8 = echo request
            return []
        q = self.window.add(e.src, e.ts, e.dst)
        count = self.distinct(q)
        if count >= self.threshold and self.cooldown.ready(e.src, e.ts):
            return [Alert(e.ts, self.name, "low", e.src, "multiple",
                          f"{e.src} pinged at least {count} hosts in {self.window.seconds:g}s",
                          "T1018", {"hosts": count})]
        return []


def shannon_entropy(text: str) -> float:
    """Bits per character. English words sit near 2.5 to 3.5; random or encoded data runs higher."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def base_domain(name: str) -> str:
    """Last two labels. A simple approximation that misses suffixes like .co.uk."""
    parts = name.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


class DnsTunnelDetector(Detector):
    """Data hidden in DNS queries (exfiltration or command-and-control).

    Tunneling tools encode data into subdomains, so the queries are long, look
    random, and keep changing under one parent domain. A query must look
    suspicious AND repeat enough unique ones to the same domain, which keeps
    one odd CDN hostname from firing the alert.
    """
    name = "dns_tunnel"

    def __init__(self, cfg, cooldown):
        super().__init__(cfg, cooldown)
        self.window = SlidingWindow(cfg.get("window_seconds", 60))
        self.min_label = cfg.get("min_label_length", 30)
        self.min_entropy = cfg.get("min_entropy", 3.8)
        self.threshold = cfg.get("suspicious_queries", 10)

    def suspicious(self, name: str) -> bool:
        sub = name[: -len(base_domain(name))].rstrip(".")
        longest = max((len(label) for label in sub.split(".")), default=0)
        return longest >= self.min_label or (len(sub) >= 20 and shannon_entropy(sub) >= self.min_entropy)

    def process(self, e: PacketEvent) -> Iterable[Alert]:
        if not e.dns_query or not self.suspicious(e.dns_query):
            return []
        domain = base_domain(e.dns_query)
        key = (e.src, domain)
        q = self.window.add(key, e.ts, e.dns_query)
        unique = self.distinct(q)
        if unique >= self.threshold and self.cooldown.ready(key, e.ts):
            return [Alert(e.ts, self.name, "high", e.src, domain,
                          f"{unique} long, random-looking queries to *.{domain} "
                          f"in {self.window.seconds:g}s", "T1071.004",
                          {"example": e.dns_query[:120]})]
        return []


ALL: List[type] = [PortScanDetector, SynFloodDetector, BruteForceDetector,
                   IcmpSweepDetector, DnsTunnelDetector]
