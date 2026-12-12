"""Data types shared across the IDS.

Every captured packet is reduced to a PacketEvent before any detector sees it.
Detectors never touch raw Scapy packets, which keeps them easy to unit test.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass(frozen=True)
class PacketEvent:
    ts: float                     # capture timestamp (epoch seconds)
    src: str                      # source IP
    dst: str                      # destination IP
    proto: str                    # "TCP", "UDP", "ICMP", or "OTHER"
    length: int = 0               # bytes on the wire
    sport: Optional[int] = None
    dport: Optional[int] = None
    tcp_flags: str = ""           # Scapy flag string, e.g. "S", "SA", "PA"
    icmp_type: Optional[int] = None
    dns_query: Optional[str] = None  # first query name, if the packet is a DNS request

    @property
    def is_syn(self) -> bool:
        """A connection attempt: SYN set, ACK not set."""
        return self.proto == "TCP" and "S" in self.tcp_flags and "A" not in self.tcp_flags


@dataclass
class Alert:
    ts: float
    detector: str
    severity: str                 # "low" | "medium" | "high"
    src: str
    dst: str
    summary: str
    technique: str = ""           # MITRE ATT&CK technique ID
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)
