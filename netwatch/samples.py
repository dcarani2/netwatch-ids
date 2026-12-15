"""Generate synthetic pcap files for safe demos and tests.

Nothing here touches a real network: packets are built in memory and written to
files. Addresses come from the 10.x private range and the reserved
TEST-NET ranges, and the "attacker" domain uses .example, which is reserved.
"""
from __future__ import annotations

import os
import random
import string

from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, wrpcap

LAN = "10.0.0."
START = 1_796_126_400.0  # fixed start time (2026-12-01 12:00 UTC) so output is reproducible


def _stamp(pkts, start, gap):
    for i, p in enumerate(pkts):
        p.time = start + i * gap
    return pkts


def benign(rng: random.Random, start: float, n: int = 1500):
    """Ordinary traffic: hosts browsing, normal DNS lookups, a few pings."""
    names = ["www.illinois.edu", "github.com", "docs.python.org", "outlook.office365.com",
             "update.microsoft.com", "pypi.org", "en.wikipedia.org"]
    pkts = []
    for _ in range(n):
        host = LAN + str(rng.randint(10, 40))
        server = f"198.51.100.{rng.randint(1, 50)}"
        kind = rng.random()
        if kind < 0.15:
            pkts.append(Ether() / IP(src=host, dst="10.0.0.1") /
                        UDP(sport=rng.randint(40000, 60000), dport=53) /
                        DNS(rd=1, qd=DNSQR(qname=rng.choice(names))))
        elif kind < 0.18:
            pkts.append(Ether() / IP(src=host, dst="10.0.0.1") / ICMP(type=8))
        else:
            sport = rng.randint(40000, 60000)
            flags = rng.choice(["S", "A", "PA", "PA", "PA", "FA"])
            pkts.append(Ether() / IP(src=host, dst=server) /
                        TCP(sport=sport, dport=rng.choice([443, 443, 443, 80]), flags=flags))
    return _stamp(pkts, start, 0.05)


def port_scan(start: float, attacker="10.0.0.66", target="10.0.0.20"):
    """A SYN scan of the first 200 ports, like `nmap -sS`."""
    pkts = [Ether() / IP(src=attacker, dst=target) / TCP(sport=51515, dport=p, flags="S")
            for p in range(1, 201)]
    return _stamp(pkts, start, 0.01)


def syn_flood(rng: random.Random, start: float, target="10.0.0.5"):
    """Many spoofed sources hammering one web server."""
    pkts = [Ether() / IP(src=f"203.0.113.{rng.randint(1, 254)}", dst=target) /
            TCP(sport=rng.randint(1024, 65535), dport=80, flags="S") for _ in range(600)]
    return _stamp(pkts, start, 0.002)


def brute_force(start: float, attacker="192.0.2.77", target="10.0.0.22"):
    """Repeated fresh SSH connections, one every two seconds."""
    pkts = [Ether() / IP(src=attacker, dst=target) /
            TCP(sport=40000 + i, dport=22, flags="S") for i in range(30)]
    return _stamp(pkts, start, 2.0)


def icmp_sweep(start: float, attacker="10.0.0.66"):
    """Pinging every address from .1 to .60."""
    pkts = [Ether() / IP(src=attacker, dst=LAN + str(i)) / ICMP(type=8) for i in range(1, 61)]
    return _stamp(pkts, start, 0.05)


def dns_tunnel(rng: random.Random, start: float, victim="10.0.0.31"):
    """Data smuggled out as base32-looking subdomains of one domain."""
    alphabet = string.ascii_lowercase + "234567"
    pkts = []
    for _ in range(40):
        chunk = "".join(rng.choice(alphabet) for _ in range(48))
        pkts.append(Ether() / IP(src=victim, dst="10.0.0.1") /
                    UDP(sport=rng.randint(40000, 60000), dport=53) /
                    DNS(rd=1, qd=DNSQR(qname=f"{chunk}.exfil.example")))
    return _stamp(pkts, start, 0.5)


def generate(out_dir: str, seed: int = 7) -> dict:
    """Write one pcap per scenario plus mixed.pcap with everything interleaved by time."""
    rng = random.Random(seed)
    os.makedirs(out_dir, exist_ok=True)
    scenarios = {
        "benign": benign(rng, START),
        "port_scan": port_scan(START + 10),
        "syn_flood": syn_flood(rng, START + 20),
        "brute_force": brute_force(START + 30),
        "icmp_sweep": icmp_sweep(START + 40),
        "dns_tunnel": dns_tunnel(rng, START + 50),
    }
    paths = {}
    for name, pkts in scenarios.items():
        paths[name] = os.path.join(out_dir, f"{name}.pcap")
        wrpcap(paths[name], pkts)
    mixed = sorted((p for pkts in scenarios.values() for p in pkts), key=lambda p: p.time)
    paths["mixed"] = os.path.join(out_dir, "mixed.pcap")
    wrpcap(paths["mixed"], mixed)

    # A longer, attack-free capture for training the anomaly model.
    paths["baseline"] = os.path.join(out_dir, "baseline.pcap")
    wrpcap(paths["baseline"], benign(random.Random(seed + 1), START - 3600, n=12000))
    return paths
