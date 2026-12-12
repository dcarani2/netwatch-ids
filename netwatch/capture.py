"""Packet sources: a saved pcap file or a live interface.

Both yield PacketEvent objects, so the engine doesn't care where traffic came from.
Live capture needs admin/root rights (and Npcap on Windows).
"""
from __future__ import annotations

from typing import Callable, Iterator, Optional

from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, PcapReader, sniff

from .events import PacketEvent


def to_event(pkt) -> Optional[PacketEvent]:
    """Convert a Scapy packet to a PacketEvent. Non-IPv4 packets are skipped."""
    if IP not in pkt:
        return None
    ip = pkt[IP]
    base = dict(ts=float(pkt.time), src=ip.src, dst=ip.dst, length=len(pkt))

    if TCP in pkt:
        tcp = pkt[TCP]
        return PacketEvent(proto="TCP", sport=tcp.sport, dport=tcp.dport,
                           tcp_flags=str(tcp.flags), **base)
    if UDP in pkt:
        udp = pkt[UDP]
        query = None
        if DNS in pkt and pkt[DNS].qr == 0 and pkt.haslayer(DNSQR):
            query = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
        return PacketEvent(proto="UDP", sport=udp.sport, dport=udp.dport,
                           dns_query=query, **base)
    if ICMP in pkt:
        return PacketEvent(proto="ICMP", icmp_type=int(pkt[ICMP].type), **base)
    return PacketEvent(proto="OTHER", **base)


def read_pcap(path: str) -> Iterator[PacketEvent]:
    """Stream events from a pcap file without loading it all into memory."""
    with PcapReader(path) as reader:
        for pkt in reader:
            event = to_event(pkt)
            if event:
                yield event


def live(iface: Optional[str], on_event: Callable[[PacketEvent], None],
         bpf: Optional[str] = None) -> None:
    """Capture until Ctrl+C, handing each event to on_event."""
    def handle(pkt):
        event = to_event(pkt)
        if event:
            on_event(event)

    sniff(iface=iface, filter=bpf, prn=handle, store=False)
