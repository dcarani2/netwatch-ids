"""Unit tests: each detector fires on its attack and stays quiet on look-alike normal traffic."""
from netwatch.detectors.rules import (BruteForceDetector, DnsTunnelDetector, IcmpSweepDetector,
                                      PortScanDetector, SynFloodDetector, shannon_entropy)
from netwatch.engine import Engine
from netwatch.events import PacketEvent


def syn(ts, src, dst, dport):
    return PacketEvent(ts=ts, src=src, dst=dst, proto="TCP", sport=50000, dport=dport, tcp_flags="S")


def run(detector, events):
    return [a for e in events for a in detector.process(e)]


def test_port_scan_fires_once_per_scan():
    d = PortScanDetector({"window_seconds": 10, "distinct_ports": 20}, cooldown=60)
    alerts = run(d, [syn(p * 0.01, "10.0.0.66", "10.0.0.20", p) for p in range(1, 101)])
    assert len(alerts) == 1                       # cooldown suppresses the repeats
    assert alerts[0].technique == "T1046"


def test_port_scan_ignores_many_connections_to_one_port():
    d = PortScanDetector({"window_seconds": 10, "distinct_ports": 20}, cooldown=60)
    assert run(d, [syn(i * 0.01, "10.0.0.10", "198.51.100.1", 443) for i in range(100)]) == []


def test_slow_scan_slips_under_window():
    """Known limitation, kept as a test so it's documented: 1 probe every 2 s never hits 20 in 10 s."""
    d = PortScanDetector({"window_seconds": 10, "distinct_ports": 20}, cooldown=60)
    assert run(d, [syn(i * 2.0, "10.0.0.66", "10.0.0.20", 1000 + i) for i in range(100)]) == []


def test_syn_flood_counts_per_service_not_per_host():
    d = SynFloodDetector({"window_seconds": 5, "syn_count": 200}, cooldown=60)
    scan = [syn(i * 0.001, "10.0.0.66", "10.0.0.20", 1000 + i) for i in range(500)]
    assert run(d, scan) == []                     # 500 SYNs to one host, but all different ports
    flood = [syn(i * 0.001, f"203.0.113.{i % 250}", "10.0.0.5", 80) for i in range(300)]
    alerts = run(d, flood)
    assert len(alerts) == 1 and alerts[0].details["distinct_sources"] > 100


def test_brute_force_only_on_auth_ports():
    d = BruteForceDetector({"window_seconds": 60, "attempts": 15}, cooldown=60)
    assert run(d, [syn(i, "192.0.2.77", "10.0.0.22", 8080) for i in range(30)]) == []
    assert len(run(d, [syn(i, "192.0.2.77", "10.0.0.22", 22) for i in range(30)])) == 1


def test_icmp_sweep():
    d = IcmpSweepDetector({"window_seconds": 10, "distinct_hosts": 15}, cooldown=60)
    pings = [PacketEvent(ts=i * 0.1, src="10.0.0.66", dst=f"10.0.0.{i}", proto="ICMP", icmp_type=8)
             for i in range(1, 30)]
    assert len(run(d, pings)) == 1
    replies = [PacketEvent(ts=i * 0.1, src="10.0.0.66", dst=f"10.0.0.{i}", proto="ICMP", icmp_type=0)
               for i in range(1, 30)]
    assert run(IcmpSweepDetector({}, 60), replies) == []


def dns(ts, name, src="10.0.0.31"):
    return PacketEvent(ts=ts, src=src, dst="10.0.0.1", proto="UDP", sport=5353, dport=53, dns_query=name)


def test_dns_tunnel_detects_encoded_subdomains():
    d = DnsTunnelDetector({}, cooldown=60)
    names = [f"mfrggzdfmztwq2lknnwg23tpobyxe43uov3ho6dzpi{i:04d}.exfil.example" for i in range(20)]
    assert len(run(d, [dns(i, n) for i, n in enumerate(names)])) == 1


def test_dns_tunnel_ignores_normal_and_cdn_names():
    d = DnsTunnelDetector({}, cooldown=60)
    normal = ["www.illinois.edu", "github.com", "outlook.office365.com",
              "e3528.dscg.akamaiedge.net", "fonts.gstatic.com"] * 10
    assert run(d, [dns(i, n) for i, n in enumerate(normal)]) == []


def test_entropy_ranks_random_above_words():
    assert shannon_entropy("x7kq9zr2mw4pl8vn3jt6") > shannon_entropy("illinoiseducation")


def test_allowlist_suppresses_alerts():
    cfg = {"allowlist": ["10.0.0.0/24"], "detectors": {"port_scan": {"distinct_ports": 5}}}
    engine = Engine(cfg, quiet=True)
    alerts = engine.run(syn(i * 0.01, "10.0.0.66", "10.0.0.20", p) for i, p in enumerate(range(1, 50)))
    assert alerts == []
