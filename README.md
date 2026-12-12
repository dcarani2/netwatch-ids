# netwatch

A small network intrusion detection system in Python. It watches traffic live or from a saved capture file, flags common attack patterns, stores alerts in SQLite, and shows them on a local web dashboard.

![Dashboard](docs/dashboard.png)

**History:** First built in August 2025 as a home-network project. Rebuilt from scratch in December 2026 with a cleaner design, synthetic test traffic, and a test suite. The rebuild notes below cover what changed and why.

Both versions were built with AI assistance (Claude). The rebuild was tested against synthetic attack and normal traffic, and the rebuild notes list the problems that testing caught.

## What it detects

| Detector | What it looks for | Severity | MITRE ATT&CK |
| --- | --- | --- | --- |
| `port_scan` | One source probing many distinct host and port pairs in a short window | medium | [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery |
| `syn_flood` | Hundreds of connection attempts to one service (host and port) in seconds | high | [T1498](https://attack.mitre.org/techniques/T1498/) Network Denial of Service |
| `brute_force` | Repeated new connections from one source to a login port (SSH, RDP, SMB, FTP, Telnet) | high | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force |
| `icmp_sweep` | One source pinging many hosts | low | [T1018](https://attack.mitre.org/techniques/T1018/) Remote System Discovery |
| `dns_tunnel` | Many long, random-looking subdomains under one domain | high | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) Application Layer Protocol: DNS |
| `anomaly` (optional) | A source whose traffic doesn't resemble a recorded baseline (scikit-learn Isolation Forest) | low | none |

## Quick start

Requires Python 3.10 or newer.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m netwatch samples                     # build synthetic attack captures in samples/
python -m netwatch replay samples/mixed.pcap   # analyze them
python -m netwatch dashboard                   # open http://127.0.0.1:5000
```

The sample captures are built in memory with Scapy and written to files, so the demo never sends a packet. They use private and reserved documentation addresses and a `.example` domain. Their timestamps are fixed so every run produces the same alerts.

Expected output from the replay:

```
port_scan   10.0.0.66 probed at least 20 ports in 10s
syn_flood   200 SYNs to 10.0.0.5:80 in 5s from 139 source(s)
icmp_sweep  10.0.0.66 pinged at least 15 hosts in 10s
dns_tunnel  10 long, random-looking queries to *.exfil.example in 60s
brute_force 15 connection attempts to 10.0.0.22:22 in 60s

2430 packets analyzed, 5 alerts
```

The 1,500 packets of normal traffic mixed into that capture raise no alerts.

### Live capture

Live capture needs administrator or root rights. On Windows, install [Npcap](https://npcap.com) first.

```bash
sudo python -m netwatch live -i en0                  # macOS / Linux
python -m netwatch live -i "Wi-Fi"                   # Windows, from an admin prompt
python -m netwatch live -i eth0 -f "not port 22"     # optional BPF filter
```

Only capture on networks you own or have permission to monitor.

### Optional anomaly detection

```bash
python -m netwatch train samples/baseline.pcap   # or a capture of your own normal traffic
```

Then set `anomaly.enabled: true` in `config.yaml`.

## How it works

```
pcap file or interface ──> capture.py ──> PacketEvent ──> engine.py ──> detectors ──> Alert
                                                              │                         │
                                                         allowlist                  store.py (SQLite)
                                                                                        │
                                                                                    web.py (dashboard)
```

- **capture.py** turns each Scapy packet into a small `PacketEvent` (addresses, ports, TCP flags, ICMP type, DNS query name). Detectors never see raw packets, so they can be tested without any network.
- **detectors/** hold one class per attack. Each keeps a sliding time window per key (a source, a service, or a source and domain pair) and alerts when a count crosses its threshold.
- **engine.py** loads `config.yaml`, skips allowlisted sources, runs every detector on every event, and writes alerts to the store and the console.
- **web.py** serves the dashboard and a JSON API at `/api/alerts`.

## Design decisions

- **Windows use packet timestamps, not the system clock.** Replaying a capture gives the same alerts as watching it live, and the tests are deterministic.
- **Each alert has a cooldown.** After an alert, the same detector stays quiet for that key for 60 seconds. Without this, one port scan produces hundreds of identical alerts and buries everything else.
- **SYN floods are counted per service, not per host.** A fast port scan also sends hundreds of SYNs to one host, but spreads them across ports. Keying on host and port lets each attack trigger only its own detector.
- **DNS tunneling needs two signals.** A query must look suspicious (a long label, or high Shannon entropy) and there must be at least 10 unique ones to the same domain. One odd CDN hostname doesn't fire it.
- **Alert text from the network is treated as hostile.** DNS names and other fields are controlled by whoever sent the traffic. The dashboard relies on Jinja's auto-escaping so a crafted query name can't inject script, and a test checks for it. SQL is always parameterized.
- **The dashboard binds to 127.0.0.1** by default, so it isn't reachable from the network unless you choose to expose it.
- **The anomaly cutoff comes from the data.** Training records a threshold just below the lowest score any normal sample received, so traffic that resembles the baseline never alerts. Sources with fewer than 10 packets in a window are skipped, because five features from two packets are noise.

## Tuning

All thresholds are in `config.yaml`. The defaults suit a home or small-office network. On a busy network, raise the thresholds and add your scanners, monitoring servers, and DNS resolvers to `allowlist`.

## Tests

```bash
python -m pytest
```

18 tests cover each detector's positive and negative cases, the allowlist, the full replay pipeline, the anomaly model's false-alarm behavior, and dashboard escaping.

## Limitations

- **Encrypted traffic:** It sees connection patterns, not contents. Brute force is inferred from repeated connections; it can't see failed logins inside SSH or RDP.
- **Slow attacks get through.** A scan that sends one probe every few seconds never fills the 10-second window. There's a test that documents this on purpose. The anomaly model also skips sources below 10 packets per window, so it misses the same low-and-slow traffic.
- **IPv4 only**, single process, no packet reassembly.
- **Base domains are approximated** as the last two labels, which is wrong for suffixes like `.co.uk`.
- **The anomaly model is only as good as its baseline.** A baseline recorded while an attacker was present teaches the model the attack is normal. Isolation Forest scores also flatten out beyond the range of the training data, so very extreme traffic scores about the same as moderately unusual traffic. The model is saved as a pickle, so only load models you trained yourself.

This is a learning project, not a replacement for Suricata or Zeek.

## Rebuild notes (December 2026)

The 2025 version worked but mixed capture, detection, and the web interface together, and had no tests. The rebuild:

- separated capture, detection, storage, and display so each part can be tested on its own
- added the synthetic sample generator, so every detector can be demonstrated safely
- added DNS tunneling and ICMP sweep detection and the ATT&CK mapping
- found two real problems through testing:
  - a fast port scan also set off the SYN flood alert; fixed by keying floods on host and port
  - the first anomaly model flagged every spoofed address in a flood one at a time (241 alerts on one capture) and raised false alarms on clean traffic; fixed with a minimum packet count and a cutoff derived from the baseline. It now raises no false alarms across 1,088 windows of fresh clean traffic

## License

MIT
