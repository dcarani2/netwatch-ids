"""Command-line interface: python -m netwatch <command>."""
from __future__ import annotations

import argparse
import sys

from .engine import Engine, load_config
from .store import AlertStore


def cmd_samples(args):
    from .samples import generate
    for name, path in generate(args.out).items():
        print(f"wrote {path}")


def cmd_replay(args):
    from .capture import read_pcap
    cfg = load_config(args.config)
    store = AlertStore(args.db or cfg.get("database", "alerts.db"))
    engine = Engine(cfg, store)
    alerts = engine.run(read_pcap(args.pcap))
    print(f"\n{engine.packets} packets analyzed, {len(alerts)} alerts")


def cmd_live(args):
    from .capture import live
    cfg = load_config(args.config)
    store = AlertStore(args.db or cfg.get("database", "alerts.db"))
    engine = Engine(cfg, store)
    print(f"capturing on {args.iface or 'default interface'} (Ctrl+C to stop)")
    try:
        live(args.iface, engine.handle, args.filter)
    except PermissionError:
        sys.exit("live capture needs admin/root rights (and Npcap on Windows)")
    except KeyboardInterrupt:
        pass
    finally:
        engine.finish()
        print(f"\n{engine.packets} packets analyzed, {len(engine.alerts)} alerts")


def cmd_train(args):
    from .capture import read_pcap
    from .detectors.anomaly import train
    n = train(read_pcap(args.pcap), args.model, args.bucket)
    print(f"trained on {n} samples, saved {args.model}")


def cmd_dashboard(args):
    from .web import create_app
    cfg = load_config(args.config)
    app = create_app(args.db or cfg.get("database", "alerts.db"))
    app.run(host=args.host, port=args.port, debug=False)


def main(argv=None):
    p = argparse.ArgumentParser(prog="netwatch", description="Small network intrusion detection system")
    p.add_argument("-c", "--config", default="config.yaml")
    p.add_argument("--db", help="alert database (overrides config)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("samples", help="generate synthetic pcaps for demos")
    s.add_argument("--out", default="samples")
    s.set_defaults(func=cmd_samples)

    s = sub.add_parser("replay", help="analyze a pcap file")
    s.add_argument("pcap")
    s.set_defaults(func=cmd_replay)

    s = sub.add_parser("live", help="capture from a network interface")
    s.add_argument("-i", "--iface", help="interface name (default: system default)")
    s.add_argument("-f", "--filter", help='BPF filter, e.g. "not port 22"')
    s.set_defaults(func=cmd_live)

    s = sub.add_parser("train", help="train the anomaly model on normal traffic")
    s.add_argument("pcap")
    s.add_argument("--model", default="model.joblib")
    s.add_argument("--bucket", type=float, default=10, help="bucket size in seconds")
    s.set_defaults(func=cmd_train)

    s = sub.add_parser("dashboard", help="serve the alert dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=5000)
    s.set_defaults(func=cmd_dashboard)

    args = p.parse_args(argv)
    args.func(args)
