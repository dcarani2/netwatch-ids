"""End-to-end: generate sample pcaps, replay them, check the dashboard."""
import pytest

from netwatch.capture import read_pcap
from netwatch.engine import Engine, load_config
from netwatch.events import Alert
from netwatch.samples import generate
from netwatch.store import AlertStore
from netwatch.web import create_app


@pytest.fixture(scope="module")
def samples(tmp_path_factory):
    return generate(str(tmp_path_factory.mktemp("pcaps")))


@pytest.fixture
def cfg():
    return load_config("config.yaml")


def test_clean_traffic_raises_nothing(samples, cfg):
    assert Engine(cfg, quiet=True).run(read_pcap(samples["benign"])) == []


@pytest.mark.parametrize("scenario", ["port_scan", "syn_flood", "brute_force", "icmp_sweep", "dns_tunnel"])
def test_each_attack_raises_exactly_its_alert(samples, cfg, scenario):
    alerts = Engine(cfg, quiet=True).run(read_pcap(samples[scenario]))
    assert [a.detector for a in alerts] == [scenario]


def test_anomaly_model_quiet_on_clean_and_flags_scanner(samples, cfg, tmp_path):
    from netwatch.detectors.anomaly import train
    model = str(tmp_path / "model.joblib")
    train(read_pcap(samples["baseline"]), model)
    cfg["detectors"]["anomaly"] = {"enabled": True, "model_path": model}
    assert Engine(cfg, quiet=True).run(read_pcap(samples["benign"])) == []
    flagged = {a.src for a in Engine(cfg, quiet=True).run(read_pcap(samples["mixed"]))
               if a.detector == "anomaly"}
    assert "10.0.0.66" in flagged


def test_dashboard_escapes_attacker_controlled_text(tmp_path):
    db = str(tmp_path / "a.db")
    AlertStore(db).add(Alert(0, "dns_tunnel", "high", "10.0.0.31", "evil.example",
                             "<script>alert(1)</script>", "T1071.004"))
    client = create_app(db).test_client()
    page = client.get("/").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert client.get("/?severity=bogus").status_code == 400
    assert client.get("/api/alerts").get_json()[0]["detector"] == "dns_tunnel"
