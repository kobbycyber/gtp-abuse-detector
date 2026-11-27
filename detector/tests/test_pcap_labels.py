import json
import subprocess
import sys
from pathlib import Path

import pytest
from scapy.all import Ether, IP, UDP, wrpcap


@pytest.fixture
def benign_pcap(tmp_path):
    capture = tmp_path / "benign.pcap"
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.1", dst="192.0.2.2")
        / UDP(sport=10000, dport=10001)
    )
    wrpcap(str(capture), packet)
    return capture


def run_pcap(capture, tmp_path, labels_text=None):
    detector = Path(__file__).resolve().parents[1] / "gtpu_detector.py"
    metrics = tmp_path / "metrics.json"
    command = [
        sys.executable, str(detector), "pcap", "--file", str(capture), "--metrics-out", str(metrics)
    ]
    if labels_text is not None:
        labels_file = tmp_path / "labels.json"
        labels_file.write_text(labels_text, encoding="utf-8")
        command.extend(["--labels", str(labels_file)])
    return subprocess.run(command, capture_output=True, text=True), metrics


@pytest.mark.parametrize("labels_text", [None, "[false]"])
def test_pcap_writes_metrics_for_valid_inputs(benign_pcap, tmp_path, labels_text):
    result, metrics = run_pcap(benign_pcap, tmp_path, labels_text)

    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report == json.loads(metrics.read_text(encoding="utf-8"))
    assert report["packets_seen"] == 1
    if labels_text is None:
        assert "classification" not in report
    else:
        assert report["classification"]["tn"] == 1


@pytest.mark.parametrize(
    ("labels_text", "diagnostic"),
    [
        ("[]", "more packets than the 0 labels supplied"),
        ("[false, false]", "PCAP packet count (1) differs from the supplied label count (2)"),
        ('["false"]', "JSON list of booleans"),
        ("[0]", "JSON list of booleans"),
        ("{}", "JSON list of booleans"),
        ("[", "Cannot read the labels file"),
    ],
)
def test_pcap_rejects_invalid_labels_without_metrics(benign_pcap, tmp_path, labels_text, diagnostic):
    result, metrics = run_pcap(benign_pcap, tmp_path, labels_text)

    assert result.returncode != 0
    assert diagnostic in result.stderr
    assert not result.stdout
    assert not metrics.exists()
