"""Tests for the DTP test: a port that negotiates trunking with DTP."""
import csv
import json
import tempfile
from pathlib import Path
from uuid import uuid4

from scapy.all import Ether, LLC, SNAP, Raw

from ptnetinspector.utils.cli import ptjsonlib_object
from ptnetinspector.utils.path import get_csv_path, set_current_interface
from ptnetinspector.vulnerability import Vulnerability

DTP_CODE = "PTV-NET-DTP-MISCONF"
SCANNER_MAC = "aa:aa:aa:aa:aa:aa"
SWITCH_MAC = "00:11:22:33:44:55"


class SimpleIPVer:
    def __init__(self, ipv4=True, ipv6=True):
        self.ipv4 = ipv4
        self.ipv6 = ipv6


def _line(packet):
    return " ".join(packet.show(dump=True).replace("\r", "").replace("\n", " ").split())


def _dtp(status_byte, domain=b"", src=SWITCH_MAC):
    payload = b"\x01"
    if domain is not None:
        dom = domain + b"\x00"
        payload += b"\x00\x01" + (len(dom) + 4).to_bytes(2, "big") + dom
    payload += b"\x00\x02" + (1 + 4).to_bytes(2, "big") + bytes([status_byte])
    return Ether(dst="01:00:0c:cc:cc:cc", src=src) / LLC() / SNAP(OUI=0x00000c, code=0x2004) / Raw(load=payload)


def _corrupt_dtp():
    return Ether(dst="01:00:0c:cc:cc:cc", src=SWITCH_MAC) / LLC() / SNAP(OUI=0x00000c, code=0x2004) / Raw(load=b"\x01\x00\x02\x00\x01")


def _other():
    return Ether(src=SWITCH_MAC) / Raw(load=b"hello world")


def _run(packets=(), target_codes=None, smac=SCANNER_MAC):
    with tempfile.TemporaryDirectory() as tmpdir:
        vuln_file = Path(tmpdir) / "vulnerability.csv"
        interface = f"testif-{uuid4().hex[:8]}"
        set_current_interface(interface)
        ptjsonlib_object.__init__()
        net_vuln_file = Path(get_csv_path("vulnerability_net.csv"))
        if net_vuln_file.exists():
            net_vuln_file.unlink()
        results_file = Path(get_csv_path("test_results.json"))
        if results_file.exists():
            results_file.unlink()

        time_file = Path(get_csv_path("time_all.csv"))
        time_file.parent.mkdir(parents=True, exist_ok=True)
        with open(time_file, "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["time", "MAC", "packet"])
            writer.writeheader()
            for mac, packet in packets:
                writer.writerow({"time": "0", "MAC": mac, "packet": _line(packet)})

        vuln = Vulnerability(
            interface=interface,
            mode=["p"],
            ipver=SimpleIPVer(),
            smac=smac,
            network="",
            prefix_len=64,
            rpref=0,
            dns=[],
            target_codes=target_codes,
            vulnerability_file=str(vuln_file),
        )
        vuln.store_dtp_vulnerability()

        net_rows = []
        if net_vuln_file.exists():
            with open(net_vuln_file, newline="") as handle:
                net_rows = [r for r in csv.DictReader(handle) if r["Code"] == DTP_CODE]
        result = None
        if results_file.exists():
            result = json.load(open(results_file)).get("DTP")
        vulns = [v["vulnCode"] for v in ptjsonlib_object.json_object["results"]["vulnerabilities"]]
        return net_rows, result, vulns


def test_desirable_is_a_finding():
    net_rows, result, vulns = _run([(SWITCH_MAC, _dtp(0x03))])
    assert any(r["Label"] == "1" for r in net_rows)
    assert result["label"] == 1
    assert "negotiates trunking" in result["sentence"]
    assert vulns == [DTP_CODE]


def test_auto_is_a_finding():
    _, result, vulns = _run([(SWITCH_MAC, _dtp(0x04))])
    assert result["label"] == 1
    assert vulns == [DTP_CODE]


def test_domain_appears_in_poc():
    _run([(SWITCH_MAC, _dtp(0x03, domain=b"LAB"))])
    pocs = [v.get("poc", "") for v in ptjsonlib_object.json_object["results"]["vulnerabilities"]]
    assert any("LAB" in p for p in pocs)


def test_on_is_not_a_finding():
    _, result, vulns = _run([(SWITCH_MAC, _dtp(0x01))])
    assert result["label"] == 0
    assert vulns == []


def test_fixed_trunk_is_not_a_finding():
    _, result, vulns = _run([(SWITCH_MAC, _dtp(0x81))])
    assert result["label"] == 0
    assert vulns == []


def test_non_dtp_traffic_is_not_a_finding():
    _, result, vulns = _run([(SWITCH_MAC, _other())])
    assert result["label"] == 0
    assert vulns == []


def test_no_traffic_is_na():
    _, result, vulns = _run([])
    assert result["label"] == 2
    assert vulns == []


def test_scanner_frames_are_ignored():
    _, result, vulns = _run([(SCANNER_MAC, _dtp(0x03, src=SCANNER_MAC))])
    assert result["label"] == 2
    assert vulns == []


def test_corrupt_frame_does_not_crash():
    _, result, vulns = _run([(SWITCH_MAC, _corrupt_dtp())])
    assert result["label"] == 0
    assert vulns == []


def test_not_selected_code_writes_nothing():
    net_rows, result, vulns = _run([(SWITCH_MAC, _dtp(0x03))], target_codes={"TRUNK"})
    assert net_rows == []
    assert result is None
    assert vulns == []
