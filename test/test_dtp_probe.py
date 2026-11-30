"""Tests for the DTP-PROBE test: a port that switches to a trunk after a DTP
desirable frame."""
import csv
import json
import tempfile
from pathlib import Path
from uuid import uuid4

from scapy.all import Ether, Dot1Q, IP, Raw

from ptnetinspector.utils.cli import ptjsonlib_object
from ptnetinspector.utils.path import get_csv_path, set_current_interface
from ptnetinspector.vulnerability import Vulnerability

DTP_PROBE_CODE = "PTV-NET-DTP-PROBE-MISCONF"
SCANNER_MAC = "aa:aa:aa:aa:aa:aa"
SWITCH_MAC = "00:11:22:33:44:55"


class SimpleIPVer:
    def __init__(self, ipv4=True, ipv6=True):
        self.ipv4 = ipv4
        self.ipv6 = ipv6


def _line(packet):
    return " ".join(packet.show(dump=True).replace("\r", "").replace("\n", " ").split())


def _tagged_data(vlan=20):
    return Ether(src=SWITCH_MAC) / Dot1Q(vlan=vlan, type=0x0800) / IP(src="172.16.20.2", dst="172.16.20.1")


def _tagged_control(vlan):
    return Ether(src=SWITCH_MAC) / Dot1Q(vlan=vlan, type=0x010b) / Raw(load=b"\x00" * 4)


def _untagged():
    return Ether(src=SWITCH_MAC) / IP(src="172.16.10.2", dst="172.16.10.1")


def _run(packets, smac=SCANNER_MAC, target_codes=None):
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
            mode=["a"],
            ipver=SimpleIPVer(),
            smac=smac,
            network="",
            prefix_len=64,
            rpref=0,
            dns=[],
            target_codes=target_codes,
            vulnerability_file=str(vuln_file),
        )
        vuln.store_dtp_probe_vulnerability()

        net_rows = []
        if net_vuln_file.exists():
            with open(net_vuln_file, newline="") as handle:
                net_rows = [r for r in csv.DictReader(handle) if r["Code"] == DTP_PROBE_CODE]
        result = None
        if results_file.exists():
            result = json.load(open(results_file)).get("DTP-PROBE")
        vulns = [v["vulnCode"] for v in ptjsonlib_object.json_object["results"]["vulnerabilities"]]
        return net_rows, result, vulns


def test_tagged_data_is_a_finding():
    net_rows, result, vulns = _run([(SWITCH_MAC, _tagged_data())])
    assert any(r["Label"] == "1" for r in net_rows)
    assert result["label"] == 1
    assert "trunk" in result["sentence"]
    assert vulns == [DTP_PROBE_CODE]


def test_two_tagged_vlans_is_a_finding():
    _, result, vulns = _run([(SWITCH_MAC, _tagged_control(10)), (SWITCH_MAC, _tagged_control(20))])
    assert result["label"] == 1
    assert vulns == [DTP_PROBE_CODE]


def test_untagged_traffic_is_not_a_finding():
    _, result, vulns = _run([(SWITCH_MAC, _untagged())])
    assert result["label"] == 0
    assert vulns == []


def test_no_traffic_is_na():
    _, result, vulns = _run([])
    assert result["label"] == 2
    assert vulns == []


def test_scanner_frames_are_ignored():
    _, result, vulns = _run([(SCANNER_MAC, _tagged_data())])
    assert result["label"] == 2
    assert vulns == []


def test_not_selected_code_writes_nothing():
    net_rows, result, vulns = _run([(SWITCH_MAC, _tagged_data())], target_codes={"DTP"})
    assert net_rows == []
    assert result is None
    assert vulns == []
