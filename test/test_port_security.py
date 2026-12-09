"""Tests for the PORT-SECURITY test: MAC address limit on an access port."""
import csv
import json
import tempfile
from pathlib import Path
from uuid import uuid4

from ptnetinspector.utils.cli import ptjsonlib_object
from ptnetinspector.utils.path import get_csv_path, set_current_interface
from ptnetinspector.vulnerability import Vulnerability

PORT_SECURITY_CODE = "PTV-NET-PORTSEC-MISCONF"
SCANNER_MAC = "aa:aa:aa:aa:aa:aa"
BASE_ID = 0x7000


class SimpleIPVer:
    def __init__(self, ipv4=True, ipv6=False):
        self.ipv4 = ipv4
        self.ipv6 = ipv6


def _reply_line(icmp_id):
    return (
        "###[ Ethernet ]### dst = 02:00:01:00:00:01 src = cc:cc:cc:cc:cc:cc type = IPv4 "
        "###[ IP ]### version = 4 id = 1 proto = icmp src = 172.16.10.1 dst = 172.16.10.200 "
        f"###[ ICMP ]### type = echo-reply code = 0 chksum = 0x0 id = {hex(icmp_id)} seq = 0x1"
    )


def _run(baseline=True, probe_hits=0, probes=6, write=True, target_codes=None, mode=None):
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

        probe_file = Path(get_csv_path("port_security.csv"))
        time_all_file = Path(get_csv_path("time_all.csv"))
        if write:
            probe_file.parent.mkdir(parents=True, exist_ok=True)
            with open(probe_file, "w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=["role", "mac", "icmp_id"])
                writer.writeheader()
                writer.writerow({"role": "baseline", "mac": SCANNER_MAC, "icmp_id": BASE_ID})
                for index in range(1, probes + 1):
                    writer.writerow({"role": "probe", "mac": "02:00:01:00:00:%02x" % index, "icmp_id": BASE_ID + index})
            answered = []
            if baseline:
                answered.append(BASE_ID)
            answered.extend(BASE_ID + index for index in range(1, probe_hits + 1))
            with open(time_all_file, "w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=["time", "MAC", "packet"])
                writer.writeheader()
                for icmp_id in answered:
                    writer.writerow({"time": "2026-01-01 00:00:00", "MAC": "cc:cc:cc:cc:cc:cc", "packet": _reply_line(icmp_id)})
        else:
            if probe_file.exists():
                probe_file.unlink()
            if time_all_file.exists():
                time_all_file.unlink()

        vuln = Vulnerability(
            interface=interface,
            mode=mode or ["a"],
            ipver=SimpleIPVer(),
            smac=SCANNER_MAC,
            network="",
            prefix_len=64,
            rpref=0,
            dns=[],
            target_codes=target_codes,
            vulnerability_file=str(vuln_file),
        )
        vuln.store_port_security_vulnerability()

        net_rows = []
        if net_vuln_file.exists():
            with open(net_vuln_file, newline="") as handle:
                net_rows = [r for r in csv.DictReader(handle) if r["Code"] == PORT_SECURITY_CODE]
        result = None
        if results_file.exists():
            result = json.load(open(results_file)).get("PORT-SECURITY")
        vulns = ptjsonlib_object.json_object["results"]["vulnerabilities"]
        logs = ptjsonlib_object.json_object["results"].get("log", "")
        return net_rows, result, vulns, logs


def test_many_answered_macs_is_a_finding():
    net_rows, result, vulns, _ = _run(baseline=True, probe_hits=5)
    assert net_rows and net_rows[0]["Label"] == "1"
    assert [v["vulnCode"] for v in vulns] == [PORT_SECURITY_CODE]
    assert result["label"] == 1
    assert "does not limit" in result["sentence"]


def test_limited_macs_is_not_vulnerable():
    net_rows, result, vulns, _ = _run(baseline=True, probe_hits=0)
    assert net_rows and net_rows[0]["Label"] == "0"
    assert vulns == []
    assert result["label"] == 0
    assert "limits the number" in result["sentence"]


def test_one_answered_mac_is_not_vulnerable():
    net_rows, _, vulns, _ = _run(baseline=True, probe_hits=1)
    assert net_rows[0]["Label"] == "0"
    assert vulns == []


def test_no_baseline_is_not_applicable():
    net_rows, result, vulns, _ = _run(baseline=False, probe_hits=4)
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "cannot be determined" in result["sentence"]
    net_rows, _, _, _ = _run(write=False)
    assert net_rows[0]["Label"] == "2"


def test_borderline_two_is_not_applicable():
    net_rows, result, vulns, _ = _run(baseline=True, probe_hits=2)
    assert net_rows[0]["Label"] == "2"
    assert vulns == []


def test_json_with_and_without_finding():
    _, _, vulns, logs = _run(baseline=True, probe_hits=6)
    assert [v["vulnCode"] for v in vulns] == [PORT_SECURITY_CODE]
    assert logs
    _, _, clean, logs = _run(baseline=True, probe_hits=0)
    assert clean == []
    assert logs


def test_unselected_code_writes_no_result():
    net_rows, result, vulns, _ = _run(baseline=True, probe_hits=5, target_codes={"WOL"})
    assert net_rows == []
    assert result is None
    assert vulns == []
