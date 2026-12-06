"""Tests for the ARP-SCAN test: host identification with an active ARP sweep."""
import csv
import ipaddress
import json
import tempfile
from pathlib import Path
from uuid import uuid4

from scapy.all import ARP, Ether, IP, UDP

from ptnetinspector.send import send as send_module
from ptnetinspector.send.send import Send
from ptnetinspector.utils.cli import ptjsonlib_object
from ptnetinspector.utils.path import get_csv_path, set_current_interface
from ptnetinspector.vulnerability import Vulnerability

ARP_SCAN_CODE = "PTV-NET-IDENT-ACTIVE-ARP"
SCANNER_MAC = "aa:aa:aa:aa:aa:aa"
SCANNER_IP = "172.16.10.200"
GATEWAY_MAC = "00:00:0c:07:ac:01"
HOST_MAC = "00:50:79:66:68:01"
OTHER_MAC = "00:50:79:66:68:02"


class SimpleIPVer:
    def __init__(self, ipv4=True, ipv6=True):
        self.ipv4 = ipv4
        self.ipv6 = ipv6


def _line(packet):
    return " ".join(packet.show(dump=True).replace("\r", "").replace("\n", " ").split())


def _reply(mac, ip, dst=SCANNER_MAC):
    return mac, Ether(src=mac, dst=dst) / ARP(op=2, hwsrc=mac, psrc=ip, hwdst=dst, pdst=SCANNER_IP)


def _broadcast(mac, ip):
    return mac, Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src=ip, dst="255.255.255.255") / UDP(sport=68, dport=67)


def _run(packets, network="172.16.10.0/24", targets=253, scanned=True, smac=SCANNER_MAC, target_codes=None):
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

        with open(get_csv_path("role_node.csv"), "w", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["MAC", "Device_Number", "Role"])
            writer.writerow([GATEWAY_MAC, "1", "Router"])

        scan_file = Path(get_csv_path("arp_scan.csv"))
        if scanned:
            with open(scan_file, "w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=["network", "targets"])
                writer.writeheader()
                writer.writerow({"network": network, "targets": targets})
        elif scan_file.exists():
            scan_file.unlink()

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
        vuln.store_arp_scan_vulnerability()

        net_rows = []
        if net_vuln_file.exists():
            with open(net_vuln_file, newline="") as handle:
                net_rows = [r for r in csv.DictReader(handle) if r["Code"] == ARP_SCAN_CODE]
        result = None
        if results_file.exists():
            result = json.load(open(results_file)).get("ARP-SCAN")
        vulns = ptjsonlib_object.json_object["results"]["vulnerabilities"]
        logs = ptjsonlib_object.json_object["results"].get("log", "")
        return net_rows, result, vulns, logs


def test_host_besides_gateway_is_a_finding():
    net_rows, result, vulns, _ = _run([
        _reply(GATEWAY_MAC, "172.16.10.1"),
        _reply(HOST_MAC, "172.16.10.10"),
        _broadcast(HOST_MAC, "172.16.10.10"),
    ])
    assert net_rows and net_rows[0]["Label"] == "1"
    assert [v["vulnCode"] for v in vulns] == [ARP_SCAN_CODE]
    assert "172.16.10.10" in json.dumps(vulns)
    assert result["label"] == 1
    assert "1 found, 0 silent" in result["sentence"]


def test_silent_host_is_marked():
    net_rows, result, vulns, _ = _run([
        _reply(GATEWAY_MAC, "172.16.10.1"),
        _reply(HOST_MAC, "172.16.10.10"),
        _reply(OTHER_MAC, "172.16.10.11"),
        _broadcast(OTHER_MAC, "172.16.10.11"),
    ])
    assert net_rows[0]["Label"] == "1"
    assert "2 found, 1 silent" in result["sentence"]
    silent = {row[1]: row[5] for row in result["table"]["rows"]}
    assert silent[HOST_MAC.upper()] == "yes"
    assert silent[OTHER_MAC.upper()] == "no"
    poc = json.dumps(vulns)
    assert "silent" in poc


def test_only_gateway_is_not_vulnerable():
    net_rows, result, vulns, _ = _run([_reply(GATEWAY_MAC, "172.16.10.1")])
    assert net_rows and net_rows[0]["Label"] == "0"
    assert vulns == []
    assert result["label"] == 0


def test_proxy_arp_gateway_counts_as_gateway():
    net_rows, _, vulns, _ = _run([
        _reply(GATEWAY_MAC, "172.16.10.1"),
        _reply(GATEWAY_MAC, "172.16.10.10"),
    ])
    assert net_rows[0]["Label"] == "0"
    assert vulns == []


def test_no_answer_is_not_applicable():
    net_rows, result, vulns, _ = _run([])
    assert net_rows and net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "not even the gateway" in result["sentence"]


def test_no_ipv4_address_is_not_applicable():
    net_rows, result, vulns, _ = _run([], network="", targets=0)
    assert net_rows[0]["Label"] == "2"
    assert "No IPv4 address" in result["sentence"]
    net_rows, result, _, _ = _run([], scanned=False)
    assert net_rows[0]["Label"] == "2"
    assert "No IPv4 address" in result["sentence"]


def test_replies_not_for_scanner_and_outside_subnet_are_ignored():
    net_rows, _, vulns, _ = _run([
        _reply(GATEWAY_MAC, "172.16.10.1"),
        _reply(HOST_MAC, "172.16.10.10", dst="bb:bb:bb:bb:bb:bb"),
        _reply(OTHER_MAC, "10.0.0.5"),
    ])
    assert net_rows[0]["Label"] == "0"
    assert vulns == []


def test_scanner_frames_are_ignored():
    net_rows, _, _, _ = _run([_reply(SCANNER_MAC, SCANNER_IP, dst=SCANNER_MAC)])
    assert net_rows[0]["Label"] == "2"


def test_json_with_and_without_finding():
    _, _, vulns, logs = _run([_reply(GATEWAY_MAC, "172.16.10.1"), _reply(HOST_MAC, "172.16.10.10")])
    assert [v["vulnCode"] for v in vulns] == [ARP_SCAN_CODE]
    assert logs
    _, _, clean, logs = _run([_reply(GATEWAY_MAC, "172.16.10.1")])
    assert clean == []
    assert logs


def test_unselected_code_writes_no_result():
    net_rows, result, vulns, logs = _run(
        [_reply(GATEWAY_MAC, "172.16.10.1"), _reply(HOST_MAC, "172.16.10.10")],
        target_codes={"FHRP"},
    )
    assert net_rows == []
    assert result is None
    assert vulns == []
    assert not logs


def test_scan_network_is_bounded(monkeypatch):
    def fake(address, netmask):
        monkeypatch.setattr(
            send_module.netifaces, "ifaddresses",
            lambda _: {send_module.netifaces.AF_INET: [{"addr": address, "netmask": netmask}]},
        )
        return Send._arp_scan_network("eth9")

    assert fake("172.16.10.200", "255.255.255.0") == ("172.16.10.200", ipaddress.ip_network("172.16.10.0/24"))
    assert fake("10.0.5.7", "255.255.252.0") == ("10.0.5.7", ipaddress.ip_network("10.0.4.0/22"))
    assert fake("10.20.30.40", "255.0.0.0") == ("10.20.30.40", ipaddress.ip_network("10.20.30.0/24"))
    monkeypatch.setattr(send_module.netifaces, "ifaddresses", lambda _: {})
    assert Send._arp_scan_network("eth9") == (None, None)
