"""Tests for the WOL test: Wake-on-LAN magic packets reaching the port."""
import csv
import json
import tempfile
from pathlib import Path
from uuid import uuid4

from scapy.all import Ether, IP, UDP, Raw

from ptnetinspector.utils.cli import ptjsonlib_object
from ptnetinspector.utils.path import get_csv_path, set_current_interface
from ptnetinspector.vulnerability import Vulnerability

WOL_CODE = "PTV-NET-WOL-MISCONF"
SCANNER_MAC = "aa:aa:aa:aa:aa:aa"
SENDER_MAC = "00:50:79:66:68:01"
TARGET_MAC = "02:42:ac:11:00:2a"
OTHER_MAC = "ff:00:ff:00:20:21"


class SimpleIPVer:
    def __init__(self, ipv4=True, ipv6=True):
        self.ipv4 = ipv4
        self.ipv6 = ipv6


def _line(packet):
    return " ".join(packet.show(dump=True).replace("\r", "").replace("\n", " ").split())


def _payload(target):
    return b"\xff" * 6 + bytes.fromhex(target.replace(":", "")) * 16


def _ethertype(sender, target):
    return sender, Ether(src=sender, dst="ff:ff:ff:ff:ff:ff", type=0x0842) / Raw(load=_payload(target))


def _udp(sender, target, port=9):
    return sender, (
        Ether(src=sender, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="172.16.10.10", dst="255.255.255.255") / UDP(sport=40000, dport=port)
        / Raw(load=_payload(target))
    )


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
        vuln.store_wol_vulnerability()

        net_rows = []
        if net_vuln_file.exists():
            with open(net_vuln_file, newline="") as handle:
                net_rows = [r for r in csv.DictReader(handle) if r["Code"] == WOL_CODE]
        result = None
        if results_file.exists():
            result = json.load(open(results_file)).get("WOL")
        vulns = ptjsonlib_object.json_object["results"]["vulnerabilities"]
        logs = ptjsonlib_object.json_object["results"].get("log", "")
        return net_rows, result, vulns, logs


def test_ethertype_magic_packet_is_a_finding():
    net_rows, result, vulns, _ = _run([_ethertype(SENDER_MAC, TARGET_MAC)])
    assert net_rows and net_rows[0]["Label"] == "1"
    assert [v["vulnCode"] for v in vulns] == [WOL_CODE]
    assert TARGET_MAC.upper() in json.dumps(vulns)
    assert result["label"] == 1
    assert result["sentence"] == "Wake-on-LAN magic packets reach the port (1 target MAC)"
    assert result["table"]["rows"] == [[SENDER_MAC.upper(), TARGET_MAC.upper(), "EtherType 0x0842"]]


def test_udp_magic_packets_on_port_7_and_9():
    _, result, _, _ = _run([
        _udp(SENDER_MAC, TARGET_MAC, 9),
        _udp(SENDER_MAC, OTHER_MAC, 7),
    ])
    assert result["label"] == 1
    assert "(2 target MACs)" in result["sentence"]
    transports = {row[1]: row[2] for row in result["table"]["rows"]}
    assert transports == {TARGET_MAC.upper(): "UDP 9", OTHER_MAC.upper(): "UDP 7"}


def test_repeated_packets_are_counted_once_per_target():
    _, result, vulns, _ = _run([_ethertype(SENDER_MAC, TARGET_MAC)] * 3)
    assert result["details"] == ["3 magic packets heard"]
    assert len(result["table"]["rows"]) == 1
    assert "3x" in json.dumps(vulns)


def test_no_magic_packet_is_not_vulnerable():
    net_rows, result, vulns, _ = _run([
        (SENDER_MAC, Ether(src=SENDER_MAC, dst="ff:ff:ff:ff:ff:ff") / IP(src="172.16.10.10", dst="255.255.255.255") / UDP(sport=68, dport=67)),
    ])
    assert net_rows and net_rows[0]["Label"] == "0"
    assert vulns == []
    assert result["label"] == 0
    assert result["sentence"] == "No Wake-on-LAN magic packet heard on the port"


def test_magic_payload_on_other_port_or_broken_is_ignored():
    broken = Ether(src=SENDER_MAC, dst="ff:ff:ff:ff:ff:ff", type=0x0842) / Raw(load=_payload(TARGET_MAC)[:60])
    net_rows, _, vulns, _ = _run([
        _udp(SENDER_MAC, TARGET_MAC, 4000),
        (SENDER_MAC, broken),
    ])
    assert net_rows[0]["Label"] == "0"
    assert vulns == []


def test_scanner_own_magic_packets_are_ignored():
    net_rows, _, vulns, _ = _run([_ethertype(SCANNER_MAC, TARGET_MAC)])
    assert net_rows[0]["Label"] == "0"
    assert vulns == []


def test_json_with_and_without_finding():
    _, _, vulns, logs = _run([_ethertype(SENDER_MAC, TARGET_MAC)])
    assert [v["vulnCode"] for v in vulns] == [WOL_CODE]
    assert logs
    _, _, clean, logs = _run([])
    assert clean == []
    assert logs


def test_unselected_code_writes_no_result():
    net_rows, result, vulns, logs = _run([_ethertype(SENDER_MAC, TARGET_MAC)], target_codes={"WOL-PROBE"})
    assert net_rows == []
    assert result is None
    assert vulns == []
    assert not logs
