"""Tests for the 4-IP-SOURCE-GUARD and 6-IP-SOURCE-GUARD tests: spoofed source addresses on an access port."""
import csv
import json
import tempfile
from pathlib import Path
from uuid import uuid4

from ptnetinspector.utils.cli import ptjsonlib_object
from ptnetinspector.utils.path import get_csv_path, set_current_interface
from ptnetinspector.vulnerability import Vulnerability

SCANNER_MAC = "aa:aa:aa:aa:aa:aa"
GATEWAY_MAC = "cc:cc:cc:cc:cc:cc"
STANDBY_MAC = "dd:dd:dd:dd:dd:dd"
OWN = {"4": "172.16.10.200", "6": "2001:db8:10::200"}
GATEWAY = {"4": "172.16.10.254", "6": "fe80::254"}
SPOOFED = {
    "4": ["172.16.10.253", "172.16.10.252", "172.16.10.251"],
    "6": ["2001:db8:10::a1", "2001:db8:10::a2", "2001:db8:10::a3"],
}
BASE_ID = {"4": 0x7100, "6": 0x7200}
BASE_PORT = {"4": 61000, "6": 62000}


class SimpleIPVer:
    def __init__(self, ipv4=True, ipv6=False):
        self.ipv4 = ipv4
        self.ipv6 = ipv6


def _probe_rows(version, spoofed_count=3):
    rows = []
    addresses = [("baseline", OWN[version])] + [("spoofed", ip) for ip in SPOOFED[version][:spoofed_count]]
    for index, (role, address) in enumerate(addresses):
        rows.append({"role": role, "ip": address, "probe": "icmp", "id": BASE_ID[version] + index})
        for port_index, port in enumerate((443, 80, 22)):
            rows.append({"role": role, "ip": address, "probe": f"tcp/{port}", "id": BASE_PORT[version] + index * 10 + port_index})
    return rows


def _echo_reply(version, ident, mac=GATEWAY_MAC):
    if version == "4":
        return (
            f"###[ Ethernet ]### dst = {SCANNER_MAC} src = {mac} type = IPv4 "
            f"###[ IP ]### version = 4 proto = icmp src = {GATEWAY['4']} dst = {OWN['4']} "
            f"###[ ICMP ]### type = echo-reply code = 0 chksum = 0x0 id = {hex(ident)} seq = 0x1"
        )
    return (
        f"###[ Ethernet ]### dst = {SCANNER_MAC} src = {mac} type = IPv6 "
        f"###[ IPv6 ]### version = 6 nh = ICMPv6 src = {GATEWAY['6']} dst = {OWN['6']} "
        f"###[ ICMPv6 Echo Reply ]### type = Echo Reply code = 0 cksum = 0x0 id = {hex(ident)} seq = 0x1 data = b''"
    )


def _tcp_reply(version, port, flags, mac=GATEWAY_MAC):
    layer = "###[ IP ]### version = 4 proto = tcp" if version == "4" else "###[ IPv6 ]### version = 6 nh = TCP"
    return (
        f"###[ Ethernet ]### dst = {SCANNER_MAC} src = {mac} type = IPv{version} "
        f"{layer} src = {GATEWAY[version]} dst = {OWN[version]} "
        f"###[ TCP ]### sport = https dport = {port} seq = 0 ack = 1 dataofs = 5 reserved = 0 flags = {flags} window = 0"
    )


def _resolution(version, target, mac=GATEWAY_MAC, sender=None):
    if version == "4":
        return (
            f"###[ Ethernet ]### dst = ff:ff:ff:ff:ff:ff src = {mac} type = ARP "
            f"###[ ARP ]### hwtype = Ethernet (10Mb) ptype = IPv4 hwlen = 6 plen = 4 op = who-has "
            f"hwsrc = {mac} psrc = {sender or GATEWAY['4']} hwdst = 00:00:00:00:00:00 pdst = {target}"
        )
    return (
        f"###[ Ethernet ]### dst = 33:33:ff:00:00:a1 src = {mac} type = IPv6 "
        f"###[ IPv6 ]### version = 6 nh = ICMPv6 hlim = 255 src = {sender or GATEWAY['6']} dst = ff02::1:ff00:a1 "
        f"###[ ICMPv6 Neighbor Discovery - Neighbor Solicitation ]### type = Neighbor Solicitation code = 0 "
        f"cksum = 0x0 res = 0 tgt = {target}"
    )


def _run(version="4", packets=(), spoofed_count=3, write=True, target_codes=None, both=False):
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

        probe_file = Path(get_csv_path(f"ip_source_guard_v{version}.csv"))
        time_all_file = Path(get_csv_path("time_all.csv"))
        probe_file.parent.mkdir(parents=True, exist_ok=True)
        if write:
            with open(probe_file, "w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=["role", "ip", "probe", "id"])
                writer.writeheader()
                writer.writerows(_probe_rows(version, spoofed_count))
        elif probe_file.exists():
            probe_file.unlink()
        with open(time_all_file, "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["time", "MAC", "packet"])
            writer.writeheader()
            for packet in packets:
                writer.writerow({"time": "2026-01-01 00:00:00", "MAC": GATEWAY_MAC, "packet": packet})

        vuln = Vulnerability(
            interface=interface,
            mode=["a"],
            ipver=SimpleIPVer(ipv4=both or version == "4", ipv6=both or version == "6"),
            smac=SCANNER_MAC,
            network="",
            prefix_len=64,
            rpref=0,
            dns=[],
            target_codes=target_codes,
            vulnerability_file=str(vuln_file),
        )
        vuln.store_ip_source_guard_vulnerability()

        code = f"PTV-NET-{version}-IPSG-MISCONF"
        net_rows = []
        if net_vuln_file.exists():
            with open(net_vuln_file, newline="") as handle:
                net_rows = [r for r in csv.DictReader(handle) if r["Code"] == code]
        result = None
        if results_file.exists():
            result = json.load(open(results_file)).get(f"{version}-IP-SOURCE-GUARD")
        vulns = ptjsonlib_object.json_object["results"]["vulnerabilities"]
        logs = ptjsonlib_object.json_object["results"].get("log", "")
        return net_rows, result, vulns, logs


def _baseline(version):
    return _echo_reply(version, BASE_ID[version])


def test_gateway_resolving_a_spoofed_address_is_a_finding():
    for version in ("4", "6"):
        net_rows, result, vulns, _ = _run(version, [_baseline(version), _resolution(version, SPOOFED[version][1])])
        assert net_rows and net_rows[0]["Label"] == "1"
        assert [v["vulnCode"] for v in vulns] == [f"PTV-NET-{version}-IPSG-MISCONF"]
        assert result["label"] == 1
        assert "forwards packets with a spoofed source" in result["sentence"]
        assert SPOOFED[version][1] in json.dumps(vulns[0])


def test_reply_to_a_spoofed_probe_is_a_finding():
    for version in ("4", "6"):
        net_rows, _, vulns, _ = _run(version, [_baseline(version), _echo_reply(version, BASE_ID[version] + 2)])
        assert net_rows[0]["Label"] == "1"
        assert len(vulns) == 1


def test_resolution_from_a_standby_router_address_counts():
    net_rows, _, _, _ = _run("4", [
        _baseline("4"),
        _resolution("4", SPOOFED["4"][0], mac=STANDBY_MAC, sender="172.16.10.252"),
    ])
    assert net_rows[0]["Label"] == "1"


def test_dropped_spoofed_addresses_are_not_vulnerable():
    for version in ("4", "6"):
        net_rows, result, vulns, _ = _run(version, [_baseline(version)])
        assert net_rows[0]["Label"] == "0"
        assert vulns == []
        assert result["label"] == 0
        assert "drops packets with a spoofed source" in result["sentence"]


def test_baseline_over_tcp_when_icmp_is_dropped():
    for flags in ("SA", "RA"):
        net_rows, result, _, logs = _run("4", [_tcp_reply("4", BASE_PORT["4"] + 1, flags)])
        assert net_rows[0]["Label"] == "0"
        assert "tcp/80" in json.dumps(logs)


def test_own_resolution_and_own_packets_do_not_count():
    net_rows, _, vulns, _ = _run("4", [
        _baseline("4"),
        _resolution("4", SPOOFED["4"][0], mac=SCANNER_MAC, sender=OWN["4"]),
        _echo_reply("4", BASE_ID["4"] + 1, mac=SCANNER_MAC),
    ])
    assert net_rows[0]["Label"] == "0"
    assert vulns == []


def test_no_baseline_is_not_applicable():
    net_rows, result, vulns, _ = _run("4", [_resolution("4", SPOOFED["4"][0])])
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "cannot be determined" in result["sentence"]


def test_missing_probe_data_is_not_applicable():
    net_rows, result, vulns, _ = _run("6", [], write=False)
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "No usable IPv6 address or gateway" in result["sentence"]


def test_no_unused_address_is_not_applicable():
    net_rows, result, vulns, _ = _run("4", [_baseline("4")], spoofed_count=0)
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "No unused address found" in result["sentence"]


def test_json_with_and_without_finding():
    _, _, vulns, logs = _run("4", [_baseline("4"), _resolution("4", SPOOFED["4"][0])])
    assert [v["vulnCode"] for v in vulns] == ["PTV-NET-4-IPSG-MISCONF"]
    assert logs
    _, _, clean, logs = _run("4", [_baseline("4")])
    assert clean == []
    assert logs


def test_unselected_code_writes_no_result():
    net_rows, result, vulns, _ = _run("4", [_baseline("4"), _resolution("4", SPOOFED["4"][0])], target_codes={"6-IP-SOURCE-GUARD"})
    assert net_rows == []
    assert result is None
    assert vulns == []
