"""Tests for the MAC-FLOODING and MAC-FLOODING-DOS tests: a switch without port
security keeps forwarding after a flood of random source MACs, while a sustained
flood can stop it forwarding during the attack."""
import csv
import json
import tempfile
from pathlib import Path
from uuid import uuid4

from scapy.all import ARP, Ether

from ptnetinspector.utils.cli import ptjsonlib_object
from ptnetinspector.utils.path import get_csv_path, set_current_interface
from ptnetinspector.vulnerability import Vulnerability

MACFLOOD_CODE = "PTV-NET-MITM-MACFLOOD"
MACFLOOD_DOS_CODE = "PTV-NET-DOS-MACFLOOD"
SCANNER_MAC = "aa:aa:aa:aa:aa:aa"
HOST_A = "00:11:22:33:44:01"
HOST_B = "00:11:22:33:44:02"
FLOOD_SRC = "02:00:00:12:34:56"
T_BEFORE = "2026-12-01 09:00:00"
T_FLOOD_START = "2026-12-01 09:00:10"
T_DURING = "2026-12-01 09:00:20"
T_FLOOD_END = "2026-12-01 09:00:30"
T_AFTER = "2026-12-01 09:00:40"


class SimpleIPVer:
    def __init__(self, ipv4=True, ipv6=True):
        self.ipv4 = ipv4
        self.ipv6 = ipv6


def _line(packet):
    return " ".join(packet.show(dump=True).replace("\r", "").replace("\n", " ").split())


def _frame(src):
    # An ARP reply addressed to the scanner: counts as traffic for MAC-FLOODING.
    return (Ether(src=src, dst=SCANNER_MAC)
            / ARP(op=2, hwsrc=src, psrc="172.16.10.21", hwdst=SCANNER_MAC, pdst="172.16.10.200"))


def _arp_request():
    # The scanner's own ARP who-has, broadcast out while sweeping the subnet.
    return (Ether(src=SCANNER_MAC, dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, hwsrc=SCANNER_MAC, psrc="172.16.10.200", pdst="172.16.10.50"))


def _scenario(baseline, during, after, scanner_baseline=0, flood_noise=0):
    rows = []
    rows += [(SCANNER_MAC, _frame(SCANNER_MAC), T_BEFORE) for _ in range(scanner_baseline)]
    rows += [(HOST_A, _frame(HOST_A), T_BEFORE) for _ in range(baseline)]
    rows += [(FLOOD_SRC, _frame(FLOOD_SRC), T_DURING) for _ in range(flood_noise)]
    rows += [(HOST_B, _frame(HOST_B), T_DURING) for _ in range(during)]
    rows += [(HOST_B, _frame(HOST_B), T_AFTER) for _ in range(after)]
    return rows


def _dos_scenario(base_req, base_rep, during_req, during_rep):
    rows = []
    rows += [(SCANNER_MAC, _arp_request(), T_BEFORE) for _ in range(base_req)]
    rows += [(HOST_A, _frame(HOST_A), T_BEFORE) for _ in range(base_rep)]
    rows += [(SCANNER_MAC, _arp_request(), T_DURING) for _ in range(during_req)]
    rows += [(HOST_B, _frame(HOST_B), T_DURING) for _ in range(during_rep)]
    return rows


def _run(method, packets, code, result_key, write_window=True, target_codes=None):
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
            for mac, packet, stamp in packets:
                writer.writerow({"time": stamp, "MAC": mac, "packet": _line(packet)})

        window_file = Path(get_csv_path("mac_flood_window.csv"))
        if write_window:
            with open(window_file, "w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=["start", "end"])
                writer.writeheader()
                writer.writerow({"start": T_FLOOD_START, "end": T_FLOOD_END})
        elif window_file.exists():
            window_file.unlink()

        vuln = Vulnerability(
            interface=interface,
            mode=["a"],
            ipver=SimpleIPVer(),
            smac=SCANNER_MAC,
            network="",
            prefix_len=64,
            rpref=0,
            dns=[],
            target_codes=target_codes,
            vulnerability_file=str(vuln_file),
        )
        getattr(vuln, method)()

        net_rows = []
        if net_vuln_file.exists():
            with open(net_vuln_file, newline="") as handle:
                net_rows = [r for r in csv.DictReader(handle) if r["Code"] == code]
        result = None
        if results_file.exists():
            result = json.load(open(results_file)).get(result_key)
        vulns = [v["vulnCode"] for v in ptjsonlib_object.json_object["results"]["vulnerabilities"]]
        return net_rows, result, vulns


def _flood(packets, **kwargs):
    return _run("store_mac_flooding_vulnerability", packets, MACFLOOD_CODE, "MAC-FLOODING", **kwargs)


def _dos(packets, **kwargs):
    return _run("store_mac_flooding_dos_vulnerability", packets, MACFLOOD_DOS_CODE, "MAC-FLOODING-DOS", **kwargs)


def test_traffic_continues_is_a_finding():
    net_rows, result, vulns = _flood(_scenario(baseline=2, during=0, after=5))
    assert any(r["Label"] == "1" for r in net_rows)
    assert result["label"] == 1
    assert "does not limit" in result["sentence"]
    assert vulns == [MACFLOOD_CODE]


def test_traffic_stops_is_not_a_finding():
    net_rows, result, vulns = _flood(_scenario(baseline=2, during=0, after=0))
    assert any(r["Label"] == "0" for r in net_rows)
    assert result["label"] == 0
    assert vulns == []


def test_no_baseline_is_na():
    _, result, vulns = _flood(_scenario(baseline=0, during=0, after=5))
    assert result["label"] == 2
    assert vulns == []


def test_no_flood_window_is_na():
    _, result, vulns = _flood(_scenario(baseline=2, during=0, after=5), write_window=False)
    assert result["label"] == 2
    assert vulns == []


def test_scanner_frames_do_not_count_as_baseline():
    _, result, vulns = _flood(_scenario(baseline=0, during=0, after=5, scanner_baseline=3))
    assert result["label"] == 2
    assert vulns == []


def test_flood_frames_do_not_count():
    _, result, vulns = _flood(_scenario(baseline=2, during=0, after=5, flood_noise=20))
    assert result["label"] == 1
    assert vulns == [MACFLOOD_CODE]


def test_flood_not_selected_writes_nothing():
    net_rows, result, vulns = _flood(_scenario(2, 0, 5), target_codes={"MAC-FLOODING-DOS"})
    assert net_rows == []
    assert result is None
    assert vulns == []


def test_dos_reply_rate_collapses_is_a_finding():
    # Replies before the flood, requests still sent during it but no replies back.
    net_rows, result, vulns = _dos(_dos_scenario(base_req=10, base_rep=10, during_req=10, during_rep=0))
    assert any(r["Label"] == "1" for r in net_rows)
    assert result["label"] == 1
    assert "denial of service" in result["sentence"]
    assert vulns == [MACFLOOD_DOS_CODE]


def test_dos_reply_rate_holds_is_not_a_finding():
    # Fewer requests get out during the flood, but the reply rate holds up.
    _, result, vulns = _dos(_dos_scenario(base_req=10, base_rep=10, during_req=3, during_rep=3))
    assert result["label"] == 0
    assert vulns == []


def test_dos_no_baseline_reply_is_na():
    _, result, vulns = _dos(_dos_scenario(base_req=10, base_rep=0, during_req=10, during_rep=10))
    assert result["label"] == 2
    assert vulns == []


def test_dos_no_probe_during_flood_is_na():
    _, result, vulns = _dos(_dos_scenario(base_req=10, base_rep=10, during_req=0, during_rep=0))
    assert result["label"] == 2
    assert vulns == []


def test_dos_not_selected_writes_nothing():
    net_rows, result, vulns = _dos(_dos_scenario(10, 10, 10, 0), target_codes={"MAC-FLOODING"})
    assert net_rows == []
    assert result is None
    assert vulns == []
