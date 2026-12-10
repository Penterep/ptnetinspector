"""Tests for the WOL-PROBE test: waking a device with a magic packet."""
import csv
import json
import tempfile
from pathlib import Path
from uuid import uuid4

from scapy.all import Ether, IP, UDP, Raw

from ptnetinspector.send import send as send_module
from ptnetinspector.send.send import Send
from ptnetinspector.utils.cli import _mac_list, ptjsonlib_object
from ptnetinspector.utils.path import get_csv_path, set_current_interface
from ptnetinspector.vulnerability import Vulnerability

WOL_PROBE_CODE = "PTV-NET-WOL-PROBE-MISCONF"
SCANNER_MAC = "aa:aa:aa:aa:aa:aa"
TARGET_MAC = "02:42:ac:11:00:2a"
OTHER_MAC = "02:42:ac:11:00:2b"
SENT = "2026-12-06 10:00:06.000000"
BEFORE = "2026-12-06 10:00:03.000000"
AFTER = "2026-12-06 10:00:08.500000"


class SimpleIPVer:
    def __init__(self, ipv4=True, ipv6=True):
        self.ipv4 = ipv4
        self.ipv6 = ipv6


def _line(packet):
    return " ".join(packet.show(dump=True).replace("\r", "").replace("\n", " ").split())


def _frame(mac, stamp):
    return stamp, mac, Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67)


def _run(frames, targets=((TARGET_MAC, "option", "no"),), probed=True, target_codes=None):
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
            for stamp, mac, packet in frames:
                writer.writerow({"time": stamp, "MAC": mac, "packet": _line(packet)})

        probe_file = Path(get_csv_path("wol_probe.csv"))
        if probed:
            with open(probe_file, "w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=["target", "source", "active", "sent"])
                writer.writeheader()
                for mac, source, active in targets:
                    writer.writerow({"target": mac, "source": source, "active": active, "sent": SENT})
        elif probe_file.exists():
            probe_file.unlink()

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
        vuln.store_wol_probe_vulnerability()

        net_rows = []
        if net_vuln_file.exists():
            with open(net_vuln_file, newline="") as handle:
                net_rows = [r for r in csv.DictReader(handle) if r["Code"] == WOL_PROBE_CODE]
        result = None
        if results_file.exists():
            result = json.load(open(results_file)).get("WOL-PROBE")
        vulns = ptjsonlib_object.json_object["results"]["vulnerabilities"]
        logs = ptjsonlib_object.json_object["results"].get("log", "")
        return net_rows, result, vulns, logs


def test_silent_target_that_wakes_is_a_finding():
    net_rows, result, vulns, _ = _run([_frame(TARGET_MAC, AFTER)])
    assert net_rows and net_rows[0]["Label"] == "1"
    assert [v["vulnCode"] for v in vulns] == [WOL_PROBE_CODE]
    poc = json.dumps(vulns)
    assert TARGET_MAC.upper() in poc and "first frame 2.5 s after the packet" in poc
    assert result["label"] == 1
    assert result["table"]["rows"] == [[TARGET_MAC.upper(), "option", "silent", "yes", "2.5 s"]]


def test_silent_target_that_stays_silent_is_not_vulnerable():
    net_rows, result, vulns, logs = _run([_frame(OTHER_MAC, AFTER)])
    assert net_rows and net_rows[0]["Label"] == "0"
    assert vulns == []
    assert result["label"] == 0
    assert "may be disconnected" in json.dumps(logs)


def test_target_active_before_the_packet_is_not_applicable():
    net_rows, result, vulns, _ = _run(
        [_frame(TARGET_MAC, BEFORE), _frame(TARGET_MAC, AFTER)],
        targets=((TARGET_MAC, "option", "yes"),),
    )
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "already active" in result["sentence"]
    assert result["table"]["rows"][0][2:4] == ["active", "-"]


def test_frames_before_the_packet_do_not_count_as_wake():
    net_rows, _, vulns, _ = _run([_frame(TARGET_MAC, BEFORE)])
    assert net_rows[0]["Label"] == "0"
    assert vulns == []


def test_one_woken_target_among_several_is_a_finding():
    net_rows, result, _, _ = _run(
        [_frame(OTHER_MAC, BEFORE), _frame(TARGET_MAC, AFTER)],
        targets=((TARGET_MAC, "heard", "no"), (OTHER_MAC, "heard", "yes")),
    )
    assert net_rows[0]["Label"] == "1"
    assert "(1 device woke)" in result["sentence"]


def test_no_target_is_not_applicable():
    net_rows, result, vulns, _ = _run([], targets=())
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "No Wake-on-LAN target" in result["sentence"]
    net_rows, _, _, _ = _run([], probed=False)
    assert net_rows[0]["Label"] == "2"


def test_json_with_and_without_finding():
    _, _, vulns, logs = _run([_frame(TARGET_MAC, AFTER)])
    assert [v["vulnCode"] for v in vulns] == [WOL_PROBE_CODE]
    assert logs
    _, _, clean, logs = _run([])
    assert clean == []
    assert logs


def test_unselected_code_writes_no_result():
    net_rows, result, vulns, logs = _run([_frame(TARGET_MAC, AFTER)], target_codes={"WOL"})
    assert net_rows == []
    assert result is None
    assert vulns == []
    assert not logs


def test_mac_list_option():
    assert _mac_list("00:11:22:33:44:AA") == ["00:11:22:33:44:aa"]
    assert _mac_list("00-11-22-33-44-55,0011.2233.4466") == ["00:11:22:33:44:55", "00:11:22:33:44:66"]
    for bad in ("", "00:11:22:33:44", "00:11:22:33:44:55,xyz"):
        try:
            _mac_list(bad)
        except Exception:
            continue
        raise AssertionError(bad)


def _probe(monkeypatch, heard, macs=None):
    sent = []
    monkeypatch.setattr(send_module.Interface, "check_interface", lambda self: True)
    monkeypatch.setattr(send_module, "get_if_hwaddr", lambda _: SCANNER_MAC)
    monkeypatch.setattr(send_module, "get_if_addr", lambda _: "172.16.10.200")
    monkeypatch.setattr(send_module.time, "sleep", lambda _: None)

    def fake_sniff(prn=None, **_):
        for packet in heard:
            prn(packet)

    monkeypatch.setattr(send_module, "sniff", fake_sniff)
    monkeypatch.setattr(send_module, "sendp_with_retries", lambda packets, **_: sent.extend(packets))
    set_current_interface(f"testif-{uuid4().hex[:8]}")
    Path(get_csv_path("wol_probe.csv")).parent.mkdir(parents=True, exist_ok=True)
    Send.send_wol("eth9", macs)
    with open(get_csv_path("wol_probe.csv"), newline="") as handle:
        rows = list(csv.DictReader(handle))
    return rows, sent


def test_probe_targets_heard_magic_packets(monkeypatch):
    magic = Ether(src="00:50:79:66:68:01", dst="ff:ff:ff:ff:ff:ff", type=0x0842) / Raw(
        load=b"\xff" * 6 + bytes.fromhex(TARGET_MAC.replace(":", "")) * 16)
    rows, sent = _probe(monkeypatch, [magic, _frame(OTHER_MAC, BEFORE)[2]])
    assert [(r["target"], r["source"], r["active"]) for r in rows] == [(TARGET_MAC, "heard", "no")]
    assert len(sent) == 6
    assert {p[Ether].type for p in sent} == {0x0842, 0x0800}
    assert all(p[Raw].load == magic[Raw].load for p in sent)
    assert {p[UDP].dport for p in sent if p.haslayer(UDP)} == {9}


def test_probe_uses_option_and_marks_active_targets(monkeypatch):
    rows, sent = _probe(monkeypatch, [_frame(OTHER_MAC, BEFORE)[2]], macs=[TARGET_MAC, OTHER_MAC, SCANNER_MAC])
    assert [(r["target"], r["source"], r["active"]) for r in rows] == [
        (TARGET_MAC, "option", "no"), (OTHER_MAC, "option", "yes"),
    ]
    assert len(sent) == 12


def test_probe_without_target_sends_nothing(monkeypatch):
    rows, sent = _probe(monkeypatch, [])
    assert rows == []
    assert sent == []
