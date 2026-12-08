"""Tests for the EAP-METHODS test: weak EAP methods offered by an 802.1X authenticator."""
import csv
import json
import tempfile
from pathlib import Path
from uuid import uuid4

from ptnetinspector.utils.cli import ptjsonlib_object
from ptnetinspector.utils.path import get_csv_path, set_current_interface
from ptnetinspector.vulnerability import Vulnerability

EAP_METHODS_CODE = "PTV-NET-EAP-METHODS-MISCONF"
SCANNER_MAC = "aa:aa:aa:aa:aa:aa"


class SimpleIPVer:
    def __init__(self, ipv4=True, ipv6=False):
        self.ipv4 = ipv4
        self.ipv6 = ipv6


def _run(identity=None, offered=(), write=True, target_codes=None, mode=None):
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

        probe_file = Path(get_csv_path("eap_methods.csv"))
        if write:
            probe_file.parent.mkdir(parents=True, exist_ok=True)
            with open(probe_file, "w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=["field", "value"])
                writer.writeheader()
                writer.writerow({"field": "identity", "value": identity})
                for value in offered:
                    writer.writerow({"field": "offered", "value": value})
        elif probe_file.exists():
            probe_file.unlink()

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
        vuln.store_eap_methods_vulnerability()

        net_rows = []
        if net_vuln_file.exists():
            with open(net_vuln_file, newline="") as handle:
                net_rows = [r for r in csv.DictReader(handle) if r["Code"] == EAP_METHODS_CODE]
        result = None
        if results_file.exists():
            result = json.load(open(results_file)).get("EAP-METHODS")
        vulns = ptjsonlib_object.json_object["results"]["vulnerabilities"]
        logs = ptjsonlib_object.json_object["results"].get("log", "")
        return net_rows, result, vulns, logs


def test_weak_method_offered_is_a_finding():
    net_rows, result, vulns, _ = _run(identity="yes", offered=("MD5-Challenge:4", "PEAP:25"))
    assert net_rows and net_rows[0]["Label"] == "1"
    assert [v["vulnCode"] for v in vulns] == [EAP_METHODS_CODE]
    assert "MD5-Challenge" in json.dumps(vulns)
    assert result["label"] == 1
    assert "MD5-Challenge" in result["sentence"]


def test_only_strong_methods_is_not_vulnerable():
    net_rows, result, vulns, _ = _run(identity="yes", offered=("PEAP:25", "TLS:13"))
    assert net_rows and net_rows[0]["Label"] == "0"
    assert vulns == []
    assert result["label"] == 0
    assert "only strong" in result["sentence"]


def test_leap_and_mschapv2_count_as_weak():
    net_rows, _, _, _ = _run(identity="yes", offered=("LEAP:17",))
    assert net_rows[0]["Label"] == "1"
    net_rows, _, _, _ = _run(identity="yes", offered=("MSCHAPv2:26",))
    assert net_rows[0]["Label"] == "1"


def test_no_authenticator_is_not_applicable():
    net_rows, result, vulns, logs = _run(identity="no")
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "No 802.1X authenticator" in result["sentence"]
    net_rows, _, _, _ = _run(write=False)
    assert net_rows[0]["Label"] == "2"


def test_authenticator_without_offer_is_not_applicable():
    net_rows, result, vulns, _ = _run(identity="yes", offered=())
    assert net_rows[0]["Label"] == "2"
    assert vulns == []
    assert "no EAP method offered" in result["sentence"]


def test_json_with_and_without_finding():
    _, _, vulns, logs = _run(identity="yes", offered=("MD5-Challenge:4",))
    assert [v["vulnCode"] for v in vulns] == [EAP_METHODS_CODE]
    assert logs
    _, _, clean, logs = _run(identity="yes", offered=("TLS:13",))
    assert clean == []
    assert logs


def test_unselected_code_writes_no_result():
    net_rows, result, vulns, _ = _run(identity="yes", offered=("MD5-Challenge:4",), target_codes={"WOL"})
    assert net_rows == []
    assert result is None
    assert vulns == []
