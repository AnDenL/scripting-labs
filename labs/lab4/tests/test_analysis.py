import copy
import json
from pathlib import Path

import pytest

from labs.lab4 import analysis

SAMPLE_PATH = Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"
BASE_CVE = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("score", "ui", "expected_decision"),
    [
        (5.9, "REQUIRED", "other"),
        (6.0, "REQUIRED", "review"),
        (8.5, "REQUIRED", "review"),
        (9.8, "NONE", "other"),
    ],
)
def test_variant_11_rules(score, ui, expected_decision):
    data = copy.deepcopy(BASE_CVE)
    cvss = data["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]
    cvss["baseScore"] = score
    cvss["userInteraction"] = ui

    record = analysis.extract_record(data, "CVE-2099-10001")
    report = analysis.build_report(record, "CVE-2099-10001", 11)

    assert report["decision"] == expected_decision


def test_special_statuses():
    rec_empty = analysis.extract_record({"vulnerabilities": []}, "CVE-2099-10001")
    assert (
        analysis.build_report(rec_empty, "CVE-2099-10001", 11)["decision"]
        == "not_found"
    )

    data_rej = copy.deepcopy(BASE_CVE)
    data_rej["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    rec_rej = analysis.extract_record(data_rej, "CVE-2099-10001")
    assert (
        analysis.build_report(rec_rej, "CVE-2099-10001", 11)["decision"] == "rejected"
    )

    data_no_ui = copy.deepcopy(BASE_CVE)
    del data_no_ui["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["userInteraction"]
    rec_no_ui = analysis.extract_record(data_no_ui, "CVE-2099-10001")
    assert (
        analysis.build_report(rec_no_ui, "CVE-2099-10001", 11)["decision"]
        == "insufficient_data"
    )


def test_primary_metric_priority():
    data = copy.deepcopy(BASE_CVE)
    secondary = {
        "source": "other@test",
        "type": "Secondary",
        "cvssData": {"version": "3.1", "baseScore": 2.0, "userInteraction": "NONE"},
    }
    primary = data["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    data["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [secondary, primary]

    record = analysis.extract_record(data, "CVE-2099-10001")
    assert record is not None
    assert record["score"] == 9.8


def test_invalid_field_raises():
    data = copy.deepcopy(BASE_CVE)
    data["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"][
        "userInteraction"
    ] = "WRONG"

    record = analysis.extract_record(data, "CVE-2099-10001")
    with pytest.raises(ValueError):
        analysis.build_report(record, "CVE-2099-10001", 11)
