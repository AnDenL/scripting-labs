import json
from pathlib import Path

from labs.lab4 import main as cli_main


def test_cli_local_success(capsys):
    sample = Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"
    code = cli_main.main(["--cve", "CVE-2099-10001", "--input", str(sample)])

    out, err = capsys.readouterr()
    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["variant"] == 11
    assert report["decision"] == "other"


def test_cli_errors(tmp_path, capsys):
    assert cli_main.main(["--cve", "2099-10001"]) == 2

    assert (
        cli_main.main(["--cve", "CVE-2099-10001", "--input", str(tmp_path / "no.json")])
        == 1
    )

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{broken", encoding="utf-8")
    assert cli_main.main(["--cve", "CVE-2099-10001", "--input", str(bad_file)]) == 1
