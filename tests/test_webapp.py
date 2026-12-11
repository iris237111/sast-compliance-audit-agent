from __future__ import annotations

import json

import pytest

from sast_audit.core import Finding, FindingGroup
from sast_audit.webapp import MAX_REPORT_UPLOAD_BYTES, _findings_from_scan, _read_upload, _run_label


@pytest.mark.parametrize(("mode", "expected"), [
    ("Démo", "DEMO · EXEMPLE"),
    ("Importer des rapports", "IMPORT · JSON / SARIF"),
    ("Analyser un dépôt", "SCAN · SEMGREP / CODEQL"),
])
def test_each_workspace_mode_has_a_run_label_before_rendering(mode, expected):
    assert _run_label(mode) == expected


def test_scan_groups_are_flattened_as_findings_for_the_ui():
    first = Finding("Semgrep", "rule-a", "message", "HIGH", "app.py", 10)
    second = Finding("CodeQL", "rule-b", "message", "MEDIUM", "app.py", 10)
    scan = type("ScanResult", (), {"groups": [FindingGroup("group-1", [first, second])]})()
    assert _findings_from_scan(scan) == [first, second]


class Upload:
    def __init__(self, name, body):
        self.name = name
        self.body = body
        self.size = len(body)

    def getvalue(self):
        return self.body


def test_upload_size_limit_is_checked_before_parsing():
    upload = Upload("large.json", b"x")
    upload.size = MAX_REPORT_UPLOAD_BYTES + 1
    with pytest.raises(ValueError, match="limite de 20 Mio"):
        _read_upload(upload, "semgrep")


def test_upload_rejects_malformed_or_wrong_report_format():
    malformed = Upload("bad.json", b"not-json")
    with pytest.raises(ValueError, match="JSON valide"):
        _read_upload(malformed, "semgrep")
    wrong = Upload("sarif.json", json.dumps({"runs": []}).encode())
    with pytest.raises(ValueError, match="Semgrep"):
        _read_upload(wrong, "semgrep")


def test_upload_accepts_valid_empty_semgrep_or_sarif():
    semgrep = Upload("empty.json", b'{"results":[]}')
    sarif = Upload("empty.sarif", b'{"runs":[]}')
    assert _read_upload(semgrep, "semgrep") == []
    assert _read_upload(sarif, "sarif") == []
