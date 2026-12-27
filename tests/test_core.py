from __future__ import annotations

import json

import pytest

from sast_audit.asvs import ASVS_MAPPINGS, mappings_for
from sast_audit.core import (
    Finding, SeverityPolicy, _severity, arbitrate, deduplicate_findings,
    load_findings, parse_sarif, parse_semgrep, report_json, report_markdown,
)


def finding(tool="Semgrep", rule="rule.sql", message="SQL query from untrusted input",
            severity="HIGH", path="src/app.py", line=10, cwes=None, fingerprint="", confidence="MEDIUM"):
    return Finding(tool, rule, message, severity, path, line, cwes or [], confidence,
                   fingerprint=fingerprint)


@pytest.mark.parametrize("value,expected", [
    ("CRITICAL", "CRITICAL"), ("HIGH", "HIGH"), ("ERROR", "HIGH"),
    ("MEDIUM", "MEDIUM"), ("WARNING", "MEDIUM"), ("LOW", "LOW"),
    ("INFO", "INFO"), ("NOTE", "INFO"), ("unknown", "UNKNOWN"),
    (None, "UNKNOWN"), ("8.0", "HIGH"), (8.0, "HIGH"), (9, "CRITICAL"),
    (7.0, "HIGH"), (4.0, "MEDIUM"), (3.9, "LOW"), (0, "INFO"), (-1, "UNKNOWN"),
])
def test_severity_normalization(value, expected):
    assert _severity(value) == expected


def test_severity_policy_is_configurable():
    policy = SeverityPolicy(low_max=2, medium_max=5, high_max=8)
    assert _severity(3, policy) == "MEDIUM"
    assert _severity(8.5, policy) == "CRITICAL"


def test_parse_semgrep_valid_and_evidence_preserved():
    report = {"results": [{
        "check_id": "python.sql", "path": "src\\app.py", "start": {"line": 4}, "end": {"line": 5},
        "extra": {"message": "unsafe query", "severity": "ERROR", "fingerprint": "fp-1",
                  "metadata": {"cwe": ["CWE-89"], "confidence": "HIGH"}, "lines": "secret snippet"},
    }]}
    [item] = parse_semgrep(report)
    assert item.path == "src/app.py"
    assert (item.line, item.end_line, item.severity, item.cwes, item.confidence) == (4, 5, "HIGH", ["CWE-89"], "HIGH")
    assert item.fingerprints == {"semgrep": "fp-1"}
    assert "secret snippet" not in json.dumps(item.raw_evidence)


def test_parse_empty_semgrep():
    assert parse_semgrep({"results": []}) == []


@pytest.mark.parametrize("report", [None, [], {"results": {}}, {"results": [None]}, {"results": [{"extra": []}]}])
def test_malformed_semgrep_is_rejected(report):
    with pytest.raises(ValueError):
        parse_semgrep(report)


def test_load_malformed_json_has_useful_error(tmp_path):
    source = tmp_path / "bad.json"
    source.write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError, match="Impossible de lire"):
        load_findings(source, "semgrep")


def test_parse_sarif_multiple_runs_numeric_string_severity_and_fingerprints():
    report = {"runs": [
        {"tool": {"driver": {"name": "CodeQL", "rules": [{"id": "sql", "properties": {"security-severity": "8.0", "tags": ["external/cwe/cwe-089"], "precision": "high"}}]}},
         "results": [{"ruleId": "sql", "message": {"text": "tainted value"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/one.py"}, "region": {"startLine": 11}}}], "fingerprints": {"primaryLocationLineHash": "hash-1"}}]},
        {"tool": {"driver": {"name": "CodeQL", "rules": []}}, "results": [{"ruleId": "other", "level": "note"}]},
    ]}
    first, second = parse_sarif(report)
    assert first.severity == "HIGH"
    assert first.cwes == ["CWE-89"]
    assert first.fingerprint == "hash-1"
    assert second.severity == "INFO"
    assert second.path == "unknown"


def test_missing_cwe_and_missing_sarif_fields_are_safe():
    [item] = parse_sarif({"runs": [{"results": [{"ruleId": "missing"}]}]})
    assert item.tool == "CodeQL"
    assert item.cwes == []
    assert item.line == 0
    assert item.severity == "UNKNOWN"


@pytest.mark.parametrize("path,expected", [
    (r"C:\\repo\\src\\main.py", "C:/repo/src/main.py"),
    ("src/main.py", "src/main.py"),
    ("file:///C:/repo/a.py", "C:/repo/a.py"),
])
def test_path_normalization(path, expected):
    [item] = parse_semgrep({"results": [{"path": path, "extra": {}}]})
    assert item.path == expected


def test_same_location_and_cwe_merge_but_confidence_is_not_high_without_shared_fingerprint():
    one = finding("Semgrep", "py.sql", "tainted SQL input", "HIGH", cwes=["CWE-89"])
    two = finding("CodeQL", "py/sql-injection", "query uses tainted input", "CRITICAL", cwes=["CWE-89"])
    [verdict] = arbitrate([one, two])
    assert verdict.severity == "CRITICAL"
    assert verdict.sources == ["CodeQL", "Semgrep"]
    assert verdict.confidence == "MEDIUM"
    assert verdict.unresolved_disagreement is True
    assert verdict.original_severities == {"CodeQL": ["CRITICAL"], "Semgrep": ["HIGH"]}
    assert len(verdict.evidence) == 2
    assert verdict.dedup_reason == "Même fichier, emplacement et CWE"


def test_same_fingerprint_matches_nearby_lines_and_is_stable():
    one = finding("Semgrep", path="src/app.py", line=10, cwes=["CWE-89"], fingerprint="shared")
    two = finding("CodeQL", path="src/app.py", line=35, cwes=["CWE-89"], fingerprint="shared")
    [first] = arbitrate([one, two])
    [second] = arbitrate([two, one])
    assert len(first.evidence) == 2
    assert first.confidence == "MEDIUM"
    assert first.dedup_id == second.dedup_id


def test_similar_messages_can_match_slightly_different_lines():
    one = finding(message="User controlled value reaches SQL query", line=20, cwes=["CWE-89"])
    two = finding("CodeQL", message="User controlled value reaches SQL query sink", line=21, cwes=["CWE-89"])
    [group] = deduplicate_findings([one, two])
    assert len(group.findings) == 2
    assert "messages similaires" in group.match_reasons[0]


def test_same_cwe_on_different_lines_does_not_merge_without_matching_messages():
    one = finding(message="SQL injection from request A", line=10, cwes=["CWE-89"])
    two = finding("CodeQL", message="SQL injection in another query", line=14, cwes=["CWE-89"])
    assert len(deduplicate_findings([one, two])) == 2


def test_different_cwes_and_rules_do_not_merge():
    one = finding(cwes=["CWE-89"])
    two = finding("CodeQL", cwes=["CWE-78"])
    assert len(deduplicate_findings([one, two])) == 2


def test_missing_cwe_requires_same_rule_and_position():
    one = finding(rule="rule-a", cwes=[])
    same = finding("CodeQL", rule="rule a", cwes=[])
    other = finding("CodeQL", rule="rule-b", cwes=[])
    assert len(deduplicate_findings([one, same])) == 1
    assert len(deduplicate_findings([one, other])) == 2


def test_asvs_mappings_are_versioned_and_unknown_cwe_needs_manual_review():
    assert ASVS_MAPPINGS["CWE-89"].requirement == "V1.2.4"
    assert ASVS_MAPPINGS["CWE-78"].requirement == "V1.2.5"
    assert ASVS_MAPPINGS["CWE-611"].requirement == "V1.5.1"
    assert ASVS_MAPPINGS["CWE-79"].requirement == "V1.2.1"
    assert mappings_for(["CWE-89", "CWE-79"])[0].reference.startswith("v5.0.0-")
    [unknown] = arbitrate([finding(cwes=["CWE-9999"])])
    assert "manuellement" in unknown.finding.asvs_candidates[0]


def test_every_asvs_mapping_uses_a_verified_asvs_500_identifier_and_exact_description():
    expected = {
        "CWE-79": ("V1.2.1", "Verify that output encoding for an HTTP response, HTML document, or XML document is relevant for the context required, such as encoding the relevant characters for HTML elements, HTML attributes, HTML comments, CSS, or HTTP header fields, to avoid changing the message or document structure."),
        "CWE-89": ("V1.2.4", "Verify that data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks. This is also relevant when writing stored procedures."),
        "CWE-78": ("V1.2.5", "Verify that the application protects against OS command injection and that operating system calls use parameterized OS queries or use contextual command line output encoding."),
        "CWE-611": ("V1.5.1", "Verify that the application configures XML parsers to use a restrictive configuration and that unsafe features such as resolving external entities are disabled to prevent XML eXternal Entity (XXE) attacks."),
        "CWE-22": ("V5.3.2", "Verify that when the application creates file paths for file operations, instead of user-submitted filenames, it uses internally generated or trusted data, or if user-submitted filenames or file metadata must be used, strict validation and sanitization must be applied. This is to protect against path traversal, local or remote file inclusion (LFI, RFI), and server-side request forgery (SSRF) attacks."),
        "CWE-502": ("V1.5.2", "Verify that deserialization of untrusted data enforces safe input handling, such as using an allowlist of object types or restricting client-defined object types, to prevent deserialization attacks. Deserialization mechanisms that are explicitly defined as insecure must not be used with untrusted input."),
        "CWE-918": ("V1.3.6", "Verify that the application protects against Server-side Request Forgery (SSRF) attacks, by validating untrusted data against an allowlist of protocols, domains, paths and ports and sanitizing potentially dangerous characters before using the data to call another service."),
        "CWE-307": ("V6.3.1", "Verify that controls to prevent attacks such as credential stuffing and password brute force are implemented according to the application's security documentation."),
        "CWE-521": ("V6.2.1", "Verify that user set passwords are at least 8 characters in length although a minimum of 15 characters is strongly recommended."),
        "CWE-90": ("V1.2.6", "Verify that the application protects against LDAP injection vulnerabilities, or that specific security controls to prevent LDAP injection have been implemented."),
        "CWE-643": ("V1.2.7", "Verify that the application is protected against XPath injection attacks by using query parameterization or precompiled queries."),
        "CWE-1336": ("V1.3.7", "Verify that the application protects against template injection attacks by not allowing templates to be built based on untrusted input. Where there is no alternative, any untrusted input being included dynamically during template creation must be sanitized or strictly validated."),
    }
    assert set(ASVS_MAPPINGS) == set(expected)
    for cwe, (identifier, description) in expected.items():
        mapping = ASVS_MAPPINGS[cwe]
        assert mapping.requirement == identifier
        assert mapping.reference == f"v5.0.0-{identifier}"
        assert mapping.official_description == description
    assert ASVS_MAPPINGS["CWE-307"].mapping_type == "contextual_candidate"
    assert ASVS_MAPPINGS["CWE-521"].mapping_type == "contextual_candidate"
    for cwe in ("CWE-90", "CWE-643", "CWE-1336"):
        assert ASVS_MAPPINGS[cwe].mapping_type == "direct_candidate"
        assert ASVS_MAPPINGS[cwe].explanation


def test_unmapped_cryptography_and_generic_auth_cwes_never_get_invented_asvs_refs():
    for cwe in ("CWE-327", "CWE-287", "CWE-798", "CWE-9999"):
        assert mappings_for([cwe]) == []
        [verdict] = arbitrate([finding(cwes=[cwe])])
        assert verdict.asvs_mappings == []
        assert "manuellement" in verdict.finding.asvs_candidates[0]


def test_contextual_asvs_candidates_are_labeled_in_the_user_report():
    [verdict] = arbitrate([finding(cwes=["CWE-307"])])
    assert verdict.asvs_mappings[0]["mapping_type"] == "contextual_candidate"
    assert "candidat contextuel" in verdict.finding.asvs_candidates[0]


def test_report_has_conflicts_evidence_remediation_and_no_false_compliance_claim():
    verdicts = arbitrate([finding(cwes=["CWE-89"]), finding("CodeQL", severity="CRITICAL", cwes=["CWE-89"])])
    report = report_json(verdicts)
    markdown = report_markdown(verdicts)
    assert report["findings"][0]["unresolved_disagreement"]
    assert report["findings"][0]["asvs_mappings"][0]["reference"] == "v5.0.0-V1.2.4"
    assert "candidat direct" in verdicts[0].finding.asvs_candidates[0]
    assert "Piste de correction" in markdown
    assert "pas une certification" in markdown
    assert "Accord des analyseurs" in markdown
    assert "Qualité des preuves" in markdown
    assert "Revue manuelle recommandée" in markdown
    assert "Verify that data selection or database queries" in markdown


def test_report_escapes_untrusted_html():
    markdown = report_markdown(arbitrate([finding(message="<script>alert(1)</script>")]))
    assert "&lt;script&gt;" in markdown
    assert "<script>" not in markdown


def test_markdown_file_and_evidence_keep_copyable_paths_without_breaking_markup():
    markdown = report_markdown(arbitrate([finding(path="src/my_file.py")]))
    assert markdown.count("`src/my_file.py:10`") == 2
    unsafe = report_markdown(arbitrate([finding(path="foo`\n<script>bar.py")]))
    assert "<script>" not in unsafe and "&lt;script&gt;" in unsafe
    assert "\n&lt;script&gt;" not in unsafe
