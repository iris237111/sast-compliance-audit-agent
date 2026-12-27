"""Scripted policies only: no scanner, user key or network required."""
from copy import deepcopy
import io
import json
import sys
from urllib.error import HTTPError

import pytest

from sast_audit import ai_agent, cli
from sast_audit.collaboration import ACTIONS, EVALUATOR, LAUNCHER, MATCHER, MAX_CALLS, ROLES, WRITER
from sast_audit.core import Finding
from sast_audit.orchestrator import SASTOrchestrator
from sast_audit.ui.state import build_audit, reports_for, run_assisted_review


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    monkeypatch.setattr(ai_agent, "load_project_env", lambda: None)
    monkeypatch.setenv("GROQ_API_KEY", "synthetic-test-key")
    monkeypatch.setenv("GROQ_MODEL", ai_agent.DEFAULT_MODEL)
    monkeypatch.setattr(ai_agent, "urlopen", lambda *a, **kw: pytest.fail("Unexpected network request"))


def demo():
    return build_audit(cli._demo(), mode="demo", label="Test")


def sql(audit):
    return next(v for v in audit["verdicts"] if len(v.sources) == 2)


def scripted(monkeypatch, actions):
    calls = []

    def reply(prompt, payload, **options):
        calls.append((prompt, deepcopy(payload), options))
        action = actions[len(calls) - 1]
        if isinstance(action, Exception):
            raise action
        return ({"action": action} if isinstance(action, str) else action), "test-model"

    monkeypatch.setattr(ai_agent, "request_json", reply)
    return calls


def test_demo_executes_a_real_back_edge_only_on_disagreement():
    audit = demo()
    loop = audit["agent_reviews"][sql(audit).dedup_id]
    assert [e["agent"] for e in loop["events"]] == [LAUNCHER, MATCHER, EVALUATOR, MATCHER, EVALUATOR, WRITER]
    assert loop["feedback"] == "ask_matcher"
    assert loop["observations"]["strict"] == {"groups": 1}
    assert loop["observations"]["confidence"]["weak"] == 2
    assert loop["requests"] == 0 and loop["route"] == "review_evidence"
    direct = next(r for r in audit["agent_reviews"].values() if r != loop)
    assert not direct["feedback"]
    assert [e["agent"] for e in direct["events"]] == list(ROLES)
    assert direct["case_id"] != loop["case_id"]
    report, md = reports_for(audit)
    assert "assisted_review" not in report and len(report["collaboration"]) == 2
    for event in loop["events"]:
        assert event["label"] in md


def test_strict_recheck_changes_review_plan_without_losing_evidence():
    items = cli._demo()[1:]
    for f in items:
        f.fingerprint = "shared"
    items[0].line = 42
    frozen = deepcopy(items)
    result = SASTOrchestrator().run(items)
    r = result.report["collaboration"][0]
    assert r["observations"]["strict"]["groups"] == 2
    assert r["route"] == "review_group"
    assert len(result.verdicts) == 1 and result.verdicts[0].severity == "HIGH"
    assert items == frozen
    assert len(result.verdicts[0].evidence) == 2
    assert any("séparément" in check for check in r["checks"])


def test_partial_failure_without_mapping_delegates_to_launcher_and_records_limits():
    execution = {"CodeQL": {"tool": "CodeQL", "status": "failed"},
                 "Semgrep import": {"tool": "Semgrep", "status": "imported"}}
    f = Finding("Semgrep", "test", "text", "LOW", "a.py", 3, ["CWE-99999"], "MEDIUM")
    result = SASTOrchestrator().run([f], execution=execution)
    r = result.report["collaboration"][0]
    assert r["feedback"] == "ask_launcher"
    assert r["observations"]["coverage"] == {"CodeQL": "failed", "Semgrep": "imported"}
    assert "confidence" in r["observations"]
    assert any("échec" in task for task in r["checks"])
    assert not result.verdicts[0].asvs_mappings
    assert any("manuellement" in check for check in r["checks"])


def test_four_roles_share_observations_and_can_change_delegation(monkeypatch):
    audit = demo()
    case = sql(audit)
    before = deepcopy(case)
    calls = scripted(monkeypatch, ["coverage", "strict", "ask_launcher", "review_impact", "control"])
    result = run_assisted_review(audit, case.dedup_id, consent=True)
    assert result["requests"] == result["accepted"] == len(calls) == MAX_CALLS
    assert result["route"] == "review_impact"
    assert "V1.2.4" in result["checks"][0]
    assert "strict" in calls[0][1]["memoire"]["local_checks"]
    assert "coverage" in calls[1][1]["memoire"]["observations"]
    assert "confidence" not in calls[2][1]["memoire"]["observations"]
    assert calls[3][1]["memoire"]["observations"]["confidence"] == {"weak": 2}
    assert calls[4][1]["memoire"]["route"] == "review_impact"
    assert "ask_launcher" not in calls[3][1]["actions"]
    assert [e["agent"] for e in result["events"] if e["origin"] == "Groq"] == [
        LAUNCHER, MATCHER, EVALUATOR, EVALUATOR, WRITER]
    assert result["agent_mode"] == "groq_assisted"
    assert result["provider"] == "Groq"
    assert result["model"] == "test-model"
    assert result["groq_decisions_by_role"] == {
        LAUNCHER: 1, MATCHER: 1, EVALUATOR: 2, WRITER: 1,
    }
    assert case == before
    assert run_assisted_review(audit, case.dedup_id, consent=True) is result
    other = next(v for v in audit["verdicts"] if v != case)
    with pytest.raises(ValueError, match="budget"):
        run_assisted_review(audit, other.dedup_id, consent=True)
    report, md = reports_for(audit)
    assert report["assisted_review"] == result
    assert ACTIONS["review_impact"] in md and "5 sur 5" in md
    assert len(calls) == 5
    assert demo()["assisted_review"] is None


def test_no_consent_stale_case_and_empty_audit_never_contact_model():
    audit = demo()
    with pytest.raises(ValueError, match="accord"):
        run_assisted_review(audit, sql(audit).dedup_id, consent=False)
    with pytest.raises(ValueError, match="audit actif"):
        run_assisted_review(audit, "other-case", consent=True)
    empty = SASTOrchestrator(groq_agents=True).run([])
    assert empty.report["collaboration"] == []
    assert "assisted_review" not in empty.report


def test_model_can_initiate_additional_check_for_a_direct_local_case(monkeypatch):
    audit = demo()
    v = next(v for v in audit["verdicts"] if len(v.sources) == 1)
    assert not audit["agent_reviews"][v.dedup_id]["feedback"]
    calls = scripted(monkeypatch, ["coverage", "anchors", "ask_launcher", "review_evidence", "context"])
    reviewed = run_assisted_review(audit, v.dedup_id, consent=True)
    assert reviewed["feedback"] == "ask_launcher"
    assert "review_control" in calls[2][1]["actions"]
    assert "confidence" in calls[3][1]["memoire"]["observations"]
    assert len(calls) == 5 and reviewed["accepted"] == 5


def test_missing_key_skips_network_and_reports_no_calls(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY")
    review = SASTOrchestrator(groq_agents=True).run(cli._demo()).report["assisted_review"]
    assert review["requests"] == review["accepted"] == 0
    assert "absente" in review["fallback"]


@pytest.mark.parametrize("invalid", [
    "run_shell", "review_control", {"action": ["flows"]}, {"action": "flows", "severity": "LOW"},
    {"action": "trace", "reference": "invented"}, {}, None,
    ai_agent.AIReviewError("HTTP 429 private detail"),
])
def test_invalid_or_unavailable_response_disables_all_following_calls(monkeypatch, invalid):
    calls = scripted(monkeypatch, [invalid])
    audit = demo()
    v = sql(audit)
    r = run_assisted_review(audit, v.dedup_id, consent=True)
    assert len(calls) == 1 and r["accepted"] == 0 and r["fallback"]
    assert r["events"] == audit["agent_reviews"][v.dedup_id]["events"]
    assert "private detail" not in str(r)
    assert v.severity == "HIGH" and v.confidence == "LOW"


def test_mixed_origin_when_model_fails_during_feedback(monkeypatch):
    calls = scripted(monkeypatch, ["flows", "strict", "ask_launcher", "ask_launcher"])
    audit = demo()
    r = run_assisted_review(audit, sql(audit).dedup_id, consent=True)
    assert len(calls) == 4 and r["accepted"] == 3 and r["fallback"]
    assert len(r["events"]) == 6
    assert r["events"][-1]["origin"] == "Local"
    assert r["events"][-2]["action"] == "review_evidence"


@pytest.mark.parametrize(("message", "expected_calls"), [("PRIVATE message", 4), ("PRIVATE", 5)])
def test_http_transport_sends_only_bounded_facts_and_no_evidence(monkeypatch, message, expected_calls):
    requests = []
    def intercept(req, timeout):
        body = json.loads(req.data)
        requests.append(body)
        assert body["max_completion_tokens"] == 320 and timeout == 15
        assert body["response_format"] == {"type": "json_object"}
        assert "PRIVATE" not in json.dumps(body)
        payload = json.loads(body["messages"][1]["content"])
        choice = next(iter(payload["actions"]))
        response = {"choices": [{"message": {"content": json.dumps({"action": choice})}}]}
        return io.BytesIO(json.dumps(response).encode())
    monkeypatch.setattr(ai_agent, "urlopen", intercept)
    # A message identical to the rule ID constitutes incomplete evidence, triggering feedback.
    f = Finding("PRIVATE", "PRIVATE", message, "MEDIUM", "C:/PRIVATE/file.py", 1,
                ["CWE-89"], "MEDIUM", raw_evidence={"token": "PRIVATE"})
    result = SASTOrchestrator(groq_agents=True).run([f])
    assert result.report["assisted_review"]["accepted"] == len(requests) == expected_calls
    assert len({r["messages"][0]["content"] for r in requests}) == 4


def test_http_429_never_retries_or_exposes_key(monkeypatch):
    called = []
    def throttled(req, timeout):
        called.append(req)
        raise HTTPError(req.full_url, 429, "quota", {}, io.BytesIO(b"synthetic-test-key"))
    monkeypatch.setattr(ai_agent, "urlopen", throttled)
    result = SASTOrchestrator(groq_agents=True).run(cli._demo())
    assert len(called) == 1
    assert "HTTP 429" in result.markdown
    assert "synthetic-test-key" not in str(result.report)


def test_cli_opt_in_selects_disputed_case_only(monkeypatch, tmp_path):
    calls = scripted(monkeypatch, ["confidence", "anchors", "ask_matcher", "review_evidence", "trace"])
    monkeypatch.setattr(sys, "argv", ["sast-audit", "demo", "--groq-agents", "--out", str(tmp_path)])
    cli.main()
    output = json.loads((tmp_path / "report.json").read_text(encoding="utf8"))
    selected = output["assisted_review"]
    assert selected["case_id"] == sql(demo()).dedup_id
    assert len(calls) == 5
    assert (tmp_path / "report.md").read_text(encoding="utf8").count("## Revue collective sur demande") == 1
