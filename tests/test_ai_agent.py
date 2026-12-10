from __future__ import annotations

import io
import json
from urllib.error import HTTPError

import pytest

from sast_audit import ai_agent
from sast_audit.core import Finding, arbitrate


class Response:
    def __init__(self, value):
        self.value = json.dumps(value).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self.value


def valid_response(extra=None):
    content = {"summary": "À vérifier.", "evidence_level": "insufficient_context",
               "review_steps": ["Examiner le flux."], "asvs_note": "Référence candidate à confirmer.",
               "remediation": "Utiliser une requête paramétrée après validation humaine."}
    if extra:
        content.update(extra)
    return {"modelVersion": "gemini-test", "candidates": [{"content": {"parts": [{"text": json.dumps(content)}]}}]}


def sample_verdict():
    return arbitrate([Finding("Semgrep", "sql", "unsafe message not sent", "HIGH", "app.py", 4,
                              ["CWE-89"], "MEDIUM")])[0]


def test_missing_key_is_a_clear_error(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_agent, "PROJECT_ENV", tmp_path / "absent.env")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(ai_agent.AIReviewError, match="GEMINI_API_KEY"):
        ai_agent.review_finding(sample_verdict())


def test_local_env_reads_key_without_overriding_process_environment(monkeypatch, tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("GEMINI_API_KEY=example-key\nGEMINI_MODEL=gemini-test\n", encoding="utf-8")
    monkeypatch.setattr(ai_agent, "PROJECT_ENV", env_file)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("GEMINI_MODEL", "process-model")
    ai_agent.load_project_env()
    assert __import__("os").environ["GEMINI_API_KEY"] == "example-key"
    assert __import__("os").environ["GEMINI_MODEL"] == "process-model"


def test_valid_structured_response_and_payload_excludes_code_and_alert_message(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_agent, "PROJECT_ENV", tmp_path / "absent.env")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_agent, "urlopen", lambda request, timeout: Response(valid_response()))
    result = ai_agent.review_finding(sample_verdict())
    assert result["summary"] == "À vérifier."
    assert result["model"] == "gemini-test"

    captured = {}
    def capture(request, timeout):
        captured["body"] = json.loads(request.data.decode())
        captured["headers"] = request.headers
        return Response(valid_response())
    monkeypatch.setattr(ai_agent, "urlopen", capture)
    ai_agent.review_finding(sample_verdict())
    body = json.dumps(captured["body"], ensure_ascii=False)
    assert "unsafe message not sent" not in body
    assert "source_snippet" not in body
    assert captured["headers"]["X-goog-api-key"] == "test-key"


@pytest.mark.parametrize("payload", [
    {"candidates": []},
    {"candidates": [{"content": {"parts": [{"text": "not-json"}]}}]},
    {"candidates": [{"content": {"parts": [{"text": "{\\\"summary\\\":\\\"missing fields\\\"}"}]}}]},
])
def test_invalid_model_responses_are_rejected(monkeypatch, tmp_path, payload):
    monkeypatch.setattr(ai_agent, "PROJECT_ENV", tmp_path / "absent.env")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_agent, "urlopen", lambda request, timeout: Response(payload))
    with pytest.raises(ai_agent.AIReviewError):
        ai_agent.review_finding(sample_verdict())


def test_503_retries_with_backoff_then_succeeds(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_agent, "PROJECT_ENV", tmp_path / "absent.env")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    calls = []
    delays = []
    def request(_request, timeout):
        calls.append(timeout)
        if len(calls) < 3:
            raise HTTPError("https://example.invalid", 503, "unavailable", {}, io.BytesIO(b'{"error":"busy"}'))
        return Response(valid_response())
    monkeypatch.setattr(ai_agent, "urlopen", request)
    monkeypatch.setattr(ai_agent.time, "sleep", delays.append)
    assert ai_agent.review_finding(sample_verdict())["summary"] == "À vérifier."
    assert len(calls) == 3
    assert delays == [1, 3]


def test_503_exhaustion_has_actionable_message(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_agent, "PROJECT_ENV", tmp_path / "absent.env")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_agent, "urlopen", lambda *_args, **_kwargs: (_ for _ in ()).throw(
        HTTPError("https://example.invalid", 503, "unavailable", {}, io.BytesIO(b"busy"))))
    monkeypatch.setattr(ai_agent.time, "sleep", lambda _delay: None)
    with pytest.raises(ai_agent.AIReviewError, match="Attends un peu"):
        ai_agent.review_finding(sample_verdict())


def test_api_error_is_reported_without_echoing_key(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_agent, "PROJECT_ENV", tmp_path / "absent.env")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    def denied(*_args, **_kwargs):
        raise HTTPError("https://example.invalid", 403, "forbidden", {}, io.BytesIO(b"permission denied"))
    monkeypatch.setattr(ai_agent, "urlopen", denied)
    with pytest.raises(ai_agent.AIReviewError) as error:
        ai_agent.review_finding(sample_verdict())
    assert "test-key" not in str(error.value)
    assert "403" in str(error.value)


def test_rate_limit_retries_and_then_returns_response(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_agent, "PROJECT_ENV", tmp_path / "absent.env")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    calls, waits = [], []
    def request(*_args, **_kwargs):
        calls.append(True)
        if len(calls) == 1:
            raise HTTPError("https://example.invalid", 429, "rate limited", {"Retry-After": "2"}, io.BytesIO(b"busy"))
        return Response(valid_response())
    monkeypatch.setattr(ai_agent, "urlopen", request)
    monkeypatch.setattr(ai_agent.time, "sleep", waits.append)
    assert ai_agent.review_finding(sample_verdict())["summary"] == "À vérifier."
    assert len(calls) == 2
    assert waits == [2.0]


def test_ai_review_does_not_change_deterministic_severity(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_agent, "PROJECT_ENV", tmp_path / "absent.env")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_agent, "urlopen", lambda request, timeout: Response(valid_response({"severity": "LOW"})))
    verdict = sample_verdict()
    before = verdict.severity
    review = ai_agent.review_finding(verdict)
    assert review["summary"] == "À vérifier."
    assert verdict.severity == before == "HIGH"


def test_configured_default_model_is_current_api_flash_model_and_404_is_actionable(monkeypatch, tmp_path):
    assert ai_agent.DEFAULT_MODEL == "gemini-3.8-flash"
    monkeypatch.setattr(ai_agent, "PROJECT_ENV", tmp_path / "absent.env")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai_agent, "urlopen", lambda *_args, **_kwargs: (_ for _ in ()).throw(
        HTTPError("https://example.invalid", 404, "not found", {}, io.BytesIO(b"model unavailable"))))
    with pytest.raises(ai_agent.AIReviewError, match="Vérifie GEMINI_MODEL"):
        ai_agent.review_finding(sample_verdict(), model="unavailable-model")


def test_empty_or_whitespace_model_configuration_is_rejected(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_agent, "PROJECT_ENV", tmp_path / "absent.env")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    with pytest.raises(ai_agent.AIReviewError, match="GEMINI_MODEL"):
        ai_agent.review_finding(sample_verdict(), model="   ")
