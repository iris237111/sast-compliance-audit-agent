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


def review_content(extra=None):
    content = {
        "summary": "À vérifier par un analyste.",
        "evidence_level": "insufficient_context",
        "review_steps": ["Examiner le flux concerné."],
        "asvs_note": "Référence candidate à confirmer manuellement.",
        "remediation": "Valider les entrées et appliquer une correction adaptée au contexte.",
    }
    if extra:
        content.update(extra)
    return content


def valid_response(content=None):
    return {
        "model": "openai/gpt-oss-20b",
        "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(content or review_content(), ensure_ascii=False)}}],
    }


def sample_verdict():
    return arbitrate([Finding("Semgrep", "sql", "unsafe message not sent", "HIGH", "C:/private/app.py", 4,
                              ["CWE-89"], "MEDIUM")])[0]


def absent_env(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_agent, "PROJECT_ENV", tmp_path / "absent.env")


def test_missing_key_is_a_clear_error(monkeypatch, tmp_path):
    absent_env(monkeypatch, tmp_path)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(ai_agent.AIReviewError, match="GROQ_API_KEY"):
        ai_agent.review_finding(sample_verdict())


def test_local_env_reads_groq_key_without_overriding_process_environment(monkeypatch, tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("GROQ_API_KEY=example-key\nGROQ_MODEL=openai/gpt-oss-20b\n", encoding="utf-8")
    monkeypatch.setattr(ai_agent, "PROJECT_ENV", env_file)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setenv("GROQ_MODEL", "process-model")
    ai_agent.load_project_env()
    assert __import__("os").environ["GROQ_API_KEY"] == "example-key"
    assert __import__("os").environ["GROQ_MODEL"] == "process-model"


def test_groq_structured_request_is_bounded_and_sends_only_safe_metadata(monkeypatch, tmp_path):
    absent_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    captured = {}

    def request(req, timeout):
        captured["body"] = json.loads(req.data.decode())
        captured["headers"] = req.headers
        captured["url"] = req.full_url
        captured["timeout"] = timeout
        return Response(valid_response())

    monkeypatch.setattr(ai_agent, "urlopen", request)
    result = ai_agent.review_finding(sample_verdict())
    body = captured["body"]
    encoded = json.dumps(body, ensure_ascii=False)
    assert result["summary"] == "À vérifier par un analyste."
    assert result["model"] == "openai/gpt-oss-20b"
    assert captured["url"] == ai_agent.GROQ_URL
    assert captured["timeout"] == 30
    assert captured["headers"]["Authorization"] == "Bearer test-key"
    assert captured["headers"]["User-agent"] == ai_agent.HTTP_USER_AGENT
    assert captured["headers"]["Accept"] == "application/json"
    assert "unsafe message not sent" not in encoded
    assert "C:/private" not in encoded
    assert "source_snippet" not in encoded
    assert body["model"] == "openai/gpt-oss-20b"
    assert body["max_completion_tokens"] == 800
    assert body["reasoning_effort"] == "low"
    assert body["response_format"] == {"type": "json_object"}
    assert "objet JSON valide" in body["messages"][0]["content"]
    assert "Ne recommande jamais l'échappement manuel" in body["messages"][0]["content"]


def test_model_response_with_fenced_json_is_parsed(monkeypatch, tmp_path):
    absent_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    response = valid_response()
    response["choices"][0]["message"]["content"] = f"```json\n{json.dumps(review_content(), ensure_ascii=False)}\n```"
    monkeypatch.setattr(ai_agent, "urlopen", lambda request, timeout: Response(response))
    assert ai_agent.review_finding(sample_verdict())["evidence_level"] == "insufficient_context"


def test_model_does_not_change_deterministic_severity(monkeypatch, tmp_path):
    absent_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.setattr(ai_agent, "urlopen", lambda request, timeout: Response(valid_response({**review_content(), "severity": "LOW"})))
    verdict = sample_verdict()
    before = verdict.severity
    review = ai_agent.review_finding(verdict)
    assert review["summary"] == "À vérifier par un analyste."
    assert verdict.severity == before == "HIGH"


@pytest.mark.parametrize(("status", "message"), [
    (401, "pas reconnu"), (403, "même clé que ton test PowerShell"), (404, "GROQ_MODEL"),
    (429, "limite gratuite"), (503, "HTTP 503"),
])
def test_api_errors_are_clear_and_never_retried(monkeypatch, tmp_path, status, message):
    absent_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    calls = []

    def fail(*_args, **_kwargs):
        calls.append(True)
        raise HTTPError("https://example.invalid", status, "error", {}, io.BytesIO(b"provider response"))

    monkeypatch.setattr(ai_agent, "urlopen", fail)
    with pytest.raises(ai_agent.AIReviewError, match=message) as error:
        ai_agent.review_finding(sample_verdict())
    assert calls == [True]
    assert "test-key" not in str(error.value)
    if status == 403:
        assert "provider response" in str(error.value)


def test_timeout_is_reported_without_retry(monkeypatch, tmp_path):
    absent_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    calls = []

    def timeout(*_args, **_kwargs):
        calls.append(True)
        raise TimeoutError("read timed out")

    monkeypatch.setattr(ai_agent, "urlopen", timeout)
    with pytest.raises(ai_agent.AIReviewError, match="délai dépassé"):
        ai_agent.review_finding(sample_verdict())
    assert calls == [True]


@pytest.mark.parametrize(("provider_code", "message"), [
    ("model_permission_blocked_org", "organisation"),
    ("model_permission_blocked_project", "projet associé à la clé"),
    ("model_terms_required", "conditions du modèle"),
])
def test_forbidden_errors_explain_groq_permission_code(monkeypatch, tmp_path, provider_code, message):
    absent_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GROQ_API_KEY", "gsk-test-secret")
    body = json.dumps({"error": {"code": provider_code, "message": "details not shown"}}).encode()
    error = HTTPError("https://example.invalid", 403, "forbidden", {}, io.BytesIO(body))
    monkeypatch.setattr(ai_agent, "urlopen", lambda *_args, **_kwargs: (_ for _ in ()).throw(error))
    with pytest.raises(ai_agent.AIReviewError, match=message) as result:
        ai_agent.review_finding(sample_verdict())
    assert "gsk-test-secret" not in str(result.value)


def test_unknown_forbidden_error_includes_sanitized_provider_detail(monkeypatch, tmp_path):
    absent_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GROQ_API_KEY", "gsk-test-secret")
    body = json.dumps({"error": {
        "code": "permissions_error",
        "message": "Project gsk-test-secret is denied for this request.",
    }}).encode()
    error = HTTPError("https://example.invalid", 403, "forbidden", {}, io.BytesIO(body))
    monkeypatch.setattr(ai_agent, "urlopen", lambda *_args, **_kwargs: (_ for _ in ()).throw(error))
    with pytest.raises(ai_agent.AIReviewError, match="Réponse Groq") as result:
        ai_agent.review_finding(sample_verdict())
    assert "permissions_error" in str(result.value)
    assert "[clé masquée]" in str(result.value)
    assert "gsk-test-secret" not in str(result.value)


def test_cloudflare_1010_explains_client_signature_block(monkeypatch, tmp_path):
    absent_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    error = HTTPError("https://example.invalid", 403, "forbidden", {}, io.BytesIO(b"error code: 1010"))
    monkeypatch.setattr(ai_agent, "urlopen", lambda *_args, **_kwargs: (_ for _ in ()).throw(error))
    with pytest.raises(ai_agent.AIReviewError, match="avant l'analyse du modèle"):
        ai_agent.review_finding(sample_verdict())


def test_truncated_model_response_explains_json_cutoff(monkeypatch, tmp_path):
    absent_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    response = {"choices": [{"finish_reason": "length", "message": {"content": "{"}}]}
    monkeypatch.setattr(ai_agent, "urlopen", lambda request, timeout: Response(response))
    with pytest.raises(ai_agent.AIReviewError, match="coupé sa réponse"):
        ai_agent.review_finding(sample_verdict())


@pytest.mark.parametrize("response", [
    {"choices": []},
    {"choices": [{"finish_reason": "stop", "message": {"content": "not-json"}}]},
    {"choices": [{"finish_reason": "stop", "message": {"content": "{}"}}]},
    {"choices": [{"finish_reason": "stop", "message": {"content": "", "refusal": "no"}}]},
])
def test_invalid_and_empty_model_responses_are_rejected(monkeypatch, tmp_path, response):
    absent_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.setattr(ai_agent, "urlopen", lambda request, timeout: Response(response))
    with pytest.raises(ai_agent.AIReviewError):
        ai_agent.review_finding(sample_verdict())


def test_empty_or_whitespace_model_configuration_is_rejected(monkeypatch, tmp_path):
    absent_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    with pytest.raises(ai_agent.AIReviewError, match="GROQ_MODEL"):
        ai_agent.review_finding(sample_verdict(), model="   ")
