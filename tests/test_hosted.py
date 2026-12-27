"""Tests isolés de l'entrée Streamlit hébergée, sans appels réseau."""
import json
from pathlib import Path
import time

import pytest

pytest.importorskip("streamlit", minversion="1.50")
from streamlit.testing.v1 import AppTest
from sast_audit.ui import access


EMAIL = "demo@example.org"


def submit(view, label):
    return next(b for b in view.button if b.label == label).click().run()


@pytest.fixture
def guest(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("La démo en ligne ne doit ni lire .env, ni lancer de scanner, ni appeler Groq")

    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setattr(access, "HTTPSConnection", unexpected)
    limits = access.AttemptLimits()
    monkeypatch.setattr(access, "_limits", lambda: limits)
    monkeypatch.setattr("sast_audit.ui.navigation.load_project_env", unexpected)
    monkeypatch.setattr("sast_audit.ai_agent.load_project_env", unexpected)
    monkeypatch.setattr("sast_audit.ai_agent.request_json", unexpected)
    monkeypatch.setattr("sast_audit.orchestrator.SASTOrchestrator.run_source", unexpected)
    entry = Path(__file__).resolve().parents[1] / "streamlit_app.py"
    view = AppTest.from_file(str(entry), default_timeout=30)
    view.secrets["workos"] = {"client_id": "client_test", "api_key": "sk_test"}
    return view


@pytest.fixture
def cloud(guest):
    guest.session_state["_verified_login"] = ("client_test", EMAIL, time.monotonic() + 300)
    return guest


@pytest.mark.parametrize("settings", [{"OTHER": True}, {"workos": {}}, {"workos": {"api_key": "sk_test"}}])
def test_closed_before_activation(guest, settings):
    guest.secrets = settings
    guest.run()
    assert not guest.exception and guest.info
    assert "sast_audit" not in guest.session_state
    assert not guest.button and not guest.get("file_uploader")


def test_login_and_logout_require_provider_verification(guest, monkeypatch):
    calls = []

    def fake_post(self, endpoint, payload, **kwargs):
        calls.append(endpoint)
        assert payload["email"] == EMAIL
        if endpoint == "magic_auth":
            return {"id": "magic_auth_test", "email": EMAIL, "code": "012345", "radar_auth_attempt_id": "radar_test"}
        assert payload["radar_auth_attempt_id"] == "radar_test"
        if payload["code"] != "012345":
            raise access.AccessError("Code refusé")
        return {"access_token": "unused-token", "user": {"id": "user_test", "email_verified": True, "email": EMAIL}}

    monkeypatch.setattr(access.WorkOS, "_post", fake_post)
    guest.run()
    assert not guest.exception and "sast_audit" not in guest.session_state
    guest.text_input[0].set_value("not-an-email")
    submit(guest, "Recevoir mon code")
    assert not calls and guest.error
    guest.text_input[0].set_value(EMAIL)
    submit(guest, "Recevoir mon code")
    assert "012345" not in str(guest.session_state["_magic_pending"])
    guest.text_input[0].set_value("100000")
    submit(guest, "Ouvrir Prisme")
    assert guest.error and "sast_audit" not in guest.session_state
    guest.text_input[0].set_value("012345")
    submit(guest, "Ouvrir Prisme")
    assert not guest.exception and guest.session_state["sast_audit"]["mode"] == "demo"
    assert "unused-token" not in str(guest.session_state["_verified_login"])
    guest.button(key="logout").click().run()
    assert not guest.exception and "sast_audit" not in guest.session_state
    assert "_verified_login" not in guest.session_state
    assert calls == ["magic_auth", "authenticate", "authenticate"]


@pytest.mark.parametrize("email, verified", [(EMAIL, False), ("another@example.org", True)])
def test_provider_cannot_authenticate_other_or_unverified_address(monkeypatch, email, verified):
    response = {"user": {"id": "test", "email": email, "email_verified": verified}, "access_token": "test"}
    monkeypatch.setattr(access.WorkOS, "_post", lambda *args: response)
    with pytest.raises(access.AccessError):
        access.WorkOS("client_test", "sk_test").verify(EMAIL, "123456", "")


def test_expiration_and_rate_limit(guest):
    limits = access.AttemptLimits()
    assert limits.allow("send", EMAIL)
    assert not limits.allow("send", EMAIL)
    assert all(limits.allow("verify", EMAIL) for _ in range(access.MAX_ATTEMPTS))
    assert not limits.allow("verify", EMAIL)
    guest.session_state["_magic_pending"] = {"email": EMAIL, "until": 0, "attempts": 0}
    guest.run()
    assert guest.warning and "_magic_pending" not in guest.session_state
    guest.session_state["_verified_login"] = ("client_test", EMAIL, 0)
    guest.run()
    assert "sast_audit" not in guest.session_state and "_verified_login" not in guest.session_state


def test_requests_use_workos_only_and_do_not_store_codes(monkeypatch):
    calls = []

    class Connection:
        def __init__(self, host, timeout):
            assert host == "api.workos.com" and timeout == 10

        def request(self, method, path, body, headers):
            calls.append((method, path, json.loads(body), headers))

        def getresponse(self):
            return self

        status = 201

        def read(self, limit):
            if len(calls) == 1:
                return json.dumps({"id": "magic", "email": EMAIL, "code": "012345"}).encode()
            return json.dumps({"user": {"id": "u", "email": EMAIL, "email_verified": True},
                               "authentication_method": "MagicAuth", "access_token": "mock"}).encode()

        def close(self):
            pass

    monkeypatch.setattr(access, "HTTPSConnection", Connection)
    provider = access.WorkOS("client_test", "sk_test")
    assert provider.send(EMAIL) == ""
    assert provider.verify(EMAIL, "012345", "") is None
    assert calls[0][:3] == ("POST", "/user_management/magic_auth", {"email": EMAIL})
    assert calls[0][3]["Authorization"] == "Bearer sk_test"
    assert calls[1][1] == "/user_management/authenticate"
    assert calls[1][2] == {"client_id": "client_test", "client_secret": "sk_test", "code": "012345",
                           "email": EMAIL, "grant_type": "urn:workos:oauth:grant-type:magic-auth:code"}


def test_login_service_failure_never_displays_server_response(guest, monkeypatch):
    class Refused:
        def __init__(self, host, **kwargs):
            pass

        def request(self, *args):
            raise TimeoutError("diagnostic-confidentiel")

        def close(self):
            pass

    monkeypatch.setattr(access, "HTTPSConnection", Refused)
    guest.run().text_input[0].set_value(EMAIL)
    submit(guest, "Recevoir mon code")
    assert not guest.exception and guest.error
    assert "diagnostic-confidentiel" not in guest.error[0].value
    assert "_magic_pending" not in guest.session_state and "sast_audit" not in guest.session_state


def test_cloud_groq_requires_explicit_email_allowlist(cloud, monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "unit-test")
    cloud.run().button(key="home-new-analysis").click().run()
    assert not cloud.checkbox
    cloud.secrets["workos"]["groq_emails"] = [EMAIL]
    cloud.run()
    assert any(c.key.startswith("launch-groq-") for c in cloud.checkbox)


def test_hosted_archive_does_not_expose_local_scanner(cloud):
    cloud.run()
    assert not cloud.exception
    cloud.button(key="home-new-analysis").click().run()
    assert "Scanner un dépôt" not in cloud.radio(key="source-mode").options
    assert not cloud.text_input
    cloud.radio(key="source-mode").set_value("Exécution archivée").run()
    cloud.button(key="load-archive").click().run()
    assert not cloud.exception
    audit = cloud.session_state["sast_audit"]
    assert audit["mode"] == "import" and not audit["assisted_review"]
    assert [audit["execution"][k]["finding_count"] for k in ("Semgrep", "CodeQL")] == [1, 0]
    assert len(audit["verdicts"]) == 1
    assert "CWE-89" in audit["verdicts"][0].finding.cwes


def test_hosted_journal_reports_and_benchmarks(cloud):
    cloud.run()
    assert not cloud.exception and cloud.session_state["sast_audit"]["mode"] == "demo"
    cloud.button(key="open-0").click().run()
    assert not any(b.key and b.key.startswith("ai-review-") for b in cloud.button)
    cloud.button(key="case-to-team").click().run()
    assert not cloud.exception and not any(b.key == "team-start" for b in cloud.button)
    next(b for b in cloud.button if b.label == "Ouvrir le rapport").click().run()
    assert len(cloud.get("download_button")) == 2
    cloud.switch_page("sast_audit/ui/pages/evaluation.py").run()
    assert not cloud.exception and len(cloud.get("download_button")) == 1


def test_hosted_import_explains_upload_destination(cloud):
    cloud.run().button(key="home-import-reports").click().run()
    assert not cloud.exception and len(cloud.get("file_uploader")) == 2
    assert any("serveur d’hébergement" in block.proto.body for block in cloud.get("html"))
    assert not cloud.text_input
