"""Contrôle d'accès réservé à l'entrée hébergée. Le fournisseur vérifie le code."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from http.client import HTTPException, HTTPSConnection
import json
import os
import re
from threading import Lock
import time

import streamlit as st


CODE_TTL = 10 * 60
SESSION_TTL = 60 * 60
MAX_ATTEMPTS = 5


class AccessError(Exception):
    """Message générique affichable, sans contenu de réponse ni secret."""


@dataclass(frozen=True)
class WorkOS:
    client_id: str
    api_key: str = field(repr=False)
    groq_emails: tuple[str, ...] = ()

    def _post(self, endpoint: str, payload: dict, *, bearer: bool = False) -> dict:
        # HTTPSConnection ne suit pas les redirections vers un autre hôte.
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if bearer:
            headers["Authorization"] = "Bearer " + self.api_key
        conn = HTTPSConnection("api.workos.com", timeout=10)
        try:
            conn.request("POST", "/user_management/" + endpoint, json.dumps(payload), headers)
            response = conn.getresponse()
            if response.status == 429:
                raise AccessError("Trop de demandes. Réessaie dans quelques minutes.")
            if response.status not in (200, 201):
                if endpoint == "authenticate" and response.status in (400, 401, 403, 422):
                    raise AccessError("Code refusé ou expiré. Vérifie le code ou demande un nouvel envoi.")
                raise AccessError("Connexion indisponible. Vérifie la configuration de Magic Auth.")
            result = json.loads(response.read(65536))
            if not isinstance(result, dict):
                raise ValueError("Invalid response")
            return result
        except (OSError, HTTPException, ValueError, RecursionError):
            raise AccessError("Service de connexion indisponible. Réessaie plus tard.") from None
        finally:
            conn.close()

    def send(self, email: str) -> str:
        result = self._post("magic_auth", {"email": email}, bearer=True)
        if not result.get("id") or str(result.get("email", "")).lower() != email:
            raise AccessError("Envoi non confirmé. Réessaie plus tard.")
        # La réponse de création peut contenir le code. Ne jamais le conserver.
        return result.get("radar_auth_attempt_id") or ""

    def verify(self, email: str, code: str, radar_id: str) -> None:
        payload = {"client_id": self.client_id, "client_secret": self.api_key,
                   "grant_type": "urn:workos:oauth:grant-type:magic-auth:code",
                   "email": email, "code": code}
        if radar_id:
            payload["radar_auth_attempt_id"] = radar_id
        result = self._post("authenticate", payload)
        user = result.get("user")
        if (not isinstance(user, dict) or not user.get("id") or not result.get("access_token")
                or user.get("email_verified") is not True or str(user.get("email")).lower() != email
                or result.get("authentication_method", "MagicAuth") != "MagicAuth"
                or result.get("impersonator")):
            raise AccessError("Identité non confirmée. Recommence la connexion.")


def _settings() -> WorkOS | None:
    try:
        cfg = st.secrets["workos"]
        client, key = cfg["client_id"], cfg["api_key"]
        allowed = cfg.get("groq_emails", [])
    except (KeyError, FileNotFoundError, TypeError):
        return None
    if not (isinstance(client, str) and client.startswith("client_")
            and isinstance(key, str) and key.startswith("sk_")):
        return None
    emails = tuple(e.strip().lower() for e in allowed if isinstance(e, str)) if isinstance(allowed, list) else ()
    return WorkOS(client, key, emails)


class AttemptLimits:
    """Limites par processus, partagées entre les sessions, en plus de celles de WorkOS."""

    def __init__(self):
        self.lock = Lock()
        self.events = {"send": deque(), "verify": deque()}

    def allow(self, action: str, email: str) -> bool:
        with self.lock:
            now = time.monotonic()
            events = self.events[action]
            while events and events[0][0] <= now - CODE_TTL:
                events.popleft()
            times = [at for at, who in events if who == email]
            if action == "send":
                if len(events) >= 40 or len(times) >= 3 or (times and now - times[-1] < 60):
                    return False
            elif len(events) >= 150 or len(times) >= MAX_ATTEMPTS:
                return False
            events.append((now, email))
            return True


@st.cache_resource
def _limits() -> AttemptLimits:
    return AttemptLimits()


def groq_available() -> bool:
    if st.session_state.get("prisme_hosted", False) and not st.session_state.get("_groq_allowed", False):
        return False
    return bool(os.environ.get("GROQ_API_KEY", "").strip())


def _forget_session() -> None:
    st.session_state.clear()
    st.rerun()


def _login_form(provider: WorkOS) -> None:
    pending = st.session_state.get("_magic_pending")
    if pending and (time.monotonic() >= pending["until"] or pending["attempts"] >= MAX_ATTEMPTS):
        st.session_state.pop("_magic_pending")
        pending = None
        st.warning("Ce code a expiré ou le nombre d’essais est atteint. Demande un nouveau code.")
    if not pending:
        st.title("Accéder à Prisme")
        st.write("Reçois un code à six chiffres par e-mail. Aucune invitation nécessaire.")
        with st.form("send-code"):
            address = st.text_input("Adresse e-mail", autocomplete="email", max_chars=254,
                                    placeholder="prenom@exemple.fr").strip().lower()
            submit = st.form_submit_button("Recevoir mon code", type="primary", width="stretch")
        st.caption("WorkOS vérifie ton adresse pour créer ou retrouver ton compte. Le code expire après 10 minutes.")
        if submit:
            if len(address) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", address):
                st.error("Saisis une adresse e-mail valide.")
                return
            if not _limits().allow("send", address):
                st.warning("Patiente avant de redemander un code. Trois envois maximum par adresse en dix minutes.")
                return
            radar_id = provider.send(address)
            st.session_state["_magic_pending"] = {"email": address, "until": time.monotonic() + CODE_TTL,
                                                   "attempts": 0, "radar": radar_id}
            st.rerun()
        return

    st.title("Vérifie tes e-mails")
    st.text(pending["email"])
    with st.form("check-code", clear_on_submit=True):
        code = st.text_input("Code à six chiffres", max_chars=6, autocomplete="one-time-code", type="password")
        submit = st.form_submit_button("Ouvrir Prisme", type="primary", width="stretch")
    if st.button("Changer d’adresse ou demander un nouveau code", key="change-email"):
        st.session_state.pop("_magic_pending")
        st.rerun()
    if submit:
        if not re.fullmatch("[0-9]{6}", code):
            st.error("Le code doit contenir six chiffres.")
            return
        if not _limits().allow("verify", pending["email"]):
            st.error("Trop d’essais. Réessaie dans dix minutes.")
            return
        pending["attempts"] += 1
        provider.verify(pending["email"], code, pending["radar"])
        st.session_state.pop("_magic_pending")
        st.session_state["_verified_login"] = (provider.client_id, pending["email"], time.monotonic() + SESSION_TTL)
        st.rerun()


def require_login() -> None:
    """Vérifier la session avant d'initialiser un audit, y compris après navigation."""
    provider = _settings()
    login = st.session_state.get("_verified_login")
    if login:
        if not provider or login[0] != provider.client_id or time.monotonic() >= login[2]:
            _forget_session()
        st.session_state["_groq_allowed"] = login[1] in provider.groq_emails
        return
    with st.container(horizontal_alignment="center"):
        with st.container(width=460, border=True):
            st.html('<div class="wordmark"><i></i>Prisme<span>SAST</span></div>')
            if provider:
                try:
                    _login_form(provider)
                except AccessError as exc:
                    st.error(str(exc))
            else:
                st.info("L’accès par e-mail est en cours de configuration.")
    st.stop()


def logout_button() -> None:
    if st.button("Se déconnecter", key="logout", icon=":material/logout:", width="stretch"):
        _forget_session()
