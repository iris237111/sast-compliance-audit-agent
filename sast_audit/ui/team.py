"""Lecture des échanges d’un constat et autorisation de la revue assistée."""
from __future__ import annotations

from html import escape

from ..collaboration import ACTIONS, MAX_CALLS, ROLES
from .access import groq_available
from .components import finding_name, html, ordered, section, switch_to
from .state import run_assisted_review


def _timeline(st, review: dict) -> None:
    entries = []
    for number, event in enumerate(review["events"], 1):
        role = ROLES.index(event["agent"])
        kind = " challenge" if event["action"].startswith("ask_") else ""
        entries.append(
            f'<li class="turn role-{role}{kind}"><span aria-hidden="true">{number:02d}</span>'
            f'<div class="actor">{escape(event["agent"])}<small>{escape(event["origin"])}</small></div>'
            f'<div><strong>{escape(event["label"])}</strong><p>{escape(event["result"])}</p></div></li>'
        )
    html(st, '<ol class="review-log" aria-label="Journal des décisions">' + "".join(entries) + "</ol>")


def _checks(st, review: dict) -> None:
    items = "".join(f"<li>{escape(item)}</li>" for item in review["checks"])
    html(st, f'<div class="work-order"><span>Plan de vérification humaine</span>'
         f'<h2>{escape(ACTIONS[review["route"]])}</h2><ol>{items}</ol></div>')


def _request(st, audit: dict, case_id: str) -> None:
    if audit.get("assistance_started"):
        st.warning("Une revue a déjà été lancée sur cet audit. Le journal local est conservé.")
        return
    with st.expander("Activer les quatre agents avec Groq"):
        st.write("Chaque rôle choisit un contrôle ou une suite à donner. Une seule revue collective par audit, "
                 f"jusqu’à {MAX_CALLS} requêtes, sans relance automatique. La sévérité et la confiance restent protégées.")
        st.caption("Envoi limité aux nombres d’alertes et d’outils, statuts, niveaux, accords, qualité des preuves, "
                   "identifiants ASVS et résultats structurés des contrôles. Aucun nom de fichier, message ou code source.")
        if not groq_available():
            if st.session_state["prisme_hosted"]:
                st.info("Groq est indisponible pour cette session. Le journal et les vérifications des agents restent disponibles.")
            else:
                st.info("Clé Groq absente. La revue locale fonctionne. Pour utiliser Groq, configure GROQ_API_KEY dans .env et relance Prisme.")
            return
        consent = st.checkbox("J’autorise cet envoi à Groq pour ce constat.",
                              key=f"team-consent-{audit['audit_id']}-{case_id}")
        if st.button("Lancer la revue collective", key="team-start", disabled=not consent, type="primary"):
            status = st.empty()
            def update(role: str, number: int) -> None:
                status.info(f"{role} · décision demandée à Groq ({number}/{MAX_CALLS})")
            run_assisted_review(audit, case_id, consent=consent, progress=update)
            st.rerun()


def show_review(st, audit: dict) -> None:
    choices = {v.dedup_id: v for v in ordered(audit["verdicts"])}
    assisted = audit.get("assisted_review")
    key = f"team-case-{audit['audit_id']}"
    focus = st.session_state.pop("focus_case", None)
    if focus in choices:
        st.session_state[key] = focus
    elif key not in st.session_state and assisted:
        st.session_state[key] = assisted["case_id"]

    def name(case_id: str) -> str:
        v = choices[case_id]
        return f"{finding_name(v)} · {v.finding.path} · ligne {v.finding.line}"

    case_id = st.selectbox("Constat à suivre", list(choices), key=key, format_func=name)
    local = audit["agent_reviews"][case_id]
    current = assisted if assisted and assisted["case_id"] == case_id else None
    review = current or local
    if current:
        st.caption(f"Revue sur demande · {review['accepted']} décisions Groq acceptées sur "
                   f"{review['requests']} tentatives. Résultat mémorisé pour cet audit.")
        if review.get("provider") == "Groq":
            model = review.get("model") or "modèle configuré"
            role_counts = " · ".join(f"{role}: {count}" for role, count in review.get("groq_decisions_by_role", {}).items())
            st.success(f"Mode agentique actif · Groq / {model} · {role_counts}")
        if current["fallback"]:
            st.warning(current["fallback"] + " Les décisions restantes ont été prises localement.")
    elif assisted:
        st.caption("Revue locale. Le budget collectif a servi au constat suivant.")
        st.text(name(assisted["case_id"]))
    else:
        _request(st, audit, case_id)
    count = len(review["observations"])
    handoff = "Réexamen effectué" if review["feedback"] else "Transmission directe"
    section(st, "Journal des décisions", f"{handoff} · {count} contrôles dans cette revue · {len(review['events'])} interventions")
    _timeline(st, review)
    with st.expander("Mémoire partagée du constat"):
        st.caption("Les agents réutilisent ces observations pendant la revue. Un nouvel audit ouvre une mémoire vide.")
        if current:
            st.write("Contrôles locaux transmis aux agents")
            st.json(local["observations"])
        st.write("Résultats des outils de vérification")
        st.json(review["observations"])
        if current:
            st.write("Décisions initiales sans Groq")
            _timeline(st, local)
    _checks(st, review)
    if st.button("Ouvrir ce constat", key="inspect-team-case", icon=":material/policy:"):
        st.session_state["selected_finding"] = case_id
        switch_to(st, "findings.py")
