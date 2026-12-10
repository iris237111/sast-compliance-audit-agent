"""Mappings CWE vers des exigences candidates OWASP ASVS 5.0.0.

Les identifiants et descriptions sont vérifiés dans le JSON officiel ASVS 5.0.0.
Une correspondance statique reste une piste de revue, jamais une preuve de conformité.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass


ASVS_VERSION = "5.0.0"
ASVS_SOURCE = "https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.json"


@dataclass(frozen=True)
class ASVSMapping:
    cwe: str
    requirement: str
    title: str
    explanation: str
    remediation: str
    mapping_type: str = "candidate"
    version: str = ASVS_VERSION

    @property
    def reference(self) -> str:
        return f"v{self.version}-{self.requirement}"

    def to_dict(self) -> dict[str, str]:
        return {**asdict(self), "reference": self.reference, "source": ASVS_SOURCE}


ASVS_MAPPINGS: dict[str, ASVSMapping] = {
    "CWE-79": ASVSMapping(
        "CWE-79", "V1.2.1", "Encodage de sortie contextuel",
        "ASVS exige l'encodage adapté au contexte HTML, XML ou HTTP; candidat pertinent pour une alerte XSS.",
        "Encoder les données selon le contexte de sortie et éviter l'insertion HTML non sécurisée.",
    ),
    "CWE-89": ASVSMapping(
        "CWE-89", "V1.2.4", "Prévention des injections dans les requêtes",
        "L'exigence traite explicitement les requêtes SQL et autres requêtes de données.",
        "Utiliser des requêtes paramétrées ou un ORM et séparer les données de la structure de la requête.",
        "direct_candidate",
    ),
    "CWE-78": ASVSMapping(
        "CWE-78", "V1.2.5", "Prévention de l'injection de commande système",
        "L'exigence traite explicitement l'injection de commande OS.",
        "Éviter le shell; passer les arguments séparément et valider chaque valeur avec une liste autorisée.",
        "direct_candidate",
    ),
    "CWE-611": ASVSMapping(
        "CWE-611", "V1.5.1", "Configuration restrictive des parseurs XML",
        "L'exigence traite explicitement les entités XML externes et le risque XXE.",
        "Désactiver la résolution des entités externes et utiliser une configuration XML restrictive.",
        "direct_candidate",
    ),
}


def mappings_for(cwes: list[str]) -> list[ASVSMapping]:
    return [ASVS_MAPPINGS[cwe] for cwe in sorted(set(cwes)) if cwe in ASVS_MAPPINGS]


def mapping_records(cwes: list[str]) -> list[dict[str, str]]:
    return [mapping.to_dict() for mapping in mappings_for(cwes)]


def remediation_for(cwes: list[str]) -> list[str]:
    return list(dict.fromkeys(mapping.remediation for mapping in mappings_for(cwes)))
