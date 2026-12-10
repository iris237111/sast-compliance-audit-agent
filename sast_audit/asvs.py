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
    official_description: str
    explanation: str
    remediation: str
    mapping_type: str = "direct_candidate"
    version: str = ASVS_VERSION

    @property
    def reference(self) -> str:
        return f"v{self.version}-{self.requirement}"

    def to_dict(self) -> dict[str, str]:
        return {**asdict(self), "reference": self.reference, "source": ASVS_SOURCE}


ASVS_MAPPINGS: dict[str, ASVSMapping] = {
    "CWE-79": ASVSMapping(
        "CWE-79", "V1.2.1", "Encodage de sortie contextuel",
        "Verify that output encoding for an HTTP response, HTML document, or XML document is relevant for the context required, such as encoding the relevant characters for HTML elements, HTML attributes, HTML comments, CSS, or HTTP header fields, to avoid changing the message or document structure.",
        "L'exigence vise précisément l'encodage contextuel de sortie, souvent pertinent pour une alerte XSS; le contexte doit être confirmé.",
        "Encoder les données selon le contexte de sortie et éviter l'insertion HTML non sécurisée.",
    ),
    "CWE-89": ASVSMapping(
        "CWE-89", "V1.2.4", "Prévention des injections dans les requêtes",
        "Verify that data selection or database queries (e.g., SQL, HQL, NoSQL, Cypher) use parameterized queries, ORMs, entity frameworks, or are otherwise protected from SQL Injection and other database injection attacks. This is also relevant when writing stored procedures.",
        "L'exigence traite explicitement les requêtes SQL et autres requêtes de données.",
        "Utiliser des requêtes paramétrées ou un ORM et séparer les données de la structure de la requête.",
    ),
    "CWE-78": ASVSMapping(
        "CWE-78", "V1.2.5", "Prévention de l'injection de commande système",
        "Verify that the application protects against OS command injection and that operating system calls use parameterized OS queries or use contextual command line output encoding.",
        "L'exigence traite explicitement l'injection de commande OS.",
        "Éviter le shell; passer les arguments séparément et valider chaque valeur avec une liste autorisée.",
    ),
    "CWE-611": ASVSMapping(
        "CWE-611", "V1.5.1", "Configuration restrictive des parseurs XML",
        "Verify that the application configures XML parsers to use a restrictive configuration and that unsafe features such as resolving external entities are disabled to prevent XML eXternal Entity (XXE) attacks.",
        "L'exigence traite explicitement les entités XML externes et le risque XXE.",
        "Désactiver la résolution des entités externes et utiliser une configuration XML restrictive.",
    ),
    "CWE-22": ASVSMapping(
        "CWE-22", "V5.3.2", "Validation des chemins de fichiers",
        "Verify that when the application creates file paths for file operations, instead of user-submitted filenames, it uses internally generated or trusted data, or if user-submitted filenames or file metadata must be used, strict validation and sanitization must be applied. This is to protect against path traversal, local or remote file inclusion (LFI, RFI), and server-side request forgery (SSRF) attacks.",
        "Le libellé nomme explicitement path traversal; confirmer que l'alerte porte sur la création ou le traitement d'un chemin.",
        "Construire les chemins depuis une racine autorisée, normaliser puis vérifier leur confinement; ne pas faire confiance aux noms fournis.",
    ),
    "CWE-502": ASVSMapping(
        "CWE-502", "V1.5.2", "Désérialisation sûre",
        "Verify that deserialization of untrusted data enforces safe input handling, such as using an allowlist of object types or restricting client-defined object types, to prevent deserialization attacks. Deserialization mechanisms that are explicitly defined as insecure must not be used with untrusted input.",
        "Le libellé traite explicitement la désérialisation de données non fiables; la technologie et le flux restent à vérifier.",
        "Éviter les mécanismes de désérialisation non sûrs et restreindre les types acceptés par liste d'autorisation.",
    ),
    "CWE-918": ASVSMapping(
        "CWE-918", "V1.3.6", "Protection contre SSRF",
        "Verify that the application protects against Server-side Request Forgery (SSRF) attacks, by validating untrusted data against an allowlist of protocols, domains, paths and ports and sanitizing potentially dangerous characters before using the data to call another service.",
        "Exigence directement dédiée au SSRF; une alerte CWE-918 reste une candidate à confronter au flux réseau réel.",
        "Restreindre protocoles, hôtes, ports et chemins avec une liste d'autorisation, puis contrôler les redirections et les résolutions DNS.",
    ),
    "CWE-307": ASVSMapping(
        "CWE-307", "V6.3.1", "Protection contre les tentatives d'authentification automatisées",
        "Verify that controls to prevent attacks such as credential stuffing and password brute force are implemented according to the application's security documentation.",
        "Correspondance contextuelle: cette exigence porte sur le contrôle des tentatives automatisées, pas sur toutes les faiblesses d'authentification.",
        "Mettre en place des limites de débit et des défenses anti-automatisation sans créer de verrouillage exploitable.",
        "contextual_candidate",
    ),
    "CWE-521": ASVSMapping(
        "CWE-521", "V6.2.1", "Longueur minimale des mots de passe",
        "Verify that user set passwords are at least 8 characters in length although a minimum of 15 characters is strongly recommended.",
        "Correspondance directe candidate pour les exigences de longueur; CWE-521 peut couvrir d'autres aspects de complexité qui ne sont pas tous traités ici.",
        "Exiger au moins 8 caractères et privilégier 15, en permettant les mots de passe longs et les gestionnaires de mots de passe.",
        "contextual_candidate",
    ),
    "CWE-90": ASVSMapping(
        "CWE-90", "V1.2.6", "Prévention des injections LDAP",
        "Verify that the application protects against LDAP injection vulnerabilities, or that specific security controls to prevent LDAP injection have been implemented.",
        "Candidat direct: cette exigence nomme les vulnérabilités d'injection LDAP; confirmer qu'une donnée non fiable influence bien une requête LDAP.",
        "Construire les filtres LDAP avec les API de requête sûres et encoder les valeurs selon la syntaxe LDAP.",
    ),
    "CWE-643": ASVSMapping(
        "CWE-643", "V1.2.7", "Prévention des injections XPath",
        "Verify that the application is protected against XPath injection attacks by using query parameterization or precompiled queries.",
        "Candidat direct: l'exigence ASVS porte explicitement sur XPath injection; vérifier que le constat concerne une requête XPath dynamique.",
        "Utiliser des expressions XPath précompilées ou paramétrées; ne pas concaténer des valeurs non fiables dans l'expression.",
    ),
    "CWE-1336": ASVSMapping(
        "CWE-1336", "V1.3.7", "Prévention des injections de modèles",
        "Verify that the application protects against template injection attacks by not allowing templates to be built based on untrusted input. Where there is no alternative, any untrusted input being included dynamically during template creation must be sanitized or strictly validated.",
        "Candidat direct: l'exigence traite les attaques d'injection dans un moteur de modèles; confirmer la technologie et que l'entrée contrôle la construction du modèle.",
        "Ne pas construire de modèle depuis une entrée non fiable; sinon appliquer une validation stricte ou un assainissement adapté au moteur.",
    ),
}


def mappings_for(cwes: list[str]) -> list[ASVSMapping]:
    return [ASVS_MAPPINGS[cwe] for cwe in sorted(set(cwes)) if cwe in ASVS_MAPPINGS]


def mapping_records(cwes: list[str]) -> list[dict[str, str]]:
    return [mapping.to_dict() for mapping in mappings_for(cwes)]


def remediation_for(cwes: list[str]) -> list[str]:
    return list(dict.fromkeys(mapping.remediation for mapping in mappings_for(cwes)))
