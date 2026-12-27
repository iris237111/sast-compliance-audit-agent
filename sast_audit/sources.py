"""Petits projets Python autorisés. Aucune extraction générale ni exécution du dépôt."""
from __future__ import annotations

from dataclasses import dataclass
from http.client import HTTPException, HTTPSConnection
from io import BytesIO
from pathlib import Path, PureWindowsPath
import re
import stat
import time
from zipfile import BadZipFile, ZipFile, ZIP_DEFLATED, ZIP_STORED
from zlib import error as ZlibError

MIB = 1024 * 1024
MAX_ARCHIVE = 20 * MIB
MAX_SOURCE = 3 * MIB
MAX_FILE = MIB // 2
MAX_FILES = 200
MAX_ENTRIES = 4000
EXAMPLE_REPO = "iris237111/sast-compliance-audit-agent"
EXAMPLE_URL = f"https://github.com/{EXAMPLE_REPO}/tree/main/examples"
_IGNORED = {"venv", "env", "node_modules", "__pycache__", "site-packages", "dist", "build"}
_URL = re.compile(r"https://github\.com/([a-zA-Z0-9][a-zA-Z0-9-]{0,38})/"
                  r"([a-zA-Z0-9_][a-zA-Z0-9_.-]{0,99}?)(?:\.git)?"
                  r"(?:/tree/([a-zA-Z0-9_][a-zA-Z0-9._-]{0,99})(?:/([\w./-]+?))?)?/?")

@dataclass(frozen=True)
class Project:
    files: dict[str, bytes]
    repository: str = ""
    ref: str = ""
    commit: str = ""
    folder: str = ""

    def write_to(self, root: Path) -> None:
        root.mkdir()
        for name, data in self.files.items():
            target = root.joinpath(*_parts(name))
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as handle:
                handle.write(data)


def _parts(path: str) -> list[str]:
    parts = path.split("/")
    if (len(path) > 180 or len(parts) > 18 or
            any(not re.fullmatch(r"[\w .()+-]{1,100}", p) or p[-1] in ". "
                or PureWindowsPath(p).is_reserved() for p in parts)):
        raise ValueError("Nom de fichier ou de dossier invalide. Vérifiez les chemins relatifs.")
    return parts


def _collect(entries, *, folder: str = "") -> dict[str, bytes]:
    files, seen, size = {}, set(), 0
    prefix = folder + "/" if folder else ""
    for path, length, read in entries:
        if not path.startswith(prefix) or not path.endswith(".py"):
            continue
        relative = path[len(prefix):]
        parts = _parts(relative)
        if any(p.startswith(".") or p.casefold() in _IGNORED for p in parts):
            continue
        if relative.casefold() in seen:
            raise ValueError("Deux fichiers ont le même chemin. Choisissez un seul projet.")
        size += length
        if len(files) >= MAX_FILES or size > MAX_SOURCE or length > MAX_FILE:
            raise ValueError("Limite dépassée. Sélectionnez au plus 200 fichiers Python, 512 Kio chacun et 3 Mio au total.")
        data = read()
        if len(data) != length or b"\x00" in data:
            raise ValueError("Fichier Python binaire ou incomplet. Vérifiez le projet.")
        seen.add(relative.casefold())
        files[relative] = data
    if not files:
        raise ValueError("Aucun fichier .py admissible. Vérifiez le dossier et choisissez un projet Python.")
    return files


def from_directory(uploads) -> Project:
    """Le navigateur fournit des chemins relatifs, jamais un chemin du serveur."""
    if not uploads or len(uploads) > MAX_ENTRIES:
        raise ValueError("Choisissez un dossier Python de taille limitée.")
    names = [item.name for item in uploads]
    if any("\\" in n or n.startswith("/") or ".." in n.split("/") for n in names):
        raise ValueError("Chemin de téléversement invalide.")
    head = names[0].partition("/")[0] + "/"
    strip = len(head) if all(n.startswith(head) for n in names) else 0
    if strip:
        _parts(head[:-1])
    return Project(_collect((item.name[strip:], item.size, item.getvalue) for item in uploads))


def _read_member(archive, item):
    if (item.compress_type not in (ZIP_STORED, ZIP_DEFLATED) or item.flag_bits & 1
            or stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFREG)):
        raise ValueError("Un fichier est chiffré, lié ou utilise une compression non prise en charge.")
    with archive.open(item) as handle:
        return handle.read(MAX_FILE + 1)


def from_zip(data: bytes, *, repo: str = "", ref: str = "", folder: str = "") -> Project:
    if len(data) > MAX_ARCHIVE:
        raise ValueError("L’archive dépasse 20 Mio. Sélectionnez directement un dossier plus petit.")
    try:
        with ZipFile(BytesIO(data)) as archive:
            items = archive.infolist()
            if len(items) > MAX_ENTRIES:
                raise ValueError("L’archive dépasse 4 000 entrées. Choisissez un projet plus petit.")
            items = [i for i in items if not i.is_dir()]
            if any(i.orig_filename != i.filename or "\\" in i.filename or i.filename.startswith("/")
                   or ".." in i.filename.split("/") for i in items):
                raise ValueError("L’archive contient des chemins invalides.")
            prefix = ""
            commit = ""
            if repo:
                prefix = items[0].filename.partition("/")[0] + "/" if items else ""
                if not prefix or not all(i.filename.startswith(prefix) for i in items):
                    raise ValueError("Archive GitHub incomplète.")
                _parts(prefix[:-1])
                # Le propriétaire peut autoriser cette analyse sur sa branche publiée.
                if repo.lower() != EXAMPLE_REPO:
                    marker = next((i for i in items if i.filename == prefix + ".prisme-sast"), None)
                    if not marker or marker.file_size > 100 or _read_member(archive, marker).strip() != b"allow-public-audit":
                        raise ValueError("Dépôt sans autorisation Prisme. Son propriétaire peut ajouter le fichier "
                                         ".prisme-sast à la racine avec le texte allow-public-audit. "
                                         "Pour votre propre projet, vous pouvez aussi sélectionner le dossier.")
                if re.fullmatch(rb"[a-f0-9]{40}", archive.comment):
                    commit = archive.comment.decode("ascii")
            entries = ((i.filename[len(prefix):], i.file_size, lambda i=i: _read_member(archive, i))
                       for i in items)
            return Project(_collect(entries, folder=folder), repo, ref, commit, folder)
    except (BadZipFile, OSError, EOFError, RuntimeError, ZlibError, UnicodeError) as exc:
        raise ValueError("Archive ZIP illisible, corrompue ou chiffrée.") from exc


def _download(repo: str, ref: str) -> bytes:
    # Hôte fixe, HTTPS vérifié, aucune redirection, aucun jeton ni en-tête utilisateur.
    connection = HTTPSConnection("codeload.github.com", timeout=15)
    try:
        start = time.monotonic()
        connection.request("GET", f"/{repo}/zip/{ref}", headers={"User-Agent": "Prisme-SAST"})
        response = connection.getresponse()
        if response.status == 404:
            raise ValueError("Dépôt privé, adresse ou branche introuvable. Vérifiez le lien GitHub public.")
        if response.status != 200:
            raise ValueError(f"GitHub n’a pas fourni l’archive (HTTP {response.status}). Réessayez plus tard.")
        buf = BytesIO()
        while chunk := response.read1(65536):
            if time.monotonic() - start > 40:
                raise ValueError("Téléchargement trop long. Sélectionnez plutôt un dossier.")
            if buf.tell() + len(chunk) > MAX_ARCHIVE:
                raise ValueError("L’archive GitHub dépasse 20 Mio. Choisissez le dossier depuis votre ordinateur.")
            buf.write(chunk)
        return buf.getvalue()
    except (OSError, HTTPException) as exc:
        raise ValueError("GitHub est inaccessible pour le moment. Réessayez ou sélectionnez un dossier.") from exc
    finally:
        connection.close()


def from_github(url: str) -> Project:
    match = _URL.fullmatch(url.strip())
    if not match:
        raise ValueError("Lien attendu sous la forme https://github.com/compte/projet ou /tree/branche/dossier.")
    owner, name, ref, folder = match.groups()
    repo = f"{owner}/{name}"
    if folder:
        _parts(folder)
    ref = ref or "HEAD"
    return from_zip(_download(repo, ref), repo=repo, ref=ref, folder=folder or "")
