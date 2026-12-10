"""Prepare Juliet files whose names explicitly label _bad/_good variants."""
from __future__ import annotations

import argparse
import re
import shutil
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Juliet src/testcases directory")
    parser.add_argument("--support", type=Path, required=True, help="Juliet src/testcasesupport directory")
    parser.add_argument("--out", type=Path, default=Path("juliet-labelled"))
    args = parser.parse_args()
    if not args.source.is_dir() or not args.support.is_dir():
        parser.error("--source et --support doivent désigner des dossiers existants")
    testcases_out = args.out / "testcases"
    copied = 0
    pattern = re.compile(r"_(?:bad|good)\d*\.java$", re.I)
    for source_file in args.source.rglob("*.java"):
        if not pattern.search(source_file.name):
            continue
        destination = testcases_out / source_file.relative_to(args.source)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_file, destination)
        copied += 1
    support_out = args.out / "testcasesupport"
    for source_file in args.support.rglob("*.java"):
        destination = support_out / source_file.relative_to(args.support)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_file, destination)
    print(f"Copies de variantes explicitement étiquetées : {copied}")
    print(f"Dossier préparé : {args.out.resolve()}")


if __name__ == "__main__":
    main()
