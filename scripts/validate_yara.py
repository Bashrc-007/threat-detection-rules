#!/usr/bin/env python3
"""Compile every .yar / .yara file under yara/ and fail on any syntax error or warning."""
import pathlib
import sys

import yara

root = pathlib.Path(__file__).resolve().parent.parent / "yara"
files = sorted(p for p in root.rglob("*") if p.suffix in {".yar", ".yara"})
failed = False
for path in files:
    try:
        rules = yara.compile(filepath=str(path), error_on_warning=True)
        names = [r.identifier for r in rules]
        print(f"OK    {path.relative_to(root.parent)}  ({len(names)} rule(s))")
    except yara.Error as exc:
        failed = True
        print(f"FAIL  {path.relative_to(root.parent)}: {exc}")
print(f"\n{len(files)} file(s) checked")
sys.exit(1 if failed else 0)
