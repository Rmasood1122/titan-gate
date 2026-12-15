"""Every third-party module the titan_gate package imports must be a declared dependency.

Regression test: pyproject.toml shipped `dependencies = []` while six modules import
`cryptography` (and tsa_verify imports `rfc3161_client`), so `pip install titan-gate`
gave a verifier whose Ed25519, anchor and timestamp checks crashed with
ModuleNotFoundError.
"""
import ast
import pathlib
import re
import sys

import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKG = ROOT / "titan_gate"

# import name -> distribution name
DIST_FOR = {"cryptography": "cryptography", "rfc3161_client": "rfc3161-client"}


def _top_level_imports():
    found = set()
    for path in PKG.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8-sig"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                found.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                found.add(node.module.split(".")[0])
    return found


def _declared():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    names = set()
    for req in data["project"].get("dependencies", []):
        names.add(re.split(r"[<>=!~ ;\[]", req, maxsplit=1)[0].strip().lower())
    return names


def test_every_third_party_import_is_declared():
    stdlib = set(sys.stdlib_module_names)
    own = {"titan_gate"} | {p.stem for p in PKG.glob("*.py")}  # verify.py's flat-layout fallback
    third_party = {m for m in _top_level_imports() if m not in stdlib and m not in own}
    unknown = third_party - set(DIST_FOR)
    assert not unknown, f"add a distribution mapping for: {sorted(unknown)}"
    missing = {DIST_FOR[m] for m in third_party} - _declared()
    assert not missing, f"imported but not in [project].dependencies: {sorted(missing)}"


def test_cryptography_is_declared():
    assert "cryptography" in _declared()
