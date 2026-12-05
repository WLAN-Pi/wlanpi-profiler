"""Repository rules that used to live as prose in AGENTS.md and STYLE_GUIDE.md."""

import ast
import io
import json
import re
import subprocess
import tokenize
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PY_DIRS = ("profiler", "tests")


def _py_files():
    for d in PY_DIRS:
        yield from sorted((ROOT / d).rglob("*.py"))


def _tracked_markdown():
    try:
        out = subprocess.run(
            ["git", "ls-files", "*.md"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("not a git checkout")
    return [ROOT / p for p in out.split()]


# Deliberate shortcuts are marked `ponytail:` so `rg -n "ponytail:"` finds all
# of them. Other markers split that ledger.
_OTHER_SHORTCUT_MARKER = re.compile(r"#\s*(shortcut|HACK|XXX)\s*:")


def test_shortcut_comments_use_the_ponytail_marker():
    bad = []
    for path in _py_files():
        src = path.read_text()
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type == tokenize.COMMENT and _OTHER_SHORTCUT_MARKER.match(
                tok.string
            ):
                bad.append(f"{path.relative_to(ROOT)}:{tok.start[0]}: {tok.string}")
    assert not bad, (
        "mark a deliberate shortcut with `# ponytail: <ceiling>; <upgrade path>` "
        "instead of:\n" + "\n".join(bad)
    )


def _is_iw_reg_get(node):
    return (
        isinstance(node, ast.List)
        and len(node.elts) >= 3
        and all(isinstance(e, ast.Constant) for e in node.elts[:3])
        and [e.value for e in node.elts[:3]] == ["iw", "reg", "get"]
    )


def _calls(func, name):
    return any(
        isinstance(n, ast.Call)
        and (
            (isinstance(n.func, ast.Name) and n.func.id == name)
            or (isinstance(n.func, ast.Attribute) and n.func.attr == name)
        )
        for n in ast.walk(func)
    )


def test_iw_reg_get_output_goes_through_parse_reg_domains():
    """`iw reg get` lists a global domain plus one per self-managed phy, so a
    plain grep reads the wrong country. Parse it with
    profiler.status.parse_reg_domains, or call detect_country_code."""
    bad = []
    for path in sorted((ROOT / "profiler").rglob("*.py")):
        tree = ast.parse(path.read_text())
        for func in ast.walk(tree):
            if not isinstance(func, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            if not any(_is_iw_reg_get(n) for n in ast.walk(func)):
                continue
            if not _calls(func, "parse_reg_domains"):
                bad.append(f"{path.relative_to(ROOT)}:{func.lineno} {func.name}()")
    assert not bad, "runs `iw reg get` without parse_reg_domains:\n" + "\n".join(bad)


_MD_LINK = re.compile(r"\]\(([^)\s]+)\)")


def test_relative_markdown_links_resolve():
    broken = []
    for md in _tracked_markdown():
        for m in _MD_LINK.finditer(md.read_text()):
            target = m.group(1).split("#", 1)[0]
            if not target or re.match(r"[a-z][a-z0-9+.-]*:", target):
                continue
            if not (md.parent / target).exists():
                broken.append(f"{md.relative_to(ROOT)} -> {m.group(1)}")
    assert not broken, "broken relative links:\n" + "\n".join(broken)


def _doc_schema(doc):
    """The first ```json block after the "Complete schema" heading."""
    text = (ROOT / doc).read_text()
    body = text.split("## Complete schema", 1)[1]
    block = body.split("```json", 1)[1].split("```", 1)[0]
    return json.loads(block)


def _key_paths(obj, prefix=""):
    paths = set()
    for key, value in obj.items():
        paths.add(prefix + key)
        if isinstance(value, dict):
            paths |= _key_paths(value, f"{prefix}{key}.")
    return paths


def test_info_file_schema_doc_matches_write_info(tmp_path, monkeypatch):
    from profiler import status

    info = tmp_path / "info.json"
    monkeypatch.setattr(status, "get_info_file_path", lambda: str(info))
    status.write_info("phy0", 36, "US", "s", "aa:bb:cc:dd:ee:ff", "hostapd", "m")
    written = json.loads(info.read_text())
    assert _key_paths(written) == _key_paths(_doc_schema("INFO_FILE_SCHEMA.md"))


def test_last_session_schema_doc_matches_write_last_session(tmp_path, monkeypatch):
    from profiler import status

    info = tmp_path / "info.json"
    session = tmp_path / "last-session.json"
    monkeypatch.setattr(status, "get_info_file_path", lambda: str(info))
    monkeypatch.setattr(status, "get_last_session_file_path", lambda: str(session))
    status.write_info("phy0", 36, "US", "s", "aa:bb:cc:dd:ee:ff", "hostapd", "m")
    status.write_last_session("success", 0, "2026-01-01T00:00:00+00:00")
    written = json.loads(session.read_text())
    assert _key_paths(written) == _key_paths(_doc_schema("LAST_SESSION_FILE_SCHEMA.md"))
