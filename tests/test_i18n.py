"""Guards for the UI string tables.

The en/ja tables must stay in lockstep (a missing key renders the
raw key in the other language), and user-facing text must describe
the current layout: the data/ folder was abolished in favour of
current/, and stale mentions send operators looking for a folder
that no longer exists.
"""

from __future__ import annotations

from botmgr.i18n import STRINGS

_STALE_PHRASES = (
    "data folder",
    "into data",
    "in data/",
    "data/.env",
    "データフォルダ",
    "データとリリース",
    "(data and releases)",
    "dataフォルダ",
    "dataへ",
    "data内",
)


def test_language_tables_have_the_same_keys() -> None:
    langs = list(STRINGS.values())
    assert langs, "no languages registered"
    first = set(langs[0])
    for table in langs[1:]:
        assert set(table) == first


def test_no_stale_data_folder_wording() -> None:
    offenders = [
        f"{lang}:{key}={value!r}"
        for lang, table in STRINGS.items()
        for key, value in table.items()
        if any(phrase in value for phrase in _STALE_PHRASES)
    ]
    assert not offenders, offenders


def test_every_audit_action_has_a_label() -> None:
    """The audit page shows a human-readable label per action code;
    an unlabeled code falls back to the raw machine string, which
    is what made the log hard to read. Scan the call sites so a new
    action cannot ship without labels in both languages."""
    import ast
    from pathlib import Path

    root = Path(__file__).parent.parent / "botmgr"
    codes: set[str] = set()
    for path in root.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = (
                func.attr
                if isinstance(func, ast.Attribute)
                else getattr(func, "id", "")
            )
            if name not in ("record", "audit"):
                continue
            if (
                len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant)
                and isinstance(node.args[1].value, str)
            ):
                codes.add(node.args[1].value)
    assert codes, "no audit actions found"
    for table in STRINGS.values():
        missing = [c for c in sorted(codes) if f"audit.action.{c}" not in table]
        assert not missing, missing
