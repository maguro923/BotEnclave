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
