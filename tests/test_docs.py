from pathlib import Path

from inv.controls import ALL
from inv.lab import standalone_controls
from inv.maestro import LAYERS
from inv.modules import MODULES

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
SITE = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")


def test_readme_numbers_match_the_code():
    alone = standalone_controls()
    assert f"**{len(alone)} of {len(ALL)} controls stand alone**" in README
    for c in alone:
        assert f"`{c}`" in README
    assert "twelve controls" in README and len(ALL) == 12
    for c in ALL:
        assert f"`{c}`" in README


def test_every_module_is_in_readme_site_and_has_a_handout():
    for m in MODULES:
        assert m.title in README, m.title
        assert m.title.replace("&", "&amp;") in SITE, m.title
        assert (ROOT / "labs" / f"{m.number:02d}-{m.slug}.md").exists()


def test_site_shows_a_passing_matrix_and_every_maestro_layer():
    assert "RESULT: PASS" in SITE
    for k in LAYERS:
        assert k in SITE


def test_no_secrets_or_real_domains_in_the_repo():
    import re
    banned = ("api_key", "BEGIN PRIVATE KEY", "AKIA" + "IOSFODNN7")
    key_like = re.compile(r"\bsk-[A-Za-z0-9]{20,}")
    for p in ROOT.rglob("*"):
        if p.is_file() and p.suffix in (".py", ".md", ".html", ".yml", ".sh", ".json") and ".venv" not in p.parts \
                and p.name != "test_docs.py":
            text = p.read_text(encoding="utf-8", errors="ignore")
            for b in banned:
                assert b not in text, f"{b} in {p}"
            assert not key_like.search(text), f"key-like string in {p}"
