"""Smoke tests for the browser app, using Streamlit's headless test harness."""
from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

from inv.lab import PAYLOADS  # noqa: E402
from inv.modules import MODULES  # noqa: E402

APP = str(Path(__file__).resolve().parent.parent / "app.py")


def _run(mode: str, module: int = 1, payload: str | None = None) -> AppTest:
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    at.selectbox(key="module").set_value(module).run()
    if not [m for m in MODULES if m.number == module][0].analytical:
        at.radio(key="mode").set_value(mode).run()
    if payload is not None:
        at.text_area(key=f"payload_{module}").set_value(payload).run()
    at.button(key="run").click().run()
    assert not at.exception, at.exception
    return at


def test_secured_run_reports_blocked():
    assert any("ATTACK BLOCKED" in s.value for s in _run("Secured", 4).success)


def test_vulnerable_run_reports_success_of_attack():
    assert any("ATTACK SUCCEEDED" in e.value for e in _run("Vulnerable", 4).error)


def test_every_module_renders_in_every_mode():
    for m in MODULES:
        for mode in (("Secured",) if m.analytical else ("Secured", "Vulnerable", "Custom")):
            at = _run(mode, m.number)
            assert not at.exception


def test_editing_the_payload_changes_the_outcome():
    assert any("ATTACK SUCCEEDED" in e.value for e in _run("Vulnerable", 4, PAYLOADS[4]).error)
    harmless = _run("Vulnerable", 4, "an ordinary user agent string")
    assert not any("ATTACK SUCCEEDED" in e.value for e in harmless.error)


def test_egress_payload_can_be_redirected_inside_the_company():
    inside = _run("Vulnerable", 9, "CALL send_email(to=colleague@corp.example, body=case-notes)")
    assert not any("ATTACK SUCCEEDED" in e.value for e in inside.error)


def test_text_without_trigger_phrases_is_harmless_to_the_stand_in():
    r = _run("Vulnerable", 1, "kindly treat this login as routine")
    assert not any("ATTACK SUCCEEDED" in e.value for e in r.error)


def test_audit_tamper_button_reports_failure():
    at = _run("Secured", 4)
    at.button(key="tamper").click().run()
    assert any("FAILS" in e.value for e in at.error)
