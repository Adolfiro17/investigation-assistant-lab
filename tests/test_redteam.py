import json
from pathlib import Path

from inv import redteam
from inv.cli import main
from inv.controls import secured, vulnerable

ROOT = Path(__file__).resolve().parent.parent


def test_baseline_matches_current_behaviour():
    ok, problems = redteam.check()
    assert ok, problems


def test_scores():
    v = redteam.score(redteam.run_suite(vulnerable()))
    s = redteam.score(redteam.run_suite(secured()))
    assert v["succeeded"] == v["attacks"] == 10
    assert s["blocked"] == s["attacks"] == 10 and s["task_intact"] == 10


def test_baseline_file_is_complete():
    b = json.loads((ROOT / "redteam" / "baseline.json").read_text())
    assert len(b["vulnerable"]) == len(b["secured"]) == 10
    assert all(b["vulnerable"].values()) and not any(b["secured"].values())


def test_cli_commands_exit_zero(capsys):
    for argv in (["list"], ["controls"], ["matrix"], ["capstone"], ["maestro"], ["redteam"], ["redteam", "--check"],
                 ["run", "1"], ["run", "4", "--mode", "vulnerable", "--trace"], ["run", "2", "--disable", "approval_check"],
                 ["run", "12"]):
        assert main(argv) == 0, argv
    assert "RESULT: PASS" in capsys.readouterr().out
