import json
import os

from file_guard.recovery import main


def investigation(paths):
    return {"format": "satark.investigation.v1", "chains": [{"affected": {"files_changed": paths, "files_deleted": []}}]}


def browser_form(path):
    """How the page writes a path: Windows paths in lower case with forward slashes, POSIX paths as they are."""
    text = str(path)
    return text.replace("\\", "/").lower() if os.name == "nt" else text


def test_cli_snapshot_plan_from_investigation_apply_and_status(tmp_path, capsys):
    folder, store = tmp_path / "Docs", tmp_path / "store"
    folder.mkdir()
    for i in range(3):
        (folder / f"Report-{i}.txt").write_text(f"report {i}")
    assert main(["snapshot", "--folder", str(folder), "--store", str(store)]) == 0
    (folder / "Report-0.txt").write_text("scrambled")
    (folder / "Report-1.txt").write_text("my own later edit")
    inv = tmp_path / "satark-investigation.json"
    inv.write_text(json.dumps(investigation([browser_form(folder / "Report-0.txt")])))
    plan_file = tmp_path / "plan.json"
    assert main(["plan", "--folder", str(folder), "--store", str(store), "--investigation", str(inv), "--out", str(plan_file)]) == 0
    plan = json.loads(plan_file.read_text())
    assert [a["path"] for a in plan["actions"]] == ["Report-0.txt"]
    assert main(["apply", "--store", str(store), "--plan", str(plan_file), "--approve", "wrongid0"]) == 4
    assert (folder / "Report-0.txt").read_text() == "scrambled"
    assert main(["apply", "--store", str(store), "--plan", str(plan_file), "--approve", plan["plan_id"][:8]]) == 0
    assert (folder / "Report-0.txt").read_text() == "report 0"
    assert (folder / "Report-1.txt").read_text() == "my own later edit"
    assert main(["status", "--store", str(store)]) == 0
    assert "Verified: True" in capsys.readouterr().out


def test_cli_status_reports_tampering_and_rotation_keeps_working(tmp_path, capsys):
    folder, store = tmp_path / "d", tmp_path / "s"
    folder.mkdir()
    (folder / "a.txt").write_text("a")
    main(["snapshot", "--folder", str(folder), "--store", str(store)])
    assert main(["rotate-key", "--store", str(store)]) == 0
    (folder / "a.txt").write_text("bad")
    plan_file = tmp_path / "p.json"
    main(["plan", "--folder", str(folder), "--store", str(store), "--out", str(plan_file)])
    plan = json.loads(plan_file.read_text())
    assert main(["apply", "--store", str(store), "--plan", str(plan_file), "--approve", plan["plan_id"][:8]]) == 0
    assert (folder / "a.txt").read_text() == "a"
    (store / "manifests" / "00000001.json").write_text("{}")
    assert main(["status", "--store", str(store)]) == 3
    assert "PROBLEM" in capsys.readouterr().out


def test_cli_refuses_a_file_that_is_not_an_investigation(tmp_path, capsys):
    folder, store = tmp_path / "d", tmp_path / "s"
    folder.mkdir()
    (folder / "a.txt").write_text("a")
    main(["snapshot", "--folder", str(folder), "--store", str(store)])
    bogus = tmp_path / "x.json"
    bogus.write_text("[]")
    assert main(["plan", "--folder", str(folder), "--store", str(store), "--investigation", str(bogus)]) == 2
    assert "Refused" in capsys.readouterr().out
