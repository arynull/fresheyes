import io
import json

from fresheyes.cli import main

SECRET_LINE = 'API_KEY = "sk_live_1234567890abcdefghij"\n'


def run_scan(path, *extra):
    stdout = io.StringIO()
    stderr = io.StringIO()
    code = main(["scan", str(path), *extra], stdout=stdout, stderr=stderr)
    return code, stdout.getvalue(), stderr.getvalue()


def test_unsupported_single_file_is_an_error(tmp_path):
    path = tmp_path / "app.rb"
    path.write_text(SECRET_LINE, encoding="utf-8")
    code, stdout, stderr = run_scan(path)
    assert code == 2
    assert "No findings" not in stdout
    assert "nothing was checked" in stderr


def test_empty_directory_is_an_error(tmp_path):
    code, stdout, stderr = run_scan(tmp_path)
    assert code == 2
    assert "No findings" not in stdout
    assert "nothing was checked" in stderr


def test_only_skipped_file_is_an_error(tmp_path):
    path = tmp_path / "app.py"
    path.write_bytes(SECRET_LINE.encode("utf-16"))
    code, stdout, stderr = run_scan(path)
    assert code == 2
    assert "1 skipped" in stderr


def test_nothing_scanned_still_emits_json(tmp_path):
    path = tmp_path / "app.rb"
    path.write_text(SECRET_LINE, encoding="utf-8")
    code, stdout, stderr = run_scan(path, "--format", "json")
    assert code == 2
    assert json.loads(stdout)["summary"]["files_scanned"] == 0
    assert "nothing was checked" in stderr


def test_clean_file_still_passes(tmp_path):
    path = tmp_path / "app.py"
    path.write_text("value = 1\n", encoding="utf-8")
    code, stdout, stderr = run_scan(path)
    assert code == 0
    assert "No findings" in stdout
    assert stderr == ""


def test_unparseable_python_file_is_an_error(tmp_path):
    path = tmp_path / "app.py"
    path.write_text("eval(user_input)\ndef broken(:\n", encoding="utf-8")
    code, stdout, stderr = run_scan(path)
    assert code == 2
    assert "Parse errors" in stdout
    assert "app.py" in stdout
    assert "could not be parsed" in stderr


def test_unparseable_python_file_json_is_an_error(tmp_path):
    path = tmp_path / "app.py"
    path.write_text(SECRET_LINE + "def broken(:\n", encoding="utf-8")
    code, stdout, stderr = run_scan(path, "--format", "json")
    assert code == 2
    assert json.loads(stdout)["parse_errors"][0]["path"] == "app.py"
    assert "could not be parsed" in stderr


def test_parse_error_alongside_finding_is_an_error(tmp_path):
    good = tmp_path / "good.py"
    good.write_text(SECRET_LINE, encoding="utf-8")
    broken = tmp_path / "broken.py"
    broken.write_text("def broken(:\n", encoding="utf-8")
    code, stdout, stderr = run_scan(tmp_path)
    assert code == 2
    assert "hardcoded-secret" in stdout
    assert "broken.py" in stdout
    assert "could not be parsed" in stderr
