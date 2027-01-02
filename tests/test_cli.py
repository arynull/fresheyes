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


def test_skipped_file_alongside_clean_file_is_an_error(tmp_path):
    clean = tmp_path / "clean.py"
    clean.write_text("value = 1\n", encoding="utf-8")
    secret = tmp_path / "secret.py"
    secret.write_bytes(SECRET_LINE.encode("utf-16"))
    code, stdout, stderr = run_scan(tmp_path)
    assert code == 2
    assert "Skipped files" in stdout
    assert "secret.py: not valid UTF-8" in stdout
    assert "1 file skipped" in stderr


def test_skipped_file_json_is_an_error(tmp_path):
    clean = tmp_path / "clean.py"
    clean.write_text("value = 1\n", encoding="utf-8")
    secret = tmp_path / "secret.py"
    secret.write_bytes(SECRET_LINE.encode("utf-16"))
    code, stdout, stderr = run_scan(tmp_path, "--format", "json")
    assert code == 2
    assert json.loads(stdout)["skipped_files"] == [
        {"path": "secret.py", "reason": "not valid UTF-8"}
    ]
    assert "1 file skipped" in stderr


def test_skipped_file_alongside_finding_is_an_error(tmp_path):
    good = tmp_path / "good.py"
    good.write_text(SECRET_LINE, encoding="utf-8")
    big = tmp_path / "big.py"
    big.write_text("value = 1\n" * 100_001, encoding="utf-8")
    code, stdout, stderr = run_scan(tmp_path)
    assert code == 2
    assert "hardcoded-secret" in stdout
    assert "big.py: larger than 1 MB" in stdout
    assert "1 file skipped" in stderr


def test_oversize_lockfiles_do_not_fail_a_directory_scan(tmp_path):
    clean = tmp_path / "index.js"
    clean.write_text("const value = 1;\n", encoding="utf-8")
    for name in ("package-lock.json", "npm-shrinkwrap.json"):
        (tmp_path / name).write_text("x" * 1_000_001, encoding="utf-8")
    nested = tmp_path / "packages" / "web"
    nested.mkdir(parents=True)
    (nested / "pnpm-lock.yaml").write_text("x" * 1_000_001, encoding="utf-8")
    code, stdout, stderr = run_scan(tmp_path)
    assert code == 0
    assert "No findings" in stdout
    assert "(0 skipped)" in stdout
    assert stderr == ""


def test_lockfile_scanned_when_named_directly(tmp_path):
    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text('{"api_key": "sk_live_1234567890abcdefghij"}\n', encoding="utf-8")
    code, stdout, stderr = run_scan(lockfile)
    assert code == 1
    assert "hardcoded-secret" in stdout
    assert stderr == ""


def test_selecting_a_rule_for_another_language_is_an_error(tmp_path):
    path = tmp_path / "app.py"
    path.write_text(SECRET_LINE, encoding="utf-8")
    code, stdout, stderr = run_scan(path, "--select", "client-side-secret")
    assert code == 2
    assert "No findings" not in stdout
    assert "no enabled rules apply" in stderr
    assert "nothing was checked" in stderr


def test_rule_without_a_detector_for_the_language_is_an_error(tmp_path):
    path = tmp_path / "settings.yaml"
    path.write_text("query: SELECT * FROM users\n", encoding="utf-8")
    code, stdout, stderr = run_scan(path, "--select", "sql-injection", "--format", "json")
    assert code == 2
    assert json.loads(stdout)["summary"]["files_scanned"] == 1
    assert "nothing was checked" in stderr


def test_selected_rule_still_passes_on_its_own_language(tmp_path):
    path = tmp_path / "app.js"
    path.write_text("const value = 1;\n", encoding="utf-8")
    code, stdout, stderr = run_scan(path, "--select", "client-side-secret")
    assert code == 0
    assert "No findings" in stdout
    assert stderr == ""


def test_mixed_languages_pass_when_the_rule_applies_to_one(tmp_path):
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    (tmp_path / "app.js").write_text("const value = 1;\n", encoding="utf-8")
    code, stdout, stderr = run_scan(tmp_path, "--select", "client-side-secret")
    assert code == 0
    assert "No findings" in stdout
    assert stderr == ""


def test_symlinked_directory_is_scanned(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "secret.py").write_text(SECRET_LINE, encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    (project / "clean.py").write_text("value = 1\n", encoding="utf-8")
    (project / "linked").symlink_to(shared, target_is_directory=True)
    code, stdout, stderr = run_scan(project)
    assert code == 1
    assert "hardcoded-secret" in stdout
    assert "linked/secret.py" in stdout
    assert stderr == ""


def test_symlink_cycle_does_not_loop_or_double_count(tmp_path):
    (tmp_path / "clean.py").write_text("value = 1\n", encoding="utf-8")
    (tmp_path / "loop").symlink_to(tmp_path, target_is_directory=True)
    code, stdout, stderr = run_scan(tmp_path)
    assert code == 0
    assert "No findings" in stdout
    assert "Scanned 1 file" in stdout
    assert stderr == ""


def test_symlinked_alias_of_scanned_directory_is_not_double_counted(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "secret.py").write_text(SECRET_LINE, encoding="utf-8")
    (tmp_path / "alias").symlink_to(real, target_is_directory=True)
    code, stdout, stderr = run_scan(tmp_path, "--format", "json")
    assert code == 1
    payload = json.loads(stdout)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["total"] == 1
    assert stderr == ""


def test_symlink_to_skipped_directory_stays_skipped(tmp_path):
    dependencies = tmp_path / "node_modules"
    dependencies.mkdir()
    (dependencies / "secret.py").write_text(SECRET_LINE, encoding="utf-8")
    project = tmp_path / "project"
    project.mkdir()
    (project / "clean.py").write_text("value = 1\n", encoding="utf-8")
    (project / "deps").symlink_to(dependencies, target_is_directory=True)
    code, stdout, stderr = run_scan(project)
    assert code == 0
    assert "No findings" in stdout
    assert "Scanned 1 file" in stdout
    assert stderr == ""
