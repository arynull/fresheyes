import pytest

from fresheyes.cli import main
from fresheyes.config import Config, ConfigError, discover, load_file
from fresheyes.engine import Scanner


def test_unknown_select_rule_is_an_error():
    with pytest.raises(ConfigError, match="bogus-rule"):
        Scanner(Config(select=("bogus-rule",)))


def test_unknown_ignore_rule_is_an_error():
    with pytest.raises(ConfigError, match="bogus-rule"):
        Scanner(Config(ignore=("bogus-rule",)))


def test_empty_select_is_an_error(tmp_path):
    path = tmp_path / ".fresheyes.toml"
    path.write_text("select = []\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="no rules enabled"):
        Scanner(load_file(path))


def test_select_cancelled_by_ignore_is_an_error():
    config = Config(select=("hardcoded-secret",), ignore=("hardcoded-secret",))
    with pytest.raises(ConfigError, match="no rules enabled"):
        Scanner(config)


def test_known_select_rule_runs():
    scanner = Scanner(Config(select=("hardcoded-secret",)))
    assert [rule.id for rule in scanner.enabled_rules] == ["hardcoded-secret"]


def test_invalid_toml_is_a_config_error(tmp_path):
    path = tmp_path / ".fresheyes.toml"
    path.write_text("select = [\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_file(path)


def test_readme_config_shape_keeps_all_settings(tmp_path):
    path = tmp_path / ".fresheyes.toml"
    path.write_text(
        'select = ["hardcoded-secret"]\n'
        'ignore = ["debug-mode"]\n'
        'fail_on_severity = "medium"\n\n'
        '[options."hardcoded-secret"]\n'
        'ignore_names = ["EXAMPLE_TOKEN"]\n',
        encoding="utf-8",
    )
    config = load_file(path)
    assert config.select == ("hardcoded-secret",)
    assert config.ignore == ("debug-mode",)
    assert config.option("hardcoded-secret", "ignore_names", []) == ["EXAMPLE_TOKEN"]


def test_mixed_top_level_and_tool_table_is_an_error(tmp_path):
    path = tmp_path / ".fresheyes.toml"
    path.write_text(
        'select = ["hardcoded-secret"]\n\n'
        '[tool.fresheyes.options."hardcoded-secret"]\n'
        'ignore_names = ["EXAMPLE_TOKEN"]\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="mixes top-level"):
        load_file(path)


def test_unknown_rule_option_is_an_error():
    config = Config(options={"hardcoded-secret": {"ignore_name": ["EXAMPLE_TOKEN"]}})
    with pytest.raises(ConfigError, match="unknown option.*ignore_name"):
        Scanner(config)


def test_option_on_rule_without_options_is_an_error():
    config = Config(options={"sql-injection": {"ignore_names": ["EXAMPLE_TOKEN"]}})
    with pytest.raises(ConfigError, match="unknown option.*sql-injection"):
        Scanner(config)


def test_ignore_names_bare_string_is_an_error():
    config = Config(options={"hardcoded-secret": {"ignore_names": "EXAMPLE_TOKEN"}})
    with pytest.raises(ConfigError, match="must be a list of strings"):
        Scanner(config)


def test_ignore_names_non_string_entry_is_an_error():
    config = Config(options={"hardcoded-secret": {"ignore_names": [42]}})
    with pytest.raises(ConfigError, match="must be a list of strings"):
        Scanner(config)


def test_ignore_names_applies_to_javascript_and_config():
    config = Config(
        select=("hardcoded-secret",),
        options={"hardcoded-secret": {"ignore_names": ["EXAMPLE_TOKEN"]}},
    )
    scanner = Scanner(config)
    secret = "sk-live-1234567890abcdefghij"
    js = scanner.scan_text(f'const EXAMPLE_TOKEN = "{secret}";\n', "js")
    cfg = scanner.scan_text(f'EXAMPLE_TOKEN = "{secret}"\n', "config")
    other = scanner.scan_text(f'const REAL_TOKEN = "{secret}";\n', "js")
    assert js.findings == []
    assert cfg.findings == []
    assert [finding.rule_id for finding in other.findings] == ["hardcoded-secret"]


@pytest.mark.parametrize(
    "argument",
    [[], ["--config", "pyproject.toml"]],
    ids=["discovery", "explicit"],
)
def test_non_table_fresheyes_config_is_a_cli_error(tmp_path, monkeypatch, capsys, argument):
    (tmp_path / "pyproject.toml").write_text(
        '[tool]\nfresheyes = ["hardcoded-secret"]\n', encoding="utf-8"
    )
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    assert main(["scan", "app.py", *argument]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "[tool.fresheyes]" in captured.err
    assert "must be a table" in captured.err


def test_discovery_skips_pyproject_without_nested_tool_table(tmp_path):
    parent = tmp_path / ".fresheyes.toml"
    parent.write_text('fail_on_severity = "medium"\n', encoding="utf-8")
    child = tmp_path / "subdir"
    child.mkdir()
    (child / "pyproject.toml").write_text('tool = "not a table"\n', encoding="utf-8")

    config = discover(child)
    assert config is not None
    assert config.source == parent


def test_explicit_pyproject_without_nested_tool_table_is_a_cli_error(tmp_path, monkeypatch, capsys):
    (tmp_path / "pyproject.toml").write_text('tool = "not a table"\n', encoding="utf-8")
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    assert main(["scan", "app.py", "--config", "pyproject.toml"]) == 2
    assert "[tool.fresheyes]" in capsys.readouterr().err


def test_discover_valid_pyproject_settings(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text('[tool.fresheyes]\nfail_on_severity = "medium"\n', encoding="utf-8")
    config = discover(tmp_path)
    assert config is not None
    assert config.source == path
    assert config.fail_on_severity.value == "medium"


def test_discovery_rejects_falsy_non_table_fresheyes_config(tmp_path):
    (tmp_path / "pyproject.toml").write_text("[tool]\nfresheyes = false\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="must be a table"):
        discover(tmp_path)
