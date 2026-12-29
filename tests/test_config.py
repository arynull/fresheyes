import pytest

from fresheyes.config import Config, ConfigError, load_file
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
