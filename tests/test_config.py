import pytest

from fresheyes.config import Config, ConfigError, load_file
from fresheyes.engine import Scanner


def test_unknown_select_rule_is_an_error():
    with pytest.raises(ConfigError, match="bogus-rule"):
        Scanner(Config(select=("bogus-rule",)))


def test_unknown_ignore_rule_is_an_error():
    with pytest.raises(ConfigError, match="bogus-rule"):
        Scanner(Config(ignore=("bogus-rule",)))


def test_known_select_rule_runs():
    scanner = Scanner(Config(select=("hardcoded-secret",)))
    assert [rule.id for rule in scanner.enabled_rules] == ["hardcoded-secret"]


def test_invalid_toml_is_a_config_error(tmp_path):
    path = tmp_path / ".fresheyes.toml"
    path.write_text("select = [\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_file(path)
