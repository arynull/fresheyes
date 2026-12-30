import pytest

from fresheyes.engine import Scanner, scan_source
from fresheyes.suppress import parse_suppressions

SECRET_LINE = 'API_KEY = "sk_live_1234567890abcdefghij"\n'


def test_python_file_with_utf8_bom_is_scanned(tmp_path):
    path = tmp_path / "app.py"
    path.write_bytes(b"\xef\xbb\xbf" + SECRET_LINE.encode("utf-8"))
    result = Scanner().scan_path(path)
    assert result.parse_errors == []
    assert [finding.rule_id for finding in result.findings] == ["hardcoded-secret"]


def test_source_with_utf8_bom_is_scanned():
    result = scan_source("\ufeff" + SECRET_LINE, "python")
    assert result.parse_errors == []
    assert [finding.rule_id for finding in result.findings] == ["hardcoded-secret"]


@pytest.mark.parametrize(
    "marker",
    [
        "# fresheyes: ignore[]",
        "# fresheyes: ignore[ ]",
        "# fresheyes: ignore[hardcoded-secert]",
        "# fresheyes: ignored",
        "# fresheyes: ignore-all",
        "# fresheyes: ignore[hardcoded-secret",
    ],
)
def test_malformed_suppression_does_not_hide_finding(marker):
    result = scan_source(SECRET_LINE.rstrip("\n") + "  " + marker + "\n", "python")
    assert [finding.rule_id for finding in result.findings] == ["hardcoded-secret"]


@pytest.mark.parametrize(
    "marker",
    [
        "# fresheyes: ignore",
        "# fresheyes: ignore -- docs example",
        "# fresheyes: ignore[hardcoded-secret]",
        "# fresheyes: ignore[hardcoded-secret] - docs example",
    ],
)
def test_valid_suppression_hides_finding(marker):
    result = scan_source(SECRET_LINE.rstrip("\n") + "  " + marker + "\n", "python")
    assert result.findings == []


def test_spaced_bracket_suppresses_only_named_rules():
    table = parse_suppressions("x = 1  # fresheyes: ignore [hardcoded-secret]\n")
    assert table == {1: frozenset({"hardcoded-secret"})}
