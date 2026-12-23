from fresheyes.engine import Scanner, scan_source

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
