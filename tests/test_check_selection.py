import json

import pytest

from sysguard.cli import run


class Reader:
    def meminfo(self):
        return "MemTotal: 1000 kB\nMemAvailable: 150 kB\n"

    def loadavg(self):
        return "1.00 1.00 1.00 1/10 1\n"

    def ssh_config(self):
        return "PermitRootLogin yes\n"

    def cpu_count(self):
        return 4

    def disk_usage(self, path):
        return 10.0


def _findings(capsys):
    return json.loads(capsys.readouterr().out)["findings"]


def test_only_runs_the_requested_checks(capsys):
    run(["--format", "json", "--fail-on", "none", "--only", "disk"], reader=Reader())
    assert [f["check"] for f in _findings(capsys)] == ["disk"]


def test_unknown_check_name_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--only", "bogus"], reader=Reader())
    assert exc.value.code == 2
    assert "unknown check" in capsys.readouterr().err.lower()


def test_only_with_no_check_names_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--only", ",,,", "--fail-on", "unknown"], reader=Reader())
    assert exc.value.code == 2
    assert ",,," in capsys.readouterr().err


def test_only_with_empty_value_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--only", "", "--fail-on", "unknown"], reader=Reader())
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert "no checks selected in --only: ''" in captured.err
    assert captured.out == ""


def test_only_with_trailing_separator_still_selects_the_named_check(capsys):
    run(["--format", "json", "--fail-on", "none", "--only", "memory,"], reader=Reader())
    assert [f["check"] for f in _findings(capsys)] == ["memory"]


def test_empty_only_is_rejected_before_reader_access(capsys):
    class NoAccessReader:
        def __getattr__(self, name):
            pytest.fail(f"reader accessed before selector validation: {name}")

    with pytest.raises(SystemExit) as exc:
        run(["--only", ""], reader=NoAccessReader())
    assert exc.value.code == 2
    assert "no checks selected in --only: ''" in capsys.readouterr().err


def test_memory_thresholds_can_be_overridden(capsys):
    run(["--format", "json", "--fail-on", "none", "--warn-memory", "10"], reader=Reader())
    memory = next(f for f in _findings(capsys) if f["check"] == "memory")
    assert memory["severity"] == "ok"


def test_inverted_thresholds_are_rejected_before_checks_run(capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--warn-memory", "20", "--critical-memory", "25"], reader=Reader())
    assert exc.value.code == 2
    assert "critical" in capsys.readouterr().err.lower()


def test_disk_thresholds_can_be_overridden(capsys):
    run(["--format", "json", "--fail-on", "none", "--critical-disk", "5"], reader=Reader())
    disk = next(f for f in _findings(capsys) if f["check"] == "disk")
    assert disk["severity"] == "critical"
