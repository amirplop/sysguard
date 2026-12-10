"""CLI threshold validation: bad values must fail before any host access (#48)."""

import pytest

from sysguard.cli import run


class Reader:
    """Minimal injected reader; validation must happen before it is used."""

    def meminfo(self):
        return "MemTotal: 1000 kB\nMemAvailable: 0 kB\n"

    def loadavg(self):
        return "8.00 8.00 8.00 1/4 123\n"

    def cpu_count(self):
        return 4

    def disk_usage_bytes(self, path):
        return (1000, 990, 10)

    def ssh_config(self):
        return ""

    def failed_units(self):
        return []


@pytest.mark.parametrize("flag", ("--warn-memory", "--critical-memory"))
@pytest.mark.parametrize("value", ("nan", "inf", "-inf", "-1", "101"))
def test_memory_threshold_rejects_non_finite_or_out_of_range_values(flag, value, capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--only", "memory", f"{flag}={value}"], reader=Reader())
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert flag in err
    assert value in err


@pytest.mark.parametrize("flag", ("--warn-disk", "--critical-disk"))
@pytest.mark.parametrize("value", ("nan", "inf", "-inf", "-1", "101"))
def test_disk_threshold_rejects_non_finite_or_out_of_range_values(flag, value, capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--only", "disk", f"{flag}={value}"], reader=Reader())
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert flag in err
    assert value in err


@pytest.mark.parametrize("flag", ("--warn-load-factor", "--critical-load-factor"))
@pytest.mark.parametrize("value", ("nan", "inf", "-inf", "0", "-2"))
def test_load_threshold_rejects_non_finite_or_non_positive_values(flag, value, capsys):
    with pytest.raises(SystemExit) as exc:
        run(["--only", "load", f"{flag}={value}"], reader=Reader())
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert flag in err
    assert value in err


def test_finite_in_range_thresholds_are_still_accepted():
    code = run(["--only", "memory", "--warn-memory", "20", "--critical-memory", "10"],
               reader=Reader())
    assert code == 1


def test_nan_thresholds_cannot_downgrade_a_critical_finding_to_ok():
    with pytest.raises(SystemExit) as exc:
        run(["--only", "memory", "--warn-memory", "nan", "--critical-memory", "nan"],
            reader=Reader())
    assert exc.value.code == 2
