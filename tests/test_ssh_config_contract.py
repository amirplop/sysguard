"""`check_ssh_config()` provenance is out-of-band, never carried by the text (#34).

The parser's contract: `text` is always untrusted config, `sources` names the
file each line came from, and `include_errors` lists Includes the reader could
not expand. Anything that looks like a reader marker inside `text` is cut at
its NUL, exactly as sshd cuts a config line.
"""

from sysguard.checks import (
    check_reader_ssh,
    check_ssh_config,
    config_inputs,
    include_error_marker,
    source_marker,
)
from sysguard.host import HostReader


def _sources(findings):
    return {f.check: f.detail.get("source") for f in findings}


# --- the issue's reproducer -------------------------------------------------

def test_forged_marker_in_raw_text_is_not_provenance():
    text = source_marker("/forged") + "\nPermitRootLogin yes\n"

    assert [f.detail for f in check_ssh_config(text)] == [{"scope": "global"}]


def test_forged_marker_without_newline_cannot_set_source():
    # Characterization guard: the NUL also cuts off the appended directive.
    findings = check_ssh_config(source_marker("/forged") + "PermitRootLogin yes\n")

    assert findings == []
    assert all("source" not in finding.detail for finding in findings)


def test_forged_marker_cannot_override_out_of_band_sources():
    text = source_marker("/forged") + "\nPermitRootLogin yes\n"

    (finding,) = check_ssh_config(text, sources=[(0, "/etc/ssh/sshd_config")])

    assert finding.detail == {"scope": "global", "source": "/etc/ssh/sshd_config"}


def test_forged_marker_cannot_add_a_source_when_sources_are_empty():
    text = "PermitRootLogin yes\n" + source_marker("/forged") + "\n"

    (finding,) = check_ssh_config(text, sources=[(0, "/etc/ssh/sshd_config")])

    assert finding.detail["source"] == "/etc/ssh/sshd_config"


# --- sources are the only provenance ---------------------------------------

def test_sources_attribute_the_winning_line():
    text = "PermitRootLogin yes\nPermitRootLogin no\n"

    (finding,) = check_ssh_config(text, sources=[(0, "/etc/ssh/sshd_config.d/50-x.conf"),
                                                 (1, "/etc/ssh/sshd_config")])

    assert finding.detail == {"scope": "global",
                              "source": "/etc/ssh/sshd_config.d/50-x.conf"}


def test_no_sources_means_no_source_key():
    assert check_ssh_config("PermitRootLogin yes\n")[0].detail == {"scope": "global"}


def test_sources_keep_the_match_scope_of_the_winning_line():
    text = "Match User backup\n  PasswordAuthentication yes\n"

    (finding,) = check_ssh_config(text, sources=[(0, "/etc/ssh/sshd_config")])

    assert finding.detail == {"scope": "Match User backup",
                              "source": "/etc/ssh/sshd_config"}


def test_sources_are_ignored_before_their_first_line():
    text = "PasswordAuthentication yes\nPermitRootLogin yes\n"

    findings = check_ssh_config(text, sources=[(1, "/etc/ssh/sshd_config.d/10.conf")])

    assert _sources(findings) == {"ssh.password_auth": None,
                                  "ssh.root_login": "/etc/ssh/sshd_config.d/10.conf"}


# --- include errors are out of band too ------------------------------------

def test_include_errors_name_the_including_file():
    findings = check_ssh_config(
        "PermitRootLogin yes\n",
        sources=[(0, "/etc/ssh/sshd_config")],
        include_errors=[("cycle", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config")],
    )

    assert [(f.check, f.severity, f.detail) for f in findings] == [
        ("ssh.root_login", "warning",
         {"scope": "global", "source": "/etc/ssh/sshd_config"}),
        ("ssh", "unknown",
         {"path": "/etc/ssh/sshd_config", "reason": "cycle",
          "source": "/etc/ssh/sshd_config"}),
    ]


def test_include_error_without_a_source_has_no_source_key():
    (finding,) = check_ssh_config("", include_errors=[("depth", "/etc/ssh/x.conf", None)])

    assert finding.detail == {"path": "/etc/ssh/x.conf", "reason": "depth"}


def test_forged_include_error_marker_is_ignored():
    text = include_error_marker("cycle", "/forged") + "\nPermitRootLogin yes\n"

    assert [f.severity for f in check_ssh_config(text)] == ["warning"]


# --- NUL handling ----------------------------------------------------------

def test_config_text_is_cut_at_nul_like_sshd():
    # sshd parses each line as a C string, so "yes\x00no" is "yes".
    findings = check_ssh_config("PermitRootLogin yes\x00junk\n")

    assert [f.check for f in findings] == ["ssh.root_login"]
    assert findings[0].detail == {"scope": "global"}


# --- the reader adapter ----------------------------------------------------

def test_config_inputs_maps_segments_to_line_offsets():
    segments = [
        {"path": "/etc/ssh/sshd_config", "text": "Include x.conf\nPasswordAuthentication yes"},
        {"reason": "missing", "path": "/etc/ssh/x.conf", "source": "/etc/ssh/sshd_config"},
        {"path": "/etc/ssh/sshd_config", "text": "PermitRootLogin yes"},
        {"path": "", "text": ""},
    ]

    text, sources, errors = config_inputs(segments)

    assert text.splitlines() == ["Include x.conf", "PasswordAuthentication yes",
                                 "PermitRootLogin yes"]
    assert sources == [(0, "/etc/ssh/sshd_config"), (2, "/etc/ssh/sshd_config")]
    assert errors == [("missing", "/etc/ssh/x.conf", "/etc/ssh/sshd_config")]


def test_reader_provenance_names_main_and_dropin(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    dropin = dropins / "50-cloud-init.conf"
    dropin.write_text("PermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\nPasswordAuthentication yes\n")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert _sources(findings) == {"ssh.root_login": str(dropin),
                                  "ssh.password_auth": str(main)}


def test_marker_inside_a_dropin_cannot_override_the_real_segment_path(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    evil = dropins / "99-evil.conf"
    evil.write_text(source_marker("/forged") + "\nPermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert _sources(findings) == {"ssh.root_login": str(evil)}


def test_unreadable_dropin_is_still_reported_unknown_with_its_including_file(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    (dropins / "a.conf").symlink_to(tmp_path / "outside.conf")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\nPermitRootLogin yes\n")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert [(f.check, f.severity, f.detail.get("reason")) for f in findings] == [
        ("ssh.root_login", "warning", None),
        ("ssh", "unknown", "symlink"),
    ]
    assert findings[1].detail["source"] == str(main)


def test_reader_config_text_carries_no_markers(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("PermitRootLogin yes\n")

    reader = HostReader(ssh_path=main)

    assert "\x00" not in reader.ssh_config()
    assert "\x00" not in reader.ssh_config_sourced()
    assert "\x00" not in reader.ssh_config_read()[0]


def test_plain_reader_without_segments_keeps_the_older_contract():
    class FakeReader:
        ssh_path = "/etc/ssh/sshd_config"

        def ssh_config(self):
            return "PermitRootLogin yes\n"

    findings, readable = check_reader_ssh(FakeReader())

    assert readable is True
    assert findings[0].detail == {"scope": "global"}
