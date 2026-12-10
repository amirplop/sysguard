# sysguard

Read-only Linux health and security checks. No writes, no shell calls, no third-party runtime dependencies, and tests written before implementation.

## Checks

| Check | Source | Warns when |
|---|---|---|
| `memory` | `/proc/meminfo` | available memory below 20% (critical below 10%) |
| `load` | `/proc/loadavg` + effective CPU count (cgroup v2/v1 quota aware) | 1m load per CPU at/above 2 (critical at 4). Details include 5m and 15m load per CPU when available; negative or non-finite averages degrade to `unknown` instead of invalid JSON. |
| `disk` | `shutil.disk_usage` | filesystem at/above 85% (critical at 95%); detail includes the checked path and byte totals |
| `ssh.*` | `/etc/ssh/sshd_config` + `Include` drop-ins | `PermitRootLogin yes`, `PasswordAuthentication yes`, `X11Forwarding yes`, `KbdInteractiveAuthentication yes` (and its deprecated alias), `PermitEmptyPasswords yes` |
| `systemd.failed` | `systemctl --failed --no-legend --plain` (opt-in) | one warning per failed unit; `detail` includes `load`, `active` and `sub` when available |

## Usage

```sh
git clone https://github.com/lumen482/sysguard.git
cd sysguard
python3 -m pytest -q
python3 -m sysguard --format json --fail-on none
```

`--fail-on` accepts `none`, `unknown`, `warning`, or `critical`. Exit code is `1` only when a finding meets the chosen threshold, so sysguard is safe to use in CI. `unknown` is the strict mode for CI: a check that could not be audited (an unreadable `sshd_config`, an unusable disk total) also exits `1`, so a host cannot pass with a green job when nothing was measured. Use `--quiet --fail-on unknown --format json` to keep the JSON report and the exit code without the text output. `--quiet` suppresses output while keeping the exit code. The [JSON contract](docs/json-schema.md) documents `schema_version`, fields, severities, and exit codes.

| Flag | Meaning |
|---|---|
| `--format text` / `--format json` | Human-readable output or a machine-readable report. |
| `--fail-on none` / `unknown` / `warning` / `critical` | Minimum severity that produces exit code `1`. `unknown` also fails on a finding that could not be audited. |
| `--disk-path PATH` | Filesystem to measure (default `/`). |
| `--only CHECKS` | Comma-separated subset of `memory,load,disk,ssh,systemd`. |
| `--warn-memory N` / `--critical-memory N` | Available-memory percentages (defaults 20 / 10). |
| `--warn-disk N` / `--critical-disk N` | Disk-usage percentages (defaults 85 / 95). |
| `--warn-load-factor N` / `--critical-load-factor N` | Load per effective CPU (defaults 2 / 4). |
| `--with-systemd` | Include failed-systemd-unit checks (read-only, 5s timeout). |
| `--quiet` | Suppress stdout, preserve the exit code. |

Invalid check names, non-finite or out-of-range thresholds, and inverted thresholds exit with code 2 before any check runs. Memory and disk percentages must be finite numbers in `0..100`; load factors must be finite and greater than `0` — an uncrossable threshold is rejected instead of silently turning a check into an all-clear ([#48](https://github.com/lumen482/sysguard/issues/48)). For memory, a *lower* percentage is worse, so `--critical-memory` must be lower than `--warn-memory`; for disk and load it must be higher.

## Development

Every behavior is added with RED → GREEN → REFACTOR: the failing test is run and observed before the implementation exists.

```sh
python3 -m pytest -q
```

The CLI accepts an injected reader, so no test touches the real host:

```python
from sysguard.cli import run
run(["--format", "json"], reader=my_fake_reader)
```

Config text is always untrusted input. `check_ssh_config(text, *, sources=None,
include_errors=None)` takes provenance out of band: `sources` is a sequence of
`(start_line, path)` pairs, and `include_errors` is a sequence of
`(reason, path, including_path)` triples. Any NUL in `text` cuts its line, as
sshd cuts a config line, so text can never name where a finding came from
([#34](https://github.com/lumen482/sysguard/issues/34)). A reader that wants
provenance exposes `ssh_config_segments()`, which returns one dict per file
(`{"path", "text"}`) or per unexpanded Include (`{"reason", "path", "source"}`)
in sshd processing order; the CLI turns that into the parser's arguments. Older
readers keep working through `ssh_config_read()` / `ssh_config()`, and their
findings simply carry no `detail.source`.

## Security notes

Config reads are bounded (1 MiB per file), regular-file-only, and use `O_NOFOLLOW`, so symlink plants and oversized files cannot turn the audit into an information leak or an OOM. `O_NOFOLLOW` covers the **final** component, so `HostReader` additionally rejects any symlinked intermediate directory in the main config's path or in an `Include` glob: a candidate reached through one is left out of the config segments and reported as `ssh`/`unknown` with `reason="symlink"` rather than being allowed to supply a first-assignment-wins value. Regular nested directories still work. A file larger than the 1 MiB cap fails closed — it is reported as unreadable (`severity="unknown"` with `detail.path`) rather than being silently truncated into a clean verdict; a file of exactly the cap is linted in full. Unreadable files, malformed meminfo, and an unmountable `--disk-path` degrade to `severity="unknown"` instead of fabricating a verdict. An unreadable `sshd_config` (missing, symlinked, a directory, or denied) now adds one `ssh` finding with `severity="unknown"`, `detail.path` and a machine-readable `detail.reason`; a **readable but empty** config is still clean. Load findings carry `detail.cpu_source` (`host`, `cgroup-v1`, or `cgroup-v2`) so the denominator can be audited.

The `ssh.*` checks follow `Include` globs in place (several whitespace-separated patterns on one line are each expanded, relative patterns resolve against the directory of the file containing the `Include`, and nested includes are followed up to a depth of 8; an include cycle or the depth cap adds an `ssh` finding with `severity="unknown"` instead of recursing, and an `Include` line with no pattern at all — bare, comment-only or whitespace-only — adds an `unknown` finding with `detail.reason="no-pattern"` naming the file that contains it, rather than an all-clear; a keyword this tool models with no argument at all — `PermitRootLogin` alone, `Include#pattern` with no separating space, or a keyword alone inside a `Match` block — adds an `unknown` finding with `detail.reason="no-argument"` naming the file and the line, and the rest of the file is still linted), read drop-ins through the same bounded reader, and report the effective value per scope (`global` or `Match User ...`) using sshd's first-assignment-wins semantics. A drop-in that cannot be audited — a symlink, a directory, a file over the 1 MiB cap, a denied read or a vanished file — adds an `ssh` finding with `severity="unknown"`, `detail.path`, a machine-readable `detail.reason` (`symlink`, `directory`, `oversized`, `unreadable` or `missing`) and `detail.source` naming the file that contained the `Include`; other readable files in the same glob are still linted. Each finding also carries `detail.source` with the file that supplied the winning line; it comes from the reader itself, so a comment such as `# source: ...` inside a config file cannot change it. The deprecated `ChallengeResponseAuthentication` is an alias of `KbdInteractiveAuthentication`: the first assignment of either spelling wins per scope. They are a lint, not a replacement for `sshd -T`.

## Roadmap and known gaps

The [issue tracker](https://github.com/lumen482/sysguard/issues) documents current limitations in detail. Good entry points for outside contributors: [#34](https://github.com/lumen482/sysguard/issues/34) (NUL markers trusted in raw parser text — design-sized), [#45](https://github.com/lumen482/sysguard/issues/45) (`--help` omits valid `--only` checks), and [#15](https://github.com/lumen482/sysguard/issues/15) (world-writable directory check, implemented in [#36](https://github.com/lumen482/sysguard/pull/36) and awaiting a rebase). Issues labelled `good first issue` and `help wanted` are open to outside contributors.

Solved so far: [argument-less sshd directives fail closed](https://github.com/lumen482/sysguard/issues/37) ([PR #44](https://github.com/lumen482/sysguard/pull/44)), [strict `--fail-on unknown` mode](https://github.com/lumen482/sysguard/issues/40) ([PR #43](https://github.com/lumen482/sysguard/pull/43)), [unusable filesystem total fails closed](https://github.com/lumen482/sysguard/issues/39) ([PR #42](https://github.com/lumen482/sysguard/pull/42)), [argument-less Include reported as unknown](https://github.com/lumen482/sysguard/issues/32) ([PR #35](https://github.com/lumen482/sysguard/pull/35)), [strict disk percentage validation](https://github.com/lumen482/sysguard/issues/38) ([PR #41](https://github.com/lumen482/sysguard/pull/41)), [main-config failure reason in JSON](https://github.com/lumen482/sysguard/issues/33), [symlinked Include directories rejected](https://github.com/lumen482/sysguard/issues/17), [unreadable Include drop-ins fail closed](https://github.com/lumen482/sysguard/issues/26), [forged finding provenance](https://github.com/lumen482/sysguard/issues/28), [failed unit without description](https://github.com/lumen482/sysguard/issues/29), [strict load-average validation](https://github.com/lumen482/sysguard/issues/27), [empty-password lint](https://github.com/lumen482/sysguard/issues/21), [oversized sshd_config fails closed](https://github.com/lumen482/sysguard/issues/20), [5m/15m load trends](https://github.com/lumen482/sysguard/issues/18), [multi-pattern Include expansion](https://github.com/lumen482/sysguard/issues/13), [KbdInteractiveAuthentication lint](https://github.com/lumen482/sysguard/issues/19), [unreadable sshd_config fails closed](https://github.com/lumen482/sysguard/issues/16), [systemd unit state detail](https://github.com/lumen482/sysguard/issues/14), [sshd finding provenance](https://github.com/lumen482/sysguard/issues/12), [failed-systemd-unit checks](https://github.com/lumen482/sysguard/issues/3), [check selection and custom thresholds](https://github.com/lumen482/sysguard/issues/7), [sshd drop-ins](https://github.com/lumen482/sysguard/issues/10), [disk path and byte totals](https://github.com/lumen482/sysguard/issues/11), [versioned JSON and quiet mode](https://github.com/lumen482/sysguard/issues/6), [malformed meminfo validation](https://github.com/lumen482/sysguard/issues/1), [cgroup-aware CPU quotas](https://github.com/lumen482/sysguard/issues/2), [tab-separated and Match-scoped sshd_config handling](https://github.com/lumen482/sysguard/issues/4), [bounded symlink-safe config reads](https://github.com/lumen482/sysguard/issues/5), and the [Python 3.10–3.14 CI matrix with an 85% coverage floor](https://github.com/lumen482/sysguard/issues/8).

Licensed under [MIT](LICENSE).
