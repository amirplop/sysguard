"""Read-only access to the host. No writes, no shell execution."""

import errno
import glob
import math
import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Callable, Any

from .checks import config_inputs

MAX_FILE_BYTES = 1024 * 1024


class SystemdUnavailable(Exception):
    """Raised when failed units cannot be read (no systemd, timeout, permission)."""


def parse_failed_units(text: str) -> list[dict[str, str]]:
    """Turn `systemctl --failed --no-legend --plain` output into unit records."""
    units: list[dict[str, str]] = []
    for line in text.splitlines():
        tokens = line.split()
        if tokens and tokens[0] in ("●", "*"):
            tokens = tokens[1:]
        if len(tokens) < 4 or "failed" not in tokens[1:4]:
            continue
        units.append({
            "unit": tokens[0],
            "load": tokens[1],
            "active": tokens[2],
            "sub": tokens[3],
            "description": " ".join(tokens[4:]),
        })
    return units


def run_systemctl_failed(runner: Callable[[list[str]], Any] | None = None) -> list[dict[str, str]]:
    """Read failed units with a bounded, shell-free subprocess. Never mutates services."""
    if runner is None:
        def runner(cmd):
            return subprocess.run(cmd, shell=False, timeout=5, capture_output=True, text=True)
    try:
        result = runner(["systemctl", "--failed", "--no-legend", "--plain"])
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemdUnavailable(str(exc)) from exc
    if result.returncode != 0 and not result.stdout:
        raise SystemdUnavailable((result.stderr or "systemctl failed").strip())
    return parse_failed_units(result.stdout)


class HostReader:
    def __init__(self, meminfo_path="/proc/meminfo", loadavg_path="/proc/loadavg",
                 ssh_path="/etc/ssh/sshd_config", cgroup_v2_path="/sys/fs/cgroup/cpu.max",
                 cgroup_v1_dir="/sys/fs/cgroup/cpu"):
        self.meminfo_path = Path(meminfo_path)
        self.loadavg_path = Path(loadavg_path)
        self.ssh_path = Path(ssh_path)
        self.cgroup_v2_path = Path(cgroup_v2_path)
        self.cgroup_v1_dir = Path(cgroup_v1_dir)

    @staticmethod
    def _symlinked_components(path: Path, stop: Path) -> bool:
        """True if `path` or any parent up to (excluding) `stop` is a symlink.

        ``O_NOFOLLOW`` only protects the final component, so globs must reject
        symlinked intermediate directories explicitly.
        """
        current = path
        while current != stop and current != current.parent:
            if current.is_symlink():
                return True
            current = current.parent
        return False

    def _read_detail(self, path: Path) -> tuple[str, str | None]:
        """Read a bounded regular file without following symlinks.

        Returns (text, reason). `reason` is None on success (including an empty
        but readable file); otherwise it says why the file could not be audited:
        `symlink`, `missing`, `directory`, `oversized` or `unreadable`.
        """
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                return "", "symlink"
            if exc.errno == errno.ENOENT:
                return "", "missing"
            return "", "unreadable"
        try:
            info = os.fstat(fd)
            if stat.S_ISDIR(info.st_mode):
                return "", "directory"
            if not stat.S_ISREG(info.st_mode):
                return "", "unreadable"
            chunks: list[bytes] = []
            remaining = MAX_FILE_BYTES
            while remaining > 0:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            if os.read(fd, 1):
                # File exceeds the cap: fail closed rather than lint a truncated copy.
                return "", "oversized"
            return b"".join(chunks).decode("utf-8", errors="replace"), None
        except OSError:
            return "", "unreadable"
        finally:
            os.close(fd)

    def _read_status(self, path: Path) -> tuple[str, bool]:
        """Backward-compatible (text, readable) view of :meth:`_read_detail`."""
        text, reason = self._read_detail(path)
        return text, reason is None

    def _read(self, path: Path) -> str:
        return self._read_status(path)[0]

    def meminfo(self) -> str:
        return self._read(self.meminfo_path)

    def loadavg(self) -> str:
        return self._read(self.loadavg_path)

    def ssh_config_failure(self) -> str | None:
        """Why the main config cannot be audited, or None when it is readable.

        Uses the same vocabulary as Include findings: `symlink`, `missing`,
        `directory`, `oversized`, `unreadable`.
        """
        if self._symlinked_components(self.ssh_path, self.ssh_path.parent.parent):
            # O_NOFOLLOW would not protect a symlinked parent directory.
            return "symlink"
        return self._read_detail(self.ssh_path)[1]

    def ssh_config_read(self) -> tuple[str, bool]:
        """Return (text, readable): plain, untrusted config text and main-file status.

        `text` has no provenance markers; `readable` says whether the main
        file was readable. Text can never set `detail.source`.
        For provenance, use `ssh_config_segments()` with
        `check_ssh_config(text, *, sources=..., include_errors=...)`, passing
        the sources and Include errors out of band via `config_inputs()`.
        """
        if self._symlinked_components(self.ssh_path, self.ssh_path.parent.parent):
            # O_NOFOLLOW would not protect a symlinked parent directory.
            return "", False
        main, reason = self._read_detail(self.ssh_path)
        if reason:
            return "", False
        if not main:
            return "", True
        segments = self._expand_ssh(self.ssh_path, main, depth=0, stack=())
        return config_inputs(segments)[0], True

    # sshd allows several whitespace-separated Include patterns per line and
    # includes may nest; cap the nesting so a cycle cannot recurse forever.
    _MAX_INCLUDE_DEPTH = 8

    def _expand_ssh(self, path: Path, content: str, depth: int,
                    stack: tuple[Path, ...]) -> list[dict[str, str]]:
        """Segments for one config file, Includes expanded in place.

        A segment is `{"path", "text"}` for config lines or
        `{"reason", "path", "source"}` for an Include that could not be
        expanded. Provenance travels in the segment, never in the text (#34).
        """
        segments: list[dict[str, str]] = []
        pending: list[str] = []
        stack = stack + (path.resolve(),)

        def flush() -> None:
            if pending:
                segments.append({"path": str(path), "text": "\n".join(pending)})
                pending.clear()

        for line in content.splitlines():
            # sshd parses each line as a C string, so nothing after a NUL is
            # config; cutting there also keeps reader markers unforgeable.
            line = line.split("\x00", 1)[0]
            stripped = line.strip()
            parts = stripped.split(None, 1)
            if not stripped.startswith("#") and parts and parts[0].lower() == "include":
                # Lines after the Include belong to this file again, so the
                # segment is closed here and reopened below.
                flush()
                patterns = parts[1].split("#", 1)[0].split() if len(parts) == 2 else []
                if not patterns:
                    # A bare or comment-only Include names nothing to read, so
                    # sshd rejects the file; report it instead of an all-clear.
                    segments.append({"reason": "no-pattern", "path": str(path),
                                     "source": str(path)})
                for pattern in patterns:
                    candidate_pattern = Path(pattern)
                    if not candidate_pattern.is_absolute():
                        # Relative patterns resolve against the directory of
                        # the file containing the Include, not the main config.
                        candidate_pattern = path.parent / candidate_pattern
                    for candidate in sorted(glob.glob(str(candidate_pattern))):
                        candidate_path = Path(candidate)
                        if self._symlinked_components(candidate_path, path.parent.parent):
                            # A symlinked directory in the Include path hides
                            # which files sshd would really read.
                            segments.append({"reason": "symlink", "path": candidate,
                                             "source": str(path)})
                            continue
                        if candidate_path.resolve() in stack:
                            segments.append({"reason": "cycle", "path": candidate,
                                             "source": str(path)})
                            continue
                        if depth + 1 > self._MAX_INCLUDE_DEPTH:
                            segments.append({"reason": "depth", "path": candidate,
                                             "source": str(path)})
                            continue
                        included, reason = self._read_detail(candidate_path)
                        if reason:
                            # An unreadable drop-in hides directives: fail closed.
                            segments.append({"reason": reason, "path": candidate,
                                             "source": str(path)})
                        elif included:
                            segments.extend(self._expand_ssh(
                                candidate_path, included, depth + 1, stack))
                continue
            pending.append(line)
        flush()
        return segments

    def ssh_config_segments(self) -> tuple[list[dict[str, str]], bool]:
        """Return `(segments, readable)` in sshd processing order.

        Each segment carries its own file, so a caller never has to parse
        provenance out of config text (#34).
        """
        if self._symlinked_components(self.ssh_path, self.ssh_path.parent.parent):
            return [], False
        main, reason = self._read_detail(self.ssh_path)
        if reason:
            return [], False
        if not main:
            return [], True
        return self._expand_ssh(self.ssh_path, main, depth=0, stack=()), True

    def ssh_config_sourced(self) -> str:
        """Deprecated: plain config text with no markers (see `ssh_config_segments`)."""
        return self.ssh_config_read()[0]

    def ssh_config(self) -> str:
        return self.ssh_config_sourced()

    def failed_units(self, runner=None) -> list[dict[str, str]]:
        return run_systemctl_failed(runner)

    def cpu_count(self) -> int:
        return os.cpu_count() or 1

    def effective_cpu_count(self) -> tuple[int, str]:
        """Return (effective CPUs, source), honouring cgroup v2/v1 CPU quotas."""
        host = self.cpu_count()
        v2 = self._read(self.cgroup_v2_path).split()
        if len(v2) == 2:
            quota = self._quota_to_cpus(v2[0], v2[1])
            if quota is not None:
                return max(1, min(host, quota)), "cgroup-v2"
        quota_text = self._read(self.cgroup_v1_dir / "cpu.cfs_quota_us").strip()
        period_text = self._read(self.cgroup_v1_dir / "cpu.cfs_period_us").strip()
        if quota_text and period_text:
            quota = self._quota_to_cpus(quota_text, period_text)
            if quota is not None:
                return max(1, min(host, quota)), "cgroup-v1"
        return host, "host"

    @staticmethod
    def _quota_to_cpus(quota_text: str, period_text: str) -> int | None:
        if quota_text == "max":
            return None
        try:
            quota, period = int(quota_text), int(period_text)
        except ValueError:
            return None
        if quota <= 0 or period <= 0:
            return None
        return math.ceil(quota / period)

    def disk_usage(self, path: str) -> float | None:
        usage = shutil.disk_usage(path)
        if usage.total <= 0:
            # No usable size means no percentage; None keeps the check unknown.
            return None
        return 100.0 * usage.used / usage.total

    def disk_usage_bytes(self, path: str) -> tuple[int, int, int]:
        usage = shutil.disk_usage(path)
        return usage.total, usage.used, usage.free
