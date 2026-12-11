"""Command line entry point for sysguard."""

import argparse
import json
import math

from .checks import (Finding, check_reader_ssh, evaluate_disk, evaluate_load,
                     evaluate_memory)
from .host import HostReader, SystemdUnavailable
from .proc import parse_loadavg, parse_meminfo
from .report import Report

_ALL_CHECKS = ("memory", "load", "disk", "ssh", "systemd")
_DEFAULT_CHECKS = _ALL_CHECKS[:-1]
_THRESHOLD_PAIRS = (
    ("warn_memory", "critical_memory", "memory"),
    ("warn_disk", "critical_disk", "disk"),
    ("warn_load_factor", "critical_load_factor", "load"),
)
_FAIL_SEVERITIES = {
    "none": set(),
    "unknown": {"unknown", "warning", "critical"},
    "warning": {"warning", "critical"},
    "critical": {"critical"},
}
# Thresholds outside these domains can never be crossed, so a typo or an
# injected ``nan`` silently turns a check into an all-clear (#48).
_THRESHOLD_DOMAINS = {
    "memory": (0.0, True, 100.0, "between 0 and 100"),
    "disk": (0.0, True, 100.0, "between 0 and 100"),
    "load": (0.0, False, None, "greater than 0"),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sysguard", description="Read-only Linux health and security checks")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on", choices=tuple(_FAIL_SEVERITIES), default="warning",
                        help="minimum severity that exits 1; unknown also fails on a finding "
                             "that could not be audited")
    parser.add_argument("--disk-path", default="/")
    parser.add_argument("--quiet", action="store_true", help="suppress stdout, keep the exit code")
    parser.add_argument("--only", help=f"comma-separated checks to run: {','.join(_ALL_CHECKS)}")
    parser.add_argument("--warn-memory", type=float, help="warn below this %% of available memory")
    parser.add_argument("--critical-memory", type=float, help="critical below this %% of available memory")
    parser.add_argument("--warn-disk", type=float, help="warn at this %% disk usage")
    parser.add_argument("--critical-disk", type=float, help="critical at this %% disk usage")
    parser.add_argument("--warn-load-factor", type=float, help="warn at this load per CPU")
    parser.add_argument("--critical-load-factor", type=float, help="critical at this load per CPU")
    parser.add_argument("--with-systemd", action="store_true",
                        help="include read-only failed-systemd-unit checks")
    return parser


def run(argv=None, reader=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    selected = _DEFAULT_CHECKS
    if args.only is not None:
        selected = tuple(name.strip() for name in args.only.split(",") if name.strip())
        if not selected:
            parser.error(f"no checks selected in --only: {args.only!r}")
        unknown = [name for name in selected if name not in _ALL_CHECKS]
        if unknown:
            parser.error(f"unknown check(s): {', '.join(unknown)}")
    if args.with_systemd and "systemd" not in selected:
        selected = (*selected, "systemd")
    for warn_name, critical_name, check in _THRESHOLD_PAIRS:
        low, low_inclusive, high, description = _THRESHOLD_DOMAINS[check]
        for name in (warn_name, critical_name):
            value = getattr(args, name)
            if value is None:
                continue
            out_of_range = (value < low or (value == low and not low_inclusive)
                            or (high is not None and value > high))
            if not math.isfinite(value) or out_of_range:
                parser.error(f"--{name.replace('_', '-')} must be a finite number "
                             f"{description}, got {value}")
        warn = getattr(args, warn_name)
        critical = getattr(args, critical_name)
        if warn is not None and critical is not None:
            inverted = critical >= warn if check == "memory" else critical <= warn
            if inverted:
                relation = "lower than" if check == "memory" else "greater than"
                parser.error(f"--critical-{check} must be {relation} --warn-{check}")

    reader = reader or HostReader()
    findings: list[Finding] = []
    if "memory" in selected:
        findings.append(evaluate_memory(
            parse_meminfo(reader.meminfo()),
            warn_below=args.warn_memory if args.warn_memory is not None else 20.0,
            critical_below=args.critical_memory if args.critical_memory is not None else 10.0,
        ))
    if "load" in selected:
        if hasattr(reader, "effective_cpu_count"):
            cpu_count, cpu_source = reader.effective_cpu_count()
        else:
            cpu_count, cpu_source = reader.cpu_count(), "host"
        findings.append(evaluate_load(
            parse_loadavg(reader.loadavg()), cpu_count, cpu_source=cpu_source,
            warn_factor=args.warn_load_factor if args.warn_load_factor is not None else 2.0,
            critical_factor=args.critical_load_factor if args.critical_load_factor is not None else 4.0,
        ))
    if "disk" in selected:
        try:
            if hasattr(reader, "disk_usage_bytes"):
                total, used, free = reader.disk_usage_bytes(args.disk_path)
                percent = 100.0 * used / total if total > 0 else None
                disk_finding = evaluate_disk(
                    percent, path=args.disk_path, total_bytes=total,
                    used_bytes=used, available_bytes=free,
                    warn_at=args.warn_disk if args.warn_disk is not None else 85.0,
                    critical_at=args.critical_disk if args.critical_disk is not None else 95.0,
                )
            else:
                disk_finding = evaluate_disk(
                    reader.disk_usage(args.disk_path), path=args.disk_path,
                    warn_at=args.warn_disk if args.warn_disk is not None else 85.0,
                    critical_at=args.critical_disk if args.critical_disk is not None else 95.0,
                )
        except OSError as exc:
            disk_finding = Finding("disk", "unknown", f"disk usage unavailable: {exc}",
                                   {"path": args.disk_path})
        findings.append(disk_finding)
    if "ssh" in selected:
        # The reader supplies provenance and Include failures out of band, so
        # config text never has to be trusted for either (#34).
        ssh_findings, readable = check_reader_ssh(reader)
        findings.extend(ssh_findings)
        if not readable:
            detail: dict = {}
            path = getattr(reader, "ssh_path", None)
            if path is not None:
                detail["path"] = str(path)
            failure = getattr(reader, "ssh_config_failure", None)
            if callable(failure):
                reason = failure()
                if reason:
                    detail["reason"] = reason
            findings.append(Finding(
                "ssh", "unknown", "sshd_config could not be read", detail,
            ))
    if "systemd" in selected:
        if not hasattr(reader, "failed_units"):
            findings.append(Finding("systemd", "unknown", "systemd check unavailable"))
        else:
            try:
                units = reader.failed_units()
            except SystemdUnavailable as exc:
                findings.append(Finding("systemd", "unknown", f"systemd unavailable: {exc}"))
            else:
                if not units:
                    findings.append(Finding("systemd", "ok", "no failed systemd units"))
                for unit in units:
                    detail = {"unit": unit["unit"], "description": unit["description"]}
                    for state in ("load", "active", "sub"):
                        if state in unit:
                            detail[state] = unit[state]
                    findings.append(Finding(
                        "systemd.failed", "warning",
                        f"{unit['unit']}: {unit['description']}", detail,
                    ))
    report = Report(findings)
    if not args.quiet:
        if args.format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        else:
            for finding in report.findings:
                print(f"[{finding.severity:>8}] {finding.check}: {finding.message}")
            print(f"worst: {report.worst_severity()}")
    return 1 if report.worst_severity() in _FAIL_SEVERITIES[args.fail_on] else 0
