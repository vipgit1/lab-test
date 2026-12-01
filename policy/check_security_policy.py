#!/usr/bin/env python3
"""Check repository security rules from policy/security-policy.json. Standard library only.

Exit code 0 = all enabled rules pass, 1 = at least one violation.
"""
import json
import pathlib
import re
import sys

POLICY = pathlib.Path("policy/security-policy.json")
WORKFLOWS = pathlib.Path(".github/workflows")
SHA = re.compile(r"^[0-9a-f]{40}$")
USES = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
SEVERITY = re.compile(r"severity-threshold:\s*([a-z]+)")
LEVELS = ["low", "medium", "high", "critical"]


def workflow_files():
    return sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")]) if WORKFLOWS.is_dir() else []


def run_checks(enabled):
    problems = []
    files = workflow_files()
    for f in files:
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        text = "\n".join(lines)
        for n, line in enumerate(lines, 1):
            m = USES.match(line)
            if m and "pin-actions-to-sha" in enabled and not m.group(1).startswith("./"):
                version = m.group(1).rsplit("@", 1)[-1] if "@" in m.group(1) else ""
                if not SHA.match(version):
                    problems.append(f"{f}:{n}: action not pinned to a commit ID: {m.group(1)}")
            if "no-pull-request-target" in enabled and re.search(r"^\s*pull_request_target\s*:", line):
                problems.append(f"{f}:{n}: uses the pull_request_target trigger")
            if "no-write-all" in enabled and re.search(r"permissions:\s*write-all", line):
                problems.append(f"{f}:{n}: permissions: write-all")
            if "minimum-severity-high" in enabled:
                s = SEVERITY.search(line)
                if s and s.group(1) in LEVELS and LEVELS.index(s.group(1)) < LEVELS.index("high"):
                    problems.append(f"{f}:{n}: severity-threshold is '{s.group(1)}', below the minimum 'high'")
        if "require-permissions-block" in enabled and not re.search(r"^permissions:", text, re.M) \
                and not re.search(r"^\s{2,}permissions:", text, re.M):
            problems.append(f"{f}: no permissions block")
    if "lockfile-required" in enabled and pathlib.Path("package.json").exists() \
            and not pathlib.Path("package-lock.json").exists():
        problems.append("package.json exists but package-lock.json is missing")
    return problems, len(files)


if __name__ == "__main__":
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    enabled = {k for k, v in policy["rules"].items() if v.get("enabled")}
    problems, count = run_checks(enabled)
    for p in problems:
        print(f"VIOLATION: {p}")
    if problems:
        print(f"\nSecurity policy FAILED: {len(problems)} violation(s) in {count} workflow file(s).")
        sys.exit(1)
    print(f"Security policy passed: {len(enabled)} rule(s), {count} workflow file(s) checked.")
