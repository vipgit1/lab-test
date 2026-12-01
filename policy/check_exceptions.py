#!/usr/bin/env python3
"""Check the risk-acceptance policy as code. Standard library only.

Rules:
  - every exception has an id, a reason, an owner and an expiry date
  - the id looks like a Snyk id and appears only once
  - the reason is long enough to review (20+ characters)
  - the expiry is a real date, in the future, and no more than 90 days away
  - every id is also present in .snyk (the file Snyk reads)

Exit code 0 = policy passes, 1 = at least one violation.
"""
import datetime
import json
import pathlib
import re
import sys

POLICY = pathlib.Path("policy/exceptions.json")
SNYK_FILE = pathlib.Path(".snyk")
MAX_DAYS = 90
ID_PATTERN = re.compile(r"^SNYK-[A-Z0-9-]+$")


def check(policy_path=POLICY, snyk_path=SNYK_FILE, today=None):
    today = today or datetime.date.today()
    data = json.loads(policy_path.read_text(encoding="utf-8"))
    snyk_text = snyk_path.read_text(encoding="utf-8") if snyk_path.exists() else ""
    problems, seen = [], set()
    exceptions = data.get("exceptions", [])

    for i, e in enumerate(exceptions, 1):
        ident = e.get("id") or "?"
        where = f"exception #{i} ({ident})"
        for field in ("id", "reason", "owner", "expires"):
            if not e.get(field):
                problems.append(f"{where}: missing '{field}'")
        if e.get("id"):
            if not ID_PATTERN.match(e["id"]):
                problems.append(f"{where}: id does not look like a Snyk id")
            if e["id"] in seen:
                problems.append(f"{where}: duplicate id")
            seen.add(e["id"])
            if e["id"] not in snyk_text:
                problems.append(f"{where}: not in .snyk. Add it there as well")
        if len(e.get("reason") or "") < 20:
            problems.append(f"{where}: reason is too short to review")
        try:
            expires = datetime.date.fromisoformat(e.get("expires") or "")
        except ValueError:
            problems.append(f"{where}: expires must be a date in YYYY-MM-DD form")
            continue
        if expires <= today:
            problems.append(f"{where}: expired on {expires}. Fix the issue or remove the entry")
        elif (expires - today).days > MAX_DAYS:
            problems.append(f"{where}: expires more than {MAX_DAYS} days away")
    return problems, len(exceptions)


if __name__ == "__main__":
    problems, count = check()
    for p in problems:
        print(f"VIOLATION: {p}")
    if problems:
        print(f"\nPolicy FAILED: {len(problems)} violation(s) across {count} exception(s).")
        sys.exit(1)
    print(f"Policy passed: {count} exception(s) checked.")
