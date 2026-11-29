#!/usr/bin/env python3
"""Every `uses:` in the workflows is a well-formed owner/repo[/path] pinned to a
40-character commit SHA, with the release tag as a comment. Catches typos such
as a doubled owner, which only fail when the (rarely run) job is reached."""

import re
import sys
from pathlib import Path

USES = re.compile(r"^\s*-?\s*uses:\s*(\S+)(.*)$")
PINNED = re.compile(r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+(/[A-Za-z0-9._/-]+)?@[0-9a-f]{40}$")
OWNER_REPEATED = re.compile(r"^([A-Za-z0-9-]+)/\1/")


def main() -> int:
    problems = []
    for path in sorted(Path(".github/workflows").glob("*.y*ml")):
        for number, line in enumerate(path.read_text().splitlines(), 1):
            match = USES.match(line)
            if not match or match.group(1).startswith("./"):
                continue
            ref, rest = match.group(1), match.group(2)
            if not PINNED.match(ref):
                problems.append(f"{path}:{number}: not pinned to a commit SHA: {ref}")
            elif OWNER_REPEATED.match(ref):
                problems.append(f"{path}:{number}: owner repeated in {ref}")
            elif not re.search(r"#\s*v\d", rest):
                problems.append(f"{path}:{number}: no version comment after the SHA")
    for p in problems:
        print(f"::error::{p}")
    print(f"{len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
