"""Run every ```sh block of README.md in order (bug 11: documented commands must actually work).

Usage: python scripts/run_readme.py [README.md]
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path


def blocks(text: str) -> list[str]:
    return re.findall(r"^```sh\n(.*?)^```", text, re.S | re.M)


def main() -> int:
    readme = Path(sys.argv[1] if len(sys.argv) > 1 else "README.md")
    for i, block in enumerate(blocks(readme.read_text()), 1):
        print(f"--- README block {i} ---\n{block}", flush=True)
        r = subprocess.run(["bash", "-euxo", "pipefail", "-c", block], cwd=readme.parent)  # noqa: S603,S607
        if r.returncode:
            print(f"README block {i} failed with exit code {r.returncode}", file=sys.stderr)
            return r.returncode
    return 0


if __name__ == "__main__":
    sys.exit(main())
