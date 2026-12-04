"""Allow `python3 -m reconx …` when the package is not installed on PATH."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
