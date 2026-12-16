#!/usr/bin/env python3
"""Isolated (-I safe) CLI entrypoint for c22-sovereign-lab."""

from __future__ import annotations

from pathlib import Path
import sys

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from sovereign_lab.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
