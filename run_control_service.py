#!/usr/bin/env python3
"""Runner script for authsvc deployment control service."""

import sys
from pathlib import Path

# Add src and software root to pythonpath
sw_root = Path(__file__).resolve().parent
src_dir = sw_root / "src"
for p in [str(sw_root), str(src_dir)]:
    if p not in sys.path:
        sys.path.insert(0, p)

from tools.control_service import main

if __name__ == "__main__":
    sys.exit(main())
