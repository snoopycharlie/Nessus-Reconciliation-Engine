#!/usr/bin/env python3
"""
Root CLI entry point — forwards to backend/app/cli.py

Usage:
    python reconcile.py --input-dir backend/fixtures --output backend/output
    python reconcile.py --input-dir backend/fixtures --replay evt-001
    python reconcile.py --help
"""

import sys
from pathlib import Path

# Ensure the project root is on sys.path so `backend.app.*` imports resolve
# regardless of the CWD or how Python was launched.
_PROJECT_ROOT = Path(__file__).resolve().parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from backend.app.cli import main

if __name__ == "__main__":
    main()