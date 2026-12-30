"""Thin wrapper: see auleon/tools/monitor.py (also available as `python -m auleon.tools.monitor`)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from auleon.tools.monitor import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
