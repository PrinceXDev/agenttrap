"""Safe launcher for scanning untrusted repos:  python -I path/to/scan.py <target>

`python -m agenttrap` puts the current folder first on Python's import path. If that folder is
the hostile repo, a planted json.py or re.py would run when AgentTrap imports the standard
library. Isolated mode (-I) keeps the current folder off the path; this file then adds only
AgentTrap's own folder.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agenttrap.cli import main  # noqa: E402  (import after the path is fixed on purpose)

if __name__ == "__main__":
    sys.exit(main())
