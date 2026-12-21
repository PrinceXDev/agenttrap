"""AgentTrap: find traps hidden for AI coding agents before you point one at a repo."""
import os as _os
import sys as _sys

__version__ = "1.0.0"

# `python -m agenttrap` run from inside a hostile repo puts that repo first on the import
# path, so a planted json.py or re.py would run when we import the standard library.
# Drop the current folder from the path unless it is AgentTrap's own checkout.
_home = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_cwd = _os.path.abspath(_os.curdir)
if _os.path.normcase(_cwd) != _os.path.normcase(_home):
    _sys.path[:] = [p for p in _sys.path if _os.path.normcase(_os.path.abspath(p or _os.curdir)) != _os.path.normcase(_cwd)]
