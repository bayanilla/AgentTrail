"""Spotter: spots outside addresses doing recon on your network (sweeps, probing, narrowing in on what
answered), whether a person or an AI agent drives it, and marks the ones paced like agentic pentest tools."""
import os as _os

__version__ = "0.1.0"

# Before the rename to Spotter the settings were PENTAIWATCH_*. An old name still works when the
# new one is not set; copied here once so every reader (and every worker process) sees SPOTTER_*.
for _old, _value in list(_os.environ.items()):
    if _old.startswith("PENTAIWATCH_"):
        _os.environ.setdefault("SPOTTER_" + _old[len("PENTAIWATCH_"):], _value)
