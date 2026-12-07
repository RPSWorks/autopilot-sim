"""autopilot-sim: read-only Windows Autopilot build simulator.

Reads the production tenant through Microsoft Graph (GET only, four Read.All
scopes), runs the resolved payload inside a throwaway Hyper-V differencing-disk
VM, and records every phase in SQLite so builds can be compared.
"""

__version__ = "0.1.0"
