"""Entry point — run a single audit cycle across all identities."""
from core.monitor import Monitor

monitor = Monitor()
monitor.run_once()
