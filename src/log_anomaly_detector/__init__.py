"""Learn normal log behaviour and report unusual IPs."""
from .forest import IsolationForest
from .model import Alert, Baseline
from .parse import Event, parse_line, read_events

__version__ = "1.0.0"
__all__ = ["Alert", "Baseline", "Event", "IsolationForest", "parse_line", "read_events"]
