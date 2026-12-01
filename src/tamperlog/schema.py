"""Schema for a single JSONL audit-log record.

Every record stores its log identity, zero-based sequence, UTC timestamp,
event type, and event details. Modes B through D also use linked tags;
Modes C and D identify the HMAC key used for each record.

The chained tag covers the canonical record fields excluding the tag itself.
Only the HMAC modes use a secret key to authenticate those fields.
Strict validation of stored records is performed by the verifier, not by
this dataclass.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class LogRecord:
    """A single tamper-evident log entry."""

    log_id: str
    seq: int
    timestamp: str
    event_type: str
    details: dict[str, Any] = field(default_factory=dict)
    key_id: str | None = None
    prev_tag: str | None = None
    tag: str | None = None

