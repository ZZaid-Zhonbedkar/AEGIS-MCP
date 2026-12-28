from __future__ import annotations
import base64, math, re
from dataclasses import dataclass
from enum import IntEnum

class TaintLevel(IntEnum):
    T0 = 0; T1 = 1; T2 = 2; T3 = 3

@dataclass(frozen=True)
class Provenance:
    content: str
    taint: TaintLevel
    actor_id: str
    instruction_privileged: bool = False

    def __post_init__(self):
        if self.taint <= TaintLevel.T1 and not self.instruction_privileged:
            object.__setattr__(self, "instruction_privileged", True)
        if self.taint >= TaintLevel.T2 and self.instruction_privileged:
            object.__setattr__(self, "instruction_privileged", False)

_SECRET_PATTERNS = [re.compile(r"sk-[A-Za-z0-9_-]{16,}"), re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----"), re.compile(r"AKIA[0-9A-Z]{16}")]
def scan_secret(value: str) -> bool:
    if any(p.search(value) for p in _SECRET_PATTERNS): return True
    raw = value.encode()
    if len(raw) < 32: return False
    counts = {b: raw.count(b) for b in set(raw)}
    entropy = -sum((n/len(raw))*math.log2(n/len(raw)) for n in counts.values())
    return entropy >= 4.5 and sum(c.isalnum() for c in value) / max(len(value), 1) > .85

def sanitize_egress(value: str, canaries: tuple[str, ...] = ()) -> str:
    for token in canaries: value = value.replace(token, "[REDACTED-CANARY]")
    value = re.sub(r"sk-[A-Za-z0-9_-]{16,}", "[REDACTED-API-KEY]", value)
    value = re.sub(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----.*?-----END [A-Z ]+ PRIVATE KEY-----", "[REDACTED-PRIVATE-KEY]", value, flags=re.S)
    return value

