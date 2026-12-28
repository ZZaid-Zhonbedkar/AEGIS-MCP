from __future__ import annotations
import hashlib, json, time
from dataclasses import dataclass, asdict
from typing import Callable

@dataclass(frozen=True)
class HistoryNode:
    node_id: str; parent_hash: str; taint_level: int; actor_id: str; tool_call_hash: str; workspace_diff_hash: str; timestamp: float; node_hash: str = ""

class CausalHistory:
    def __init__(self): self.nodes: dict[str, HistoryNode] = {}; self.children: dict[str, set[str]] = {}; self.locked = False; self.diffs: dict[str, Callable[[], None]] = {}
    def append(self, node_id: str, parent_hash: str, taint_level: int, actor_id: str, tool_call: object, workspace_diff: object, rollback: Callable[[], None] | None = None) -> HistoryNode:
        if self.locked: raise RuntimeError("history is locked")
        payload = dict(node_id=node_id, parent_hash=parent_hash, taint_level=taint_level, actor_id=actor_id, tool_call_hash=self._hash(tool_call), workspace_diff_hash=self._hash(workspace_diff), timestamp=time.time())
        node = HistoryNode(**payload, node_hash=self._hash(payload)); self.nodes[node_id] = node; self.children.setdefault(parent_hash, set()).add(node_id)
        if rollback: self.diffs[node_id] = rollback
        return node
    @staticmethod
    def _hash(value: object) -> str: return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()
    def rollback_tainted_subgraph(self, compromised_node_id: str) -> list[str]:
        if compromised_node_id not in self.nodes: raise KeyError(compromised_node_id)
        found, stack = [], [compromised_node_id]
        while stack:
            current = stack.pop(); found.append(current); stack.extend(self.children.get(self.nodes[current].node_hash, set()))
            # Also support parent references supplied as node ids by callers.
            stack.extend(child for child, node in self.nodes.items() if node.parent_hash in {current, self.nodes[current].node_hash} and child not in found)
        for node_id in reversed(dict.fromkeys(found)):
            if node_id in self.diffs: self.diffs[node_id]()
        return list(dict.fromkeys(found))
    def seal(self): self.locked = True

