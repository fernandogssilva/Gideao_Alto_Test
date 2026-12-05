"""
State Graph — shared state for multi-agent orchestration.
Agents read/write to this graph for coordination and dedup.
"""
from __future__ import annotations
import enum
import time
from dataclasses import dataclass, field
from typing import Any


class NodeStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    WAITING_APPROVAL = "waiting_approval"


@dataclass
class StateNode:
    id: str
    phase: str
    tool: str
    target: str
    status: NodeStatus = NodeStatus.PENDING
    result: Any = None
    error: str | None = None
    depends_on: list[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    started_at: float | None = None
    completed_at: float | None = None


class StateGraph:
    """
    In-memory directed acyclic graph for engagement execution state.
    Agents share this graph to coordinate and avoid duplicate work.
    """

    def __init__(self, engagement_id: int):
        self.engagement_id = engagement_id
        self.nodes: dict[str, StateNode] = {}
        self._execution_order: list[str] = []

    def add_node(self, node: StateNode) -> None:
        if node.id in self.nodes:
            return
        self.nodes[node.id] = node
        self._execution_order.append(node.id)

    def get_ready_nodes(self) -> list[StateNode]:
        """Return nodes whose dependencies are all completed."""
        ready = []
        for nid in self._execution_order:
            node = self.nodes[nid]
            if node.status != NodeStatus.PENDING:
                continue
            deps_met = all(
                self.nodes[d].status == NodeStatus.COMPLETED
                for d in node.depends_on
                if d in self.nodes
            )
            if deps_met:
                ready.append(node)
        return ready

    def mark_running(self, node_id: str) -> None:
        if node_id in self.nodes:
            self.nodes[node_id].status = NodeStatus.RUNNING
            self.nodes[node_id].started_at = time.time()

    def mark_completed(self, node_id: str, result: Any = None) -> None:
        if node_id in self.nodes:
            self.nodes[node_id].status = NodeStatus.COMPLETED
            self.nodes[node_id].result = result
            self.nodes[node_id].completed_at = time.time()

    def mark_failed(self, node_id: str, error: str) -> None:
        if node_id in self.nodes:
            self.nodes[node_id].status = NodeStatus.FAILED
            self.nodes[node_id].error = error
            self.nodes[node_id].completed_at = time.time()

    def mark_waiting(self, node_id: str) -> None:
        if node_id in self.nodes:
            self.nodes[node_id].status = NodeStatus.WAITING_APPROVAL

    def is_complete(self) -> bool:
        return all(
            n.status in (NodeStatus.COMPLETED, NodeStatus.SKIPPED, NodeStatus.FAILED)
            for n in self.nodes.values()
        )

    def has_duplicate(self, tool: str, target: str) -> bool:
        """Dedup: check if this exact tool+target was already scheduled."""
        return any(
            n.tool == tool and n.target == target
            and n.status not in (NodeStatus.FAILED, NodeStatus.SKIPPED)
            for n in self.nodes.values()
        )

    def summary(self) -> dict:
        counts = {}
        for n in self.nodes.values():
            counts[n.status.value] = counts.get(n.status.value, 0) + 1
        return {
            "engagement_id": self.engagement_id,
            "total_nodes": len(self.nodes),
            "status_counts": counts,
            "complete": self.is_complete(),
        }


_active_graphs: dict[int, StateGraph] = {}


def get_or_create_graph(engagement_id: int) -> StateGraph:
    if engagement_id not in _active_graphs:
        _active_graphs[engagement_id] = StateGraph(engagement_id)
    return _active_graphs[engagement_id]


def remove_graph(engagement_id: int) -> None:
    _active_graphs.pop(engagement_id, None)
