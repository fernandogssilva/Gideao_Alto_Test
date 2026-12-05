"""
Smart Planner Agent — creates intelligent execution plans based on engagement scope.
Decomposes a pentest into adaptive phases that feed forward.
Now includes service-aware tool selection and dynamic target expansion.

Architecture ref: Blueprint Layer 2 (Orchestrator — planner-worker, state graph).
"""
from app.agents.state_graph import StateNode, StateGraph, NodeStatus


PHASE_ORDER = [
    ("recon", ["httpx", "whatweb"]),
    ("portscan", ["nmap"]),
    ("discovery", ["ffuf", "gobuster", "feroxbuster"]),
    ("vulnscan", ["nuclei", "nikto"]),
    ("targeted", ["sqlmap", "wpscan"]),
]

TOOL_ARGS_MAP = {
    "nmap": ["-sV", "-sC", "--top-ports", "1000", "-T4", "--open"],
    "nuclei": ["-severity", "critical,high,medium,low", "-silent", "-nc"],
    "httpx": ["-silent", "-title", "-tech-detect", "-status-code", "-nc"],
    "ffuf": ["-mc", "200,201,301,302,403", "-t", "30", "-ac", "-s"],
    "gobuster": ["dir", "-t", "30", "-q", "--no-error"],
    "feroxbuster": ["-t", "30", "-q", "--auto-tune", "-s", "200,301,302,403"],
    "nikto": ["-Tuning", "1234567890abc", "-nointeractive"],
    "sqlmap": ["--batch", "--forms", "--crawl=2", "--level=1", "--risk=1"],
    "whatweb": ["--color=never"],
    "wpscan": ["--no-banner", "--enumerate", "vp,vt,u1-5"],
}


def create_plan(graph: StateGraph, targets: list[dict],
                allowed_tools: list[str]) -> list[StateNode]:
    nodes_created = []
    previous_phase_ids: list[str] = []

    for phase_name, phase_tools in PHASE_ORDER:
        current_phase_ids: list[str] = []

        for tool in phase_tools:
            if allowed_tools and tool not in allowed_tools:
                continue

            for target_def in targets:
                host = target_def.get("host", "")
                if not host:
                    continue

                if graph.has_duplicate(tool, host):
                    continue

                node_id = f"{phase_name}_{tool}_{host}".replace(".", "_")
                node = StateNode(
                    id=node_id,
                    phase=phase_name,
                    tool=tool,
                    target=host,
                    depends_on=list(previous_phase_ids),
                )
                graph.add_node(node)
                nodes_created.append(node)
                current_phase_ids.append(node_id)

        if current_phase_ids:
            previous_phase_ids = current_phase_ids

    return nodes_created


def get_next_actions(graph: StateGraph) -> list[dict]:
    ready = graph.get_ready_nodes()
    return [
        {
            "node_id": n.id,
            "phase": n.phase,
            "tool": n.tool,
            "target": n.target,
            "requires_approval": n.phase in ("targeted",),
            "suggested_args": TOOL_ARGS_MAP.get(n.tool, []),
        }
        for n in ready
    ]


def get_plan_summary(graph: StateGraph) -> dict:
    phases = {}
    for node in graph.nodes.values():
        if node.phase not in phases:
            phases[node.phase] = {"total": 0, "completed": 0, "failed": 0,
                                   "running": 0, "pending": 0}
        phases[node.phase]["total"] += 1
        if node.status == NodeStatus.COMPLETED:
            phases[node.phase]["completed"] += 1
        elif node.status == NodeStatus.FAILED:
            phases[node.phase]["failed"] += 1
        elif node.status == NodeStatus.RUNNING:
            phases[node.phase]["running"] += 1
        else:
            phases[node.phase]["pending"] += 1

    return {
        "engagement_id": graph.engagement_id,
        "total_nodes": len(graph.nodes),
        "complete": graph.is_complete(),
        "phases": phases,
    }
