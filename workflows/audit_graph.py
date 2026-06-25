"""LangGraph workflow orchestrating the full security audit pipeline."""

from __future__ import annotations

import uuid
from typing import Callable, Optional

from langgraph.graph import END, StateGraph

from agents.doc_reader import documentation_reader_agent
from agents.endpoint_discovery import endpoint_discovery_agent
from agents.evidence_analyzer import evidence_analyzer_agent
from agents.experiment_planner import experiment_planner_agent
from agents.hypothesis_generator import security_hypothesis_generator
from agents.report_generator import build_security_report, report_generator_agent
from agents.validation_agent import validation_agent
from models.schemas import AuditRequest, SecurityReport
from workflows.state import AuditState


def _should_continue(state: AuditState) -> str:
    """Route to END if an error occurred."""
    if state.get("error"):
        return "end"
    return "continue"


def build_audit_graph() -> StateGraph:
    """Construct the LangGraph state machine for security auditing."""
    graph = StateGraph(AuditState)

    # Register agent nodes
    graph.add_node("doc_reader", documentation_reader_agent)
    graph.add_node("endpoint_discovery", endpoint_discovery_agent)
    graph.add_node("hypothesis_generator", security_hypothesis_generator)
    graph.add_node("experiment_planner", experiment_planner_agent)
    graph.add_node("validation", validation_agent)
    graph.add_node("evidence_analyzer", evidence_analyzer_agent)
    graph.add_node("report_generator", report_generator_agent)

    # Linear pipeline with error short-circuit
    graph.set_entry_point("doc_reader")

    graph.add_conditional_edges(
        "doc_reader",
        _should_continue,
        {"continue": "endpoint_discovery", "end": END},
    )
    graph.add_conditional_edges(
        "endpoint_discovery",
        _should_continue,
        {"continue": "hypothesis_generator", "end": END},
    )
    graph.add_conditional_edges(
        "hypothesis_generator",
        _should_continue,
        {"continue": "experiment_planner", "end": END},
    )
    graph.add_conditional_edges(
        "experiment_planner",
        _should_continue,
        {"continue": "validation", "end": END},
    )
    graph.add_conditional_edges(
        "validation",
        _should_continue,
        {"continue": "evidence_analyzer", "end": END},
    )
    graph.add_conditional_edges(
        "evidence_analyzer",
        _should_continue,
        {"continue": "report_generator", "end": END},
    )
    graph.add_edge("report_generator", END)

    return graph


def run_audit(
    request: AuditRequest,
    on_progress: Optional[Callable[[dict], None]] = None,
) -> tuple[SecurityReport | None, dict]:
    """
    Execute the full security audit workflow.

    Returns (SecurityReport, final_state). Report is None on error.
  """
    graph = build_audit_graph()
    app = graph.compile()

    initial_state: AuditState = {
        "input_url": request.url,
        "input_type": request.input_type.value,
        "spec_content": request.spec_content,
        "api_key": request.api_key,
        "bearer_token": request.bearer_token,
        "max_endpoints": request.max_endpoints,
        "scan_id": str(uuid.uuid4()),
        "reasoning_log": [],
        "progress": 0.0,
        "current_stage": "Starting",
    }

    final_state: dict = dict(initial_state)

    # Stream graph execution for progress callbacks
    for event in app.stream(initial_state):
        for node_name, node_output in event.items():
            if isinstance(node_output, dict):
                final_state.update(node_output)
                if on_progress:
                    on_progress({
                        "stage": final_state.get("current_stage", node_name),
                        "progress": final_state.get("progress", 0),
                        "node": node_name,
                        "reasoning_log": final_state.get("reasoning_log", []),
                    })

    if final_state.get("error"):
        return None, final_state

    report = build_security_report(final_state)

    return report, final_state
