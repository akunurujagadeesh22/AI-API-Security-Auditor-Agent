"""LangGraph workflow state definition."""

from __future__ import annotations

from typing import Annotated, Any, Optional
from typing_extensions import TypedDict

from langgraph.graph.message import add_messages


def merge_lists(existing: list, new: list) -> list:
    """Reducer that appends list items for LangGraph state updates."""
    return existing + new


class AuditState(TypedDict, total=False):
    """Shared state passed between LangGraph agent nodes."""

    # Input
    input_url: str
    input_type: str
    spec_content: Optional[str]
    api_key: Optional[str]
    bearer_token: Optional[str]
    max_endpoints: int

    # Documentation
    raw_spec: dict[str, Any]
    api_summary: dict[str, Any]

    # Discovery
    endpoints: list[dict[str, Any]]

    # Analysis pipeline
    hypotheses: list[dict[str, Any]]
    experiments: list[dict[str, Any]]
    evidence: list[dict[str, Any]]
    findings: list[dict[str, Any]]

    # Output
    report_markdown: str
    overall_score: float
    scan_id: str

    # Observability
    reasoning_log: Annotated[list[dict[str, Any]], merge_lists]
    current_stage: str
    progress: float
    error: Optional[str]

    # LangChain message history (optional)
    messages: Annotated[list, add_messages]
