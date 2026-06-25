"""Agent 2: Endpoint Discovery — extracts structured endpoint metadata."""

from __future__ import annotations

import json
from datetime import datetime

from utils.openapi_parser import build_api_summary, extract_endpoints


def _log(agent: str, message: str, details: dict | None = None) -> dict:
    return {
        "agent": agent,
        "message": message,
        "timestamp": datetime.utcnow().isoformat(),
        "details": details,
    }


def endpoint_discovery_agent(state: dict) -> dict:
    """Extract endpoints, parameters, auth requirements, and schemas from the spec."""
    if state.get("error"):
        return {}

    raw_spec = state.get("raw_spec", {})
    max_endpoints = state.get("max_endpoints", 50)
    input_url = state["input_url"]

    endpoints = extract_endpoints(raw_spec, max_endpoints=max_endpoints)
    api_summary = build_api_summary(raw_spec, input_url, endpoints)

    endpoint_dicts = [ep.model_dump() for ep in endpoints]
    auth_schemes = list(api_summary.authentication.schemes.keys())

    methods_count: dict[str, int] = {}
    for ep in endpoints:
        methods_count[ep.method] = methods_count.get(ep.method, 0) + 1

    return {
        "endpoints": endpoint_dicts,
        "api_summary": api_summary.model_dump(),
        "current_stage": "Endpoint Discovery",
        "progress": 25.0,
        "reasoning_log": [
            _log(
                "Endpoint Discovery",
                f"Discovered {len(endpoints)} endpoints across {len(methods_count)} HTTP methods",
                {
                    "methods": methods_count,
                    "auth_schemes": auth_schemes,
                    "sample_endpoints": [f"{e['method']} {e['path']}" for e in endpoint_dicts[:5]],
                },
            )
        ],
    }
