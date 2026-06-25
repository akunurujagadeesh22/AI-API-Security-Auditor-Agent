"""Agent 1: Documentation Reader — fetches and parses OpenAPI/Swagger specs."""

from __future__ import annotations

import uuid
from datetime import datetime

from utils.openapi_parser import (
    fetch_spec_content,
    parse_spec_content,
    resolve_spec_url,
)


def _log(agent: str, message: str, details: dict | None = None) -> dict:
    return {
        "agent": agent,
        "message": message,
        "timestamp": datetime.utcnow().isoformat(),
        "details": details,
    }


def documentation_reader_agent(state: dict) -> dict:
    """
    Fetch OpenAPI/Swagger documentation from the provided URL.
    Supports direct spec URLs or base URL discovery.
    """
    input_url = state["input_url"]
    input_type = state.get("input_type", "openapi_url")
    uploaded_content = state.get("spec_content")
    source_note: str | None = None

    if input_type == "spec_content" and uploaded_content:
        spec_url = input_url or "uploaded://openapi-spec"
        content = uploaded_content
        source_note = "Loaded from uploaded OpenAPI specification"
    else:
        spec_url, error = resolve_spec_url(input_url, input_type)
        if error or not spec_url:
            return {
                "error": error or "Failed to resolve OpenAPI URL",
                "current_stage": "Documentation Reader",
                "progress": 5.0,
                "reasoning_log": [
                    _log("Documentation Reader", f"Failed to resolve spec: {error}")
                ],
            }

        content, fetch_error, source_note = fetch_spec_content(spec_url)
        if fetch_error or not content:
            return {
                "error": fetch_error or "Empty documentation response",
                "current_stage": "Documentation Reader",
                "progress": 5.0,
                "reasoning_log": [
                    _log("Documentation Reader", f"Fetch failed: {fetch_error}")
                ],
            }

    try:
        spec = parse_spec_content(content)
    except Exception as exc:
        return {
            "error": f"Failed to parse API documentation: {exc}",
            "current_stage": "Documentation Reader",
            "progress": 5.0,
            "reasoning_log": [
                _log("Documentation Reader", f"Parse error: {exc}")
            ],
        }

    scan_id = state.get("scan_id") or str(uuid.uuid4())
    title = spec.get("info", {}).get("title", "Unknown API")

    log_message = f"Successfully loaded API documentation: {title}"
    if source_note:
        log_message = f"{log_message} ({source_note})"

    return {
        "raw_spec": spec,
        "scan_id": scan_id,
        "current_stage": "Documentation Reader",
        "progress": 15.0,
        "reasoning_log": [
            _log(
                "Documentation Reader",
                log_message,
                {
                    "spec_url": spec_url,
                    "openapi_version": spec.get("openapi", spec.get("swagger")),
                    "source_note": source_note,
                },
            )
        ],
    }
