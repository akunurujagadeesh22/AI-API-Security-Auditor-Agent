"""Agent 5: Validation Agent — executes safe HTTP experiments."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any

from utils.http_client import SafeHTTPClient
from utils.openapi_parser import build_full_url, substitute_path_params
from utils.safety import sanitize_path_parameter


def _log(agent: str, message: str, details: dict | None = None) -> dict:
    return {
        "agent": agent,
        "message": message,
        "timestamp": datetime.utcnow().isoformat(),
        "details": details,
    }


def _resolve_path_params(path: str, parameters: list[dict]) -> tuple[str, dict[str, str]]:
    """Fill path parameters with safe test values."""
    path_params: dict[str, str] = {}
    resolved = path

    for param in parameters:
        if param.get("location") == "path":
            safe_val = sanitize_path_parameter(param.get("name", "id"))
            if param.get("param_type") == "integer" or "id" in param["name"].lower():
                safe_val = "999999999"
            path_params[param["name"]] = safe_val

    # Also handle template placeholders not in parameters list
    placeholders = re.findall(r"\{(\w+)\}", path)
    for ph in placeholders:
        if ph not in path_params:
            path_params[ph] = sanitize_path_parameter(ph)

    resolved = substitute_path_params(path, path_params)
    return resolved, path_params


def _build_request_for_experiment(
    experiment: dict,
    base_url: str,
    endpoints: list[dict],
    bearer_token: str | None,
) -> dict[str, Any]:
    """Translate experiment plan into concrete HTTP request parameters."""
    target_path = experiment.get("target_endpoint", "/")
    method = experiment.get("method", "GET").upper()
    exp_type = experiment.get("experiment_type", "")

    # Find matching endpoint for parameter info
    ep_meta = next(
        (ep for ep in endpoints if ep["path"] == target_path and ep["method"] == method),
        next((ep for ep in endpoints if ep["path"] == target_path), {}),
    )
    parameters = ep_meta.get("parameters", [])

    resolved_path, path_params = _resolve_path_params(target_path, parameters)
    url = build_full_url(base_url, resolved_path)

    headers = dict(experiment.get("headers") or {})
    params = dict(experiment.get("params") or {})

    # Remove internal test markers from query params
    params.pop("_idor_test", None)

    # Build query params from endpoint metadata
    for param in parameters:
        if param.get("location") == "query" and param["name"] not in params:
            if exp_type == "invalid_parameters":
                params[param["name"]] = _invalid_value(param.get("param_type", "string"))
            else:
                params[param["name"]] = "test"

    body = experiment.get("body")
    raw_body = None
    json_body = None

    if exp_type == "no_authentication":
        headers.pop("Authorization", None)
    elif bearer_token and exp_type != "no_authentication":
        headers.setdefault("Authorization", f"Bearer {bearer_token}")

    if exp_type == "malformed_json":
        raw_body = "{invalid json"
        method = method if method in ("POST", "PUT", "PATCH") else "POST"
    elif exp_type == "cors_configuration":
        headers["Origin"] = "https://evil-example.com"
    elif exp_type == "verb_tampering":
        alt = experiment.get("alternate_method", "OPTIONS")
        method = alt.upper()

    if exp_type == "idor_parameter_change":
        for key in path_params:
            path_params[key] = sanitize_path_parameter(path_params[key])
        url = build_full_url(base_url, substitute_path_params(target_path, path_params))

    if body is not None and raw_body is None:
        json_body = body

    return {
        "method": method,
        "url": url,
        "headers": headers,
        "params": params,
        "json_body": json_body,
        "raw_body": raw_body,
        "experiment_type": exp_type,
    }


def _invalid_value(param_type: str) -> Any:
    """Generate safe invalid values for parameter fuzzing."""
    return {
        "integer": -1,
        "number": -99999.99,
        "boolean": "not-a-boolean",
        "array": "not-an-array",
    }.get(param_type, "")


def validation_agent(state: dict) -> dict:
    """Execute all planned experiments and collect HTTP evidence."""
    if state.get("error"):
        return {}

    experiments = state.get("experiments", [])
    api_summary = state.get("api_summary", {})
    endpoints = state.get("endpoints", [])
    base_url = api_summary.get("base_url", state.get("input_url", ""))
    bearer_token = state.get("bearer_token")

    client = SafeHTTPClient()
    evidence: list[dict] = []
    completed = 0
    blocked = 0

    for experiment in experiments:
        req = _build_request_for_experiment(
            experiment, base_url, endpoints, bearer_token
        )

        if experiment.get("experiment_type") == "rate_limit_probe":
            # Small burst of 3 identical safe requests
            for i in range(3):
                result = client.execute(
                    req["method"],
                    req["url"],
                    headers=req["headers"],
                    params=req["params"],
                    json_body=req["json_body"],
                    raw_body=req["raw_body"],
                    experiment_type=req["experiment_type"],
                )
                evidence.append(_wrap_evidence(experiment, req, result, burst_index=i))
        else:
            result = client.execute(
                req["method"],
                req["url"],
                headers=req["headers"],
                params=req["params"],
                json_body=req["json_body"],
                raw_body=req["raw_body"],
                experiment_type=req["experiment_type"],
            )
            evidence.append(_wrap_evidence(experiment, req, result))

        if (result.get("error_message") or "").startswith("Blocked"):
            blocked += 1
        completed += 1

    return {
        "evidence": evidence,
        "current_stage": "Validation Agent",
        "progress": 75.0,
        "reasoning_log": [
            _log(
                "Validation Agent",
                f"Executed {completed} experiments ({blocked} blocked by safety guard)",
                {
                    "status_codes": _status_summary(evidence),
                    "sample": evidence[0] if evidence else None,
                },
            )
        ],
    }


def _wrap_evidence(experiment: dict, req: dict, result: dict, burst_index: int = 0) -> dict:
    exp_id = experiment.get("id", "unknown")
    if burst_index:
        exp_id = f"{exp_id}-burst-{burst_index}"

    return {
        "experiment_id": exp_id,
        "hypothesis_id": experiment.get("hypothesis_id", ""),
        "target_url": req["url"],
        "method": req["method"],
        "experiment_type": experiment.get("experiment_type", ""),
        "status_code": result["status_code"],
        "response_headers": result["response_headers"],
        "response_body_preview": result["response_body_preview"],
        "response_time_ms": result["response_time_ms"],
        "error_message": result.get("error_message"),
        "success": result["success"],
        "timestamp": datetime.utcnow().isoformat(),
    }


def _status_summary(evidence: list[dict]) -> dict[str, int]:
    summary: dict[str, int] = {}
    for ev in evidence:
        code = str(ev.get("status_code", 0))
        summary[code] = summary.get(code, 0) + 1
    return summary
