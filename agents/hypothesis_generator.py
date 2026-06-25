"""Agent 3: Security Hypothesis Generator — LLM reasons about weaknesses."""

from __future__ import annotations

import json
from datetime import datetime

from prompts.hypothesis import HYPOTHESIS_SYSTEM_PROMPT, HYPOTHESIS_USER_TEMPLATE
from utils.llm import invoke_json_prompt


def _log(agent: str, message: str, details: dict | None = None) -> dict:
    return {
        "agent": agent,
        "message": message,
        "timestamp": datetime.utcnow().isoformat(),
        "details": details,
    }


def security_hypothesis_generator(state: dict) -> dict:
    """Use LLM to generate security hypotheses from endpoint metadata."""
    if state.get("error"):
        return {}

    api_summary = state.get("api_summary", {})
    endpoints = state.get("endpoints", [])

    # Compact endpoint representation for the prompt
    compact_endpoints = []
    for ep in endpoints[:30]:
        compact_endpoints.append({
            "path": ep["path"],
            "method": ep["method"],
            "summary": ep.get("summary"),
            "parameters": [p["name"] for p in ep.get("parameters", [])],
            "has_auth": bool(ep.get("security_requirements")),
            "tags": ep.get("tags", []),
        })

    user_prompt = HYPOTHESIS_USER_TEMPLATE.format(
        title=api_summary.get("title", "Unknown"),
        base_url=api_summary.get("base_url", ""),
        auth_description=api_summary.get("authentication", {}).get("description", "None"),
        count=len(endpoints),
        endpoints_json=json.dumps(compact_endpoints, indent=2),
    )

    try:
        result = invoke_json_prompt(HYPOTHESIS_SYSTEM_PROMPT, user_prompt)
        hypotheses = result.get("hypotheses", [])
    except Exception as exc:
        # Fallback hypotheses when LLM is unavailable
        hypotheses = _fallback_hypotheses(endpoints)
        return {
            "hypotheses": hypotheses,
            "current_stage": "Hypothesis Generator",
            "progress": 40.0,
            "reasoning_log": [
                _log(
                    "Hypothesis Generator",
                    f"LLM unavailable ({exc}), using rule-based fallback hypotheses",
                    {"count": len(hypotheses)},
                )
            ],
        }

    return {
        "hypotheses": hypotheses,
        "current_stage": "Hypothesis Generator",
        "progress": 40.0,
        "reasoning_log": [
            _log(
                "Hypothesis Generator",
                f"Generated {len(hypotheses)} security hypotheses",
                {
                    "categories": list({h.get("category") for h in hypotheses}),
                    "priorities": list({h.get("priority") for h in hypotheses}),
                },
            )
        ],
    }


def _fallback_hypotheses(endpoints: list[dict]) -> list[dict]:
    """Rule-based hypotheses when LLM is not configured."""
    hypotheses = []
    unauth_endpoints = [
        ep for ep in endpoints
        if not ep.get("security_requirements")
    ]
    if unauth_endpoints:
        hypotheses.append({
            "id": "hyp-fb-001",
            "category": "Missing Authentication",
            "title": "Endpoints without documented authentication",
            "description": f"{len(unauth_endpoints)} endpoints have no security requirements in the spec",
            "affected_endpoints": [
                f"{ep['method']} {ep['path']}" for ep in unauth_endpoints[:10]
            ],
            "rationale": "OpenAPI spec shows no security scheme for these endpoints",
            "priority": "High",
        })

    idor_candidates = [
        ep for ep in endpoints
        if any("{" in ep["path"] for _ in [1])
    ]
    if idor_candidates:
        hypotheses.append({
            "id": "hyp-fb-002",
            "category": "Broken Authorization",
            "title": "Potential IDOR on parameterized paths",
            "description": "Endpoints with path parameters may allow unauthorized resource access",
            "affected_endpoints": [
                f"{ep['method']} {ep['path']}" for ep in idor_candidates[:10]
            ],
            "rationale": "Path parameters like {id} are common IDOR vectors",
            "priority": "Medium",
        })

    hypotheses.append({
        "id": "hyp-fb-003",
        "category": "Information Disclosure",
        "title": "Verbose error messages",
        "description": "API may leak internal details through error responses",
        "affected_endpoints": [f"{ep['method']} {ep['path']}" for ep in endpoints[:5]],
        "rationale": "Invalid input testing often reveals stack traces or SQL errors",
        "priority": "Medium",
    })

    return hypotheses
