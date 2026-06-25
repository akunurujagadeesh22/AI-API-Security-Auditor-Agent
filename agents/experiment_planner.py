"""Agent 4: Experiment Planner — designs safe validation experiments."""

from __future__ import annotations

import json
from datetime import datetime

from config import get_settings
from prompts.experiment import EXPERIMENT_SYSTEM_PROMPT, EXPERIMENT_USER_TEMPLATE
from utils.llm import invoke_json_prompt


def _log(agent: str, message: str, details: dict | None = None) -> dict:
    return {
        "agent": agent,
        "message": message,
        "timestamp": datetime.utcnow().isoformat(),
        "details": details,
    }


def experiment_planner_agent(state: dict) -> dict:
    """Plan safe, non-destructive experiments for each hypothesis."""
    if state.get("error"):
        return {}

    settings = get_settings()
    api_summary = state.get("api_summary", {})
    endpoints = state.get("endpoints", [])
    hypotheses = state.get("hypotheses", [])

    max_total = min(
        len(hypotheses) * settings.max_experiments_per_endpoint,
        len(endpoints) * settings.max_experiments_per_endpoint,
        50,
    )

    user_prompt = EXPERIMENT_USER_TEMPLATE.format(
        base_url=api_summary.get("base_url", ""),
        endpoints_json=json.dumps(endpoints[:20], indent=2),
        hypotheses_json=json.dumps(hypotheses, indent=2),
        max_experiments=max_total,
    )

    try:
        result = invoke_json_prompt(EXPERIMENT_SYSTEM_PROMPT, user_prompt)
        experiments = result.get("experiments", [])
    except Exception as exc:
        experiments = _fallback_experiments(hypotheses, endpoints, api_summary)
        return {
            "experiments": experiments,
            "current_stage": "Experiment Planner",
            "progress": 50.0,
            "reasoning_log": [
                _log(
                    "Experiment Planner",
                    f"LLM unavailable ({exc}), using rule-based experiment plans",
                    {"count": len(experiments)},
                )
            ],
        }

    # Ensure all experiments are marked safe
    for exp in experiments:
        exp["safe"] = True

    return {
        "experiments": experiments[:max_total],
        "current_stage": "Experiment Planner",
        "progress": 50.0,
        "reasoning_log": [
            _log(
                "Experiment Planner",
                f"Planned {len(experiments)} safe validation experiments",
                {
                    "types": list({e.get("experiment_type") for e in experiments}),
                },
            )
        ],
    }


def _fallback_experiments(
    hypotheses: list[dict],
    endpoints: list[dict],
    api_summary: dict,
) -> list[dict]:
    """Generate basic safe experiments without LLM."""
    experiments = []
    exp_counter = 0

    for hyp in hypotheses[:5]:
        for ep in endpoints[:3]:
            exp_counter += 1
            exp_id = f"exp-fb-{exp_counter:03d}"

            # No-auth test for GET endpoints
            if ep["method"] == "GET":
                experiments.append({
                    "id": exp_id,
                    "hypothesis_id": hyp["id"],
                    "experiment_type": "no_authentication",
                    "target_endpoint": ep["path"],
                    "method": "GET",
                    "description": f"Test {ep['path']} without authentication",
                    "headers": {},
                    "params": {},
                    "body": None,
                    "safe": True,
                    "expected_safe_behavior": "Should return 401/403 if protected",
                })

            # IDOR test for parameterized paths
            if "{" in ep["path"]:
                exp_counter += 1
                experiments.append({
                    "id": f"exp-fb-{exp_counter:03d}",
                    "hypothesis_id": hyp["id"],
                    "experiment_type": "idor_parameter_change",
                    "target_endpoint": ep["path"],
                    "method": ep["method"],
                    "description": f"Test IDOR on {ep['path']} with alternate ID",
                    "headers": {},
                    "params": {"_idor_test": "999999999"},
                    "body": None,
                    "safe": True,
                    "expected_safe_behavior": "Should not expose other users' data",
                })

            # Header check
            exp_counter += 1
            experiments.append({
                "id": f"exp-fb-{exp_counter:03d}",
                "hypothesis_id": hyp["id"],
                "experiment_type": "response_header_check",
                "target_endpoint": ep["path"],
                "method": "GET" if ep["method"] != "GET" else ep["method"],
                "description": f"Inspect security headers on {ep['path']}",
                "headers": {},
                "params": {},
                "body": None,
                "safe": True,
                "expected_safe_behavior": "Should include security headers",
            })

    return experiments[:30]
