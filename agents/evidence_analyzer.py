"""Agent 6: Evidence Analyzer — LLM evaluates test results."""

from __future__ import annotations

import json
from datetime import datetime

from models.schemas import FindingStatus, RiskLevel
from prompts.evidence import EVIDENCE_SYSTEM_PROMPT, EVIDENCE_USER_TEMPLATE
from utils.llm import invoke_json_prompt


def _log(agent: str, message: str, details: dict | None = None) -> dict:
    return {
        "agent": agent,
        "message": message,
        "timestamp": datetime.utcnow().isoformat(),
        "details": details,
    }


def evidence_analyzer_agent(state: dict) -> dict:
    """Analyze collected evidence and produce security findings."""
    if state.get("error"):
        return {}

    hypotheses = state.get("hypotheses", [])
    evidence = state.get("evidence", [])

    # Compact evidence for LLM (truncate large headers)
    compact_evidence = []
    for ev in evidence:
        compact_evidence.append({
            "experiment_id": ev["experiment_id"],
            "hypothesis_id": ev["hypothesis_id"],
            "method": ev["method"],
            "target_url": ev["target_url"],
            "experiment_type": ev.get("experiment_type"),
            "status_code": ev["status_code"],
            "response_time_ms": ev["response_time_ms"],
            "error_message": ev.get("error_message"),
            "body_preview": ev.get("response_body_preview", "")[:500],
            "security_headers": _extract_security_headers(ev.get("response_headers", {})),
        })

    user_prompt = EVIDENCE_USER_TEMPLATE.format(
        hypotheses_json=json.dumps(hypotheses, indent=2),
        evidence_json=json.dumps(compact_evidence, indent=2),
    )

    try:
        result = invoke_json_prompt(EVIDENCE_SYSTEM_PROMPT, user_prompt)
        findings = result.get("findings", [])
    except Exception as exc:
        findings = _fallback_analysis(hypotheses, evidence)
        return {
            "findings": findings,
            "overall_score": _calculate_score(findings),
            "current_stage": "Evidence Analyzer",
            "progress": 90.0,
            "reasoning_log": [
                _log(
                    "Evidence Analyzer",
                    f"LLM unavailable ({exc}), using rule-based evidence analysis",
                    {"findings_count": len(findings)},
                )
            ],
        }

    overall_score = _calculate_score(findings)
    confirmed = sum(1 for f in findings if f.get("status") == "Confirmed")
    likely = sum(1 for f in findings if f.get("status") == "Likely")

    return {
        "findings": findings,
        "overall_score": overall_score,
        "current_stage": "Evidence Analyzer",
        "progress": 90.0,
        "reasoning_log": [
            _log(
                "Evidence Analyzer",
                f"Analyzed evidence: {confirmed} confirmed, {likely} likely findings",
                {
                    "overall_score": overall_score,
                    "risk_breakdown": _risk_breakdown(findings),
                },
            )
        ],
    }


def _extract_security_headers(headers: dict) -> dict:
    """Pull security-relevant headers from response."""
    keys = [
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "server",
        "x-powered-by",
    ]
    return {k: headers[k] for k in keys if k in headers}


def _fallback_analysis(hypotheses: list[dict], evidence: list[dict]) -> list[dict]:
    """Rule-based evidence analysis when LLM is unavailable."""
    findings = []

    for hyp in hypotheses:
        related = [e for e in evidence if e.get("hypothesis_id") == hyp["id"]]
        if not related:
            continue

        category = hyp.get("category", "General")
        status = FindingStatus.NOT_CONFIRMED
        risk = RiskLevel.INFO
        description = hyp.get("description", "")
        recommendations = []
        evidence_summary = ""

        # No-auth check: 200 on protected endpoint
        no_auth = [e for e in related if e.get("experiment_type") == "no_authentication"]
        if no_auth and any(e["status_code"] == 200 for e in no_auth):
            status = FindingStatus.CONFIRMED
            risk = RiskLevel.HIGH
            description = "Endpoint returned 200 OK without authentication"
            recommendations = [
                "Enforce authentication on all sensitive endpoints",
                "Return 401 Unauthorized for unauthenticated requests",
            ]
            evidence_summary = f"Status codes: {[e['status_code'] for e in no_auth]}"

        # IDOR check
        idor = [e for e in related if e.get("experiment_type") == "idor_parameter_change"]
        if idor and any(e["status_code"] == 200 for e in idor):
            if status != FindingStatus.CONFIRMED:
                status = FindingStatus.LIKELY
                risk = RiskLevel.MEDIUM
            description = "Alternate resource ID returned successful response"
            recommendations.append("Implement proper object-level authorization checks")
            evidence_summary += f" IDOR tests: {[e['status_code'] for e in idor]}"

        # Header check
        header_tests = [e for e in related if e.get("experiment_type") == "response_header_check"]
        for ht in header_tests:
            headers = ht.get("response_headers", {})
            if "server" in headers or "x-powered-by" in headers:
                status = FindingStatus.LIKELY if status == FindingStatus.NOT_CONFIRMED else status
                risk = RiskLevel.LOW if risk == RiskLevel.INFO else risk
                recommendations.append("Remove or obfuscate Server/X-Powered-By headers")
            if "access-control-allow-origin" in headers:
                origin = headers["access-control-allow-origin"]
                if origin == "*":
                    status = FindingStatus.LIKELY
                    risk = RiskLevel.MEDIUM
                    recommendations.append("Restrict CORS to specific trusted origins")

        findings.append({
            "id": f"find-{hyp['id']}",
            "hypothesis_id": hyp["id"],
            "title": hyp.get("title", "Security finding"),
            "category": category,
            "status": status.value,
            "risk_level": risk.value,
            "description": description,
            "evidence_summary": evidence_summary or f"Tested {len(related)} experiments",
            "affected_endpoints": hyp.get("affected_endpoints", []),
            "recommendations": list(set(recommendations)) or ["Review endpoint security controls"],
            "experiment_ids": [e["experiment_id"] for e in related],
        })

    return findings


def _calculate_score(findings: list[dict]) -> float:
    """Calculate overall security score (0-100, higher is better)."""
    if not findings:
        return 85.0

    deductions = {
        "Critical": 25,
        "High": 15,
        "Medium": 8,
        "Low": 3,
        "Info": 1,
    }
    status_multiplier = {
        "Confirmed": 1.0,
        "Likely": 0.6,
        "Not Confirmed": 0.1,
    }

    total_deduction = 0.0
    for finding in findings:
        risk = finding.get("risk_level", "Info")
        status = finding.get("status", "Not Confirmed")
        total_deduction += deductions.get(risk, 1) * status_multiplier.get(status, 0.1)

    return max(0.0, min(100.0, round(100.0 - total_deduction, 1)))


def _risk_breakdown(findings: list[dict]) -> dict[str, int]:
    breakdown: dict[str, int] = {}
    for f in findings:
        risk = f.get("risk_level", "Info")
        breakdown[risk] = breakdown.get(risk, 0) + 1
    return breakdown
