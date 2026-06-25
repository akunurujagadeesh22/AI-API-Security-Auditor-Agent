"""Agent 7: Report Generator — produces professional Markdown security report."""

from __future__ import annotations

import json
from datetime import datetime

from models.schemas import (
    APISummary,
    EndpointInfo,
    SecurityFinding,
    SecurityHypothesis,
    SecurityReport,
)
from prompts.report import REPORT_SYSTEM_PROMPT, REPORT_USER_TEMPLATE
from utils.llm import invoke_text_prompt
from utils.report_export import save_markdown_report


def _log(agent: str, message: str, details: dict | None = None) -> dict:
    return {
        "agent": agent,
        "message": message,
        "timestamp": datetime.utcnow().isoformat(),
        "details": details,
    }


def report_generator_agent(state: dict) -> dict:
    """Generate final Markdown security report."""
    if state.get("error"):
        return {}

    api_summary_dict = state.get("api_summary", {})
    endpoints = state.get("endpoints", [])
    hypotheses = state.get("hypotheses", [])
    findings = state.get("findings", [])
    evidence = state.get("evidence", [])
    overall_score = state.get("overall_score", 75.0)
    scan_id = state.get("scan_id", "unknown")

    user_prompt = REPORT_USER_TEMPLATE.format(
        api_summary_json=json.dumps(api_summary_dict, indent=2),
        endpoint_count=len(endpoints),
        hypothesis_count=len(hypotheses),
        findings_json=json.dumps(findings, indent=2),
        evidence_json=json.dumps(evidence[:20], indent=2),
        overall_score=overall_score,
    )

    try:
        markdown = invoke_text_prompt(REPORT_SYSTEM_PROMPT, user_prompt, temperature=0.3)
    except Exception:
        markdown = _fallback_report(
            api_summary_dict, endpoints, hypotheses, findings, evidence, overall_score, scan_id
        )

    # Ensure score is in the report
    if "Security Score" not in markdown and "security score" not in markdown.lower():
        markdown += f"\n\n## Overall Security Score\n\n**{overall_score}/100**\n"

    report_path = save_markdown_report(markdown, scan_id)

    return {
        "report_markdown": markdown,
        "overall_score": overall_score,
        "current_stage": "Report Generator",
        "progress": 100.0,
        "reasoning_log": [
            _log(
                "Report Generator",
                f"Security report generated (score: {overall_score}/100)",
                {"report_path": str(report_path), "findings": len(findings)},
            )
        ],
    }


def build_security_report(state: dict) -> SecurityReport:
    """Build structured SecurityReport from final workflow state."""
    api_summary = APISummary(**state.get("api_summary", {}))
    endpoints = [EndpointInfo(**ep) for ep in state.get("endpoints", [])]
    hypotheses = [SecurityHypothesis(**h) for h in state.get("hypotheses", [])]
    findings = [SecurityFinding(**f) for f in state.get("findings", [])]

    return SecurityReport(
        scan_id=state.get("scan_id", "unknown"),
        api_summary=api_summary,
        endpoints_tested=endpoints,
        hypotheses=hypotheses,
        findings=findings,
        overall_score=state.get("overall_score", 0.0),
        executive_summary=_extract_executive_summary(state.get("report_markdown", "")),
        markdown_content=state.get("report_markdown", ""),
    )


def _extract_executive_summary(markdown: str) -> str:
    """Pull executive summary section from markdown."""
    lines = markdown.split("\n")
    in_summary = False
    summary_lines = []
    for line in lines:
        if "executive summary" in line.lower():
            in_summary = True
            continue
        if in_summary:
            if line.startswith("#") and summary_lines:
                break
            summary_lines.append(line)
    return "\n".join(summary_lines).strip() or "Security audit completed."


def _fallback_report(
    api_summary: dict,
    endpoints: list,
    hypotheses: list,
    findings: list,
    evidence: list,
    score: float,
    scan_id: str,
) -> str:
    """Generate report without LLM."""
    title = api_summary.get("title", "API")
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        f"# Security Audit Report: {title}",
        f"\n**Scan ID:** {scan_id}  \n**Date:** {now}  \n**Overall Score:** {score}/100\n",
        "## Executive Summary",
        f"This automated security audit analyzed **{len(endpoints)}** endpoints and identified "
        f"**{len(findings)}** security findings. The overall security score is **{score}/100**.\n",
        "## API Overview",
        f"- **Title:** {title}",
        f"- **Version:** {api_summary.get('version', 'unknown')}",
        f"- **Base URL:** {api_summary.get('base_url', 'N/A')}",
        f"- **Authentication:** {api_summary.get('authentication', {}).get('description', 'N/A')}\n",
        "## Endpoints Tested",
        "| Method | Path | Summary |",
        "|--------|------|---------|",
    ]

    for ep in endpoints[:30]:
        lines.append(
            f"| {ep.get('method', '')} | `{ep.get('path', '')}` | {ep.get('summary') or '-'} |"
        )

    lines.extend(["\n## Security Findings\n"])
    for finding in findings:
        lines.extend([
            f"### {finding.get('title', 'Finding')} — {finding.get('risk_level', 'Info')}",
            f"- **Status:** {finding.get('status', 'Unknown')}",
            f"- **Category:** {finding.get('category', 'General')}",
            f"- **Description:** {finding.get('description', '')}",
            f"- **Evidence:** {finding.get('evidence_summary', '')}",
            "**Recommendations:**",
        ])
        for rec in finding.get("recommendations", []):
            lines.append(f"- {rec}")
        lines.append("")

    lines.extend([
        "## Evidence Summary",
        f"Total experiments executed: {len(evidence)}\n",
        "## Recommended Fixes",
    ])
    all_recs = set()
    for f in findings:
        all_recs.update(f.get("recommendations", []))
    for rec in all_recs:
        lines.append(f"- {rec}")

    lines.append(f"\n## Overall Security Score\n\n**{score}/100**\n")
    lines.append(
        "\n---\n*Report generated by AI API Security Auditor Agent. "
        "Findings require manual verification before remediation.*"
    )
    return "\n".join(lines)
