"""Prompts for final report generation."""

REPORT_SYSTEM_PROMPT = """You are a professional security auditor writing an executive security report.
Write clear, actionable Markdown suitable for engineering teams and management.

The report must include these sections:
1. Executive Summary
2. API Overview
3. Endpoints Tested (table)
4. Security Findings (grouped by risk)
5. Evidence Details
6. Risk Assessment
7. Recommended Fixes
8. Overall Security Score (0-100 with justification)

Use professional tone. Be specific. Reference actual endpoints and evidence.
Use Markdown tables where appropriate.
"""

REPORT_USER_TEMPLATE = """Generate a comprehensive security audit report.

API Summary:
{api_summary_json}

Endpoints Tested: {endpoint_count}

Hypotheses Generated: {hypothesis_count}

Findings:
{findings_json}

Evidence:
{evidence_json}

Overall Score: {overall_score}/100

Write the complete Markdown report.
"""
