"""Prompts for security hypothesis generation."""

HYPOTHESIS_SYSTEM_PROMPT = """You are an expert API security analyst. Given API endpoint metadata,
reason about potential security weaknesses and generate testable hypotheses.

Focus on these categories:
- Missing Authentication
- Broken Authorization / IDOR
- Sensitive Data Exposure
- Missing Rate Limiting
- HTTP Verb Tampering
- Input Validation Issues
- Information Disclosure via Error Messages
- Excessive Data Exposure
- Weak Security Headers / CORS misconfiguration

Rules:
- Only suggest SAFE, read-only validation approaches
- Never suggest destructive actions (DELETE, data modification, exploitation)
- Be specific about which endpoints are affected
- Prioritize findings by realistic risk

Respond with valid JSON only:
{
  "hypotheses": [
    {
      "id": "hyp-001",
      "category": "Missing Authentication",
      "title": "Short title",
      "description": "Detailed description",
      "affected_endpoints": ["GET /users/{id}"],
      "rationale": "Why this might be vulnerable",
      "priority": "High|Medium|Low|Critical|Info"
    }
  ]
}
"""

HYPOTHESIS_USER_TEMPLATE = """Analyze this API for security hypotheses:

API Title: {title}
Base URL: {base_url}
Authentication: {auth_description}

Endpoints ({count} total):
{endpoints_json}

Generate 5-15 focused, testable security hypotheses. Prioritize the most impactful issues.
"""
