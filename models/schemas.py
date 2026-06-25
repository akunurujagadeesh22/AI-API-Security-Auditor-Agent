"""Pydantic models and shared state schemas for the security audit workflow."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class InputType(str, Enum):
    """How the user provided API information."""

    BASE_URL = "base_url"
    OPENAPI_URL = "openapi_url"
    SPEC_CONTENT = "spec_content"


class RiskLevel(str, Enum):
    """Severity classification for security findings."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class FindingStatus(str, Enum):
    """Confidence level after evidence analysis."""

    CONFIRMED = "Confirmed"
    LIKELY = "Likely"
    NOT_CONFIRMED = "Not Confirmed"


class ExperimentType(str, Enum):
    """Categories of safe validation experiments."""

    NO_AUTH = "no_authentication"
    IDOR = "idor_parameter_change"
    VERB_TAMPERING = "verb_tampering"
    MALFORMED_JSON = "malformed_json"
    INVALID_PARAMS = "invalid_parameters"
    ERROR_INSPECTION = "error_message_inspection"
    HEADER_CHECK = "response_header_check"
    CORS_CHECK = "cors_configuration"
    RATE_LIMIT_PROBE = "rate_limit_probe"


class ParameterInfo(BaseModel):
    """OpenAPI parameter metadata."""

    name: str
    location: str = Field(description="query, path, header, or cookie")
    required: bool = False
    param_type: str = "string"
    description: Optional[str] = None


class EndpointInfo(BaseModel):
    """Discovered API endpoint with metadata."""

    path: str
    method: str
    summary: Optional[str] = None
    description: Optional[str] = None
    parameters: list[ParameterInfo] = Field(default_factory=list)
    request_body_schema: Optional[dict[str, Any]] = None
    response_schemas: dict[str, Any] = Field(default_factory=dict)
    security_requirements: list[dict[str, Any]] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)


class AuthenticationInfo(BaseModel):
    """API-level authentication configuration."""

    schemes: dict[str, Any] = Field(default_factory=dict)
    global_security: list[dict[str, Any]] = Field(default_factory=list)
    description: Optional[str] = None


class APISummary(BaseModel):
    """High-level API documentation summary."""

    title: str = "Unknown API"
    version: str = "unknown"
    base_url: str
    description: Optional[str] = None
    authentication: AuthenticationInfo = Field(default_factory=AuthenticationInfo)
    total_endpoints: int = 0


class SecurityHypothesis(BaseModel):
    """LLM-generated security hypothesis to validate."""

    id: str
    category: str
    title: str
    description: str
    affected_endpoints: list[str] = Field(default_factory=list)
    rationale: str
    priority: RiskLevel = RiskLevel.MEDIUM


class ExperimentPlan(BaseModel):
    """Safe experiment designed to test a hypothesis."""

    id: str
    hypothesis_id: str
    experiment_type: ExperimentType
    target_endpoint: str
    method: str
    description: str
    safe: bool = True
    headers: dict[str, str] = Field(default_factory=dict)
    params: dict[str, Any] = Field(default_factory=dict)
    body: Optional[Any] = None
    alternate_method: Optional[str] = None
    expected_safe_behavior: str = ""


class ExperimentResult(BaseModel):
    """Raw HTTP evidence from executing an experiment."""

    experiment_id: str
    hypothesis_id: str
    target_url: str
    method: str
    status_code: int
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body_preview: str = ""
    response_time_ms: float = 0.0
    error_message: Optional[str] = None
    success: bool = True
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class SecurityFinding(BaseModel):
    """Analyzed security finding with evidence."""

    id: str
    hypothesis_id: str
    title: str
    category: str
    status: FindingStatus
    risk_level: RiskLevel
    description: str
    evidence_summary: str
    affected_endpoints: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    experiment_ids: list[str] = Field(default_factory=list)


class SecurityReport(BaseModel):
    """Final structured security audit report."""

    scan_id: str
    api_summary: APISummary
    endpoints_tested: list[EndpointInfo]
    hypotheses: list[SecurityHypothesis]
    findings: list[SecurityFinding]
    overall_score: float = Field(ge=0, le=100)
    executive_summary: str
    markdown_content: str
    created_at: datetime = Field(default_factory=datetime.utcnow)


class ReasoningLogEntry(BaseModel):
    """Agent reasoning step for UI transparency."""

    agent: str
    message: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    details: Optional[dict[str, Any]] = None


class AuditRequest(BaseModel):
    """User input for starting a security audit."""

    url: str
    input_type: InputType = InputType.OPENAPI_URL
    spec_content: Optional[str] = Field(
        default=None,
        description="Raw OpenAPI/Swagger JSON or YAML when input_type is spec_content",
    )
    api_key: Optional[str] = Field(default=None, description="Optional auth for target API")
    bearer_token: Optional[str] = None
    max_endpoints: int = 50


class AuditProgress(BaseModel):
    """Real-time progress update during audit."""

    stage: str
    progress: float = Field(ge=0, le=100)
    message: str
    reasoning_log: list[ReasoningLogEntry] = Field(default_factory=list)
