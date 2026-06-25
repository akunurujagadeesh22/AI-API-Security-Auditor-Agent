"""Tests for the LangGraph audit workflow (integration, no LLM)."""

from unittest.mock import patch

import pytest

from agents.doc_reader import documentation_reader_agent
from agents.endpoint_discovery import endpoint_discovery_agent
from agents.evidence_analyzer import evidence_analyzer_agent
from agents.experiment_planner import experiment_planner_agent
from agents.hypothesis_generator import security_hypothesis_generator
from agents.report_generator import report_generator_agent
from agents.validation_agent import validation_agent
from tests.test_openapi_parser import SAMPLE_OPENAPI3
from utils.openapi_parser import parse_spec_content


@pytest.fixture
def base_state():
    spec = parse_spec_content(SAMPLE_OPENAPI3)
    return {
        "input_url": "https://api.test.com/openapi.json",
        "input_type": "openapi_url",
        "raw_spec": spec,
        "scan_id": "test-scan-001",
        "max_endpoints": 10,
        "reasoning_log": [],
    }


class TestAgentPipeline:
    def test_endpoint_discovery(self, base_state):
        result = endpoint_discovery_agent(base_state)
        assert len(result["endpoints"]) == 3
        assert result["api_summary"]["title"] == "Test API"
        assert result["progress"] == 25.0

    def test_hypothesis_generator_fallback(self, base_state):
        base_state.update(endpoint_discovery_agent(base_state))
        with patch("agents.hypothesis_generator.invoke_json_prompt", side_effect=Exception("no key")):
            result = security_hypothesis_generator(base_state)
        assert len(result["hypotheses"]) >= 1

    def test_experiment_planner_fallback(self, base_state):
        base_state.update(endpoint_discovery_agent(base_state))
        with patch("agents.hypothesis_generator.invoke_json_prompt", side_effect=Exception("no key")):
            base_state.update(security_hypothesis_generator(base_state))
        with patch("agents.experiment_planner.invoke_json_prompt", side_effect=Exception("no key")):
            result = experiment_planner_agent(base_state)
        assert len(result["experiments"]) >= 1
        assert all(e.get("safe", True) for e in result["experiments"])

    def test_evidence_analyzer_fallback(self, base_state):
        base_state.update(endpoint_discovery_agent(base_state))
        base_state["hypotheses"] = [{
            "id": "hyp-001",
            "category": "Missing Authentication",
            "title": "Test hypothesis",
            "description": "Test",
            "affected_endpoints": ["GET /users/{id}"],
            "rationale": "Test",
            "priority": "High",
        }]
        base_state["evidence"] = [{
            "experiment_id": "exp-001",
            "hypothesis_id": "hyp-001",
            "target_url": "https://api.test.com/users/999",
            "method": "GET",
            "experiment_type": "no_authentication",
            "status_code": 200,
            "response_headers": {"server": "nginx"},
            "response_body_preview": "{}",
            "response_time_ms": 50.0,
            "success": True,
        }]
        with patch("agents.evidence_analyzer.invoke_json_prompt", side_effect=Exception("no key")):
            result = evidence_analyzer_agent(base_state)
        assert "findings" in result
        assert "overall_score" in result

    def test_report_generator_fallback(self, base_state):
        base_state.update(endpoint_discovery_agent(base_state))
        base_state["hypotheses"] = []
        base_state["findings"] = []
        base_state["evidence"] = []
        base_state["overall_score"] = 85.0
        with patch("agents.report_generator.invoke_text_prompt", side_effect=Exception("no key")):
            result = report_generator_agent(base_state)
        assert "report_markdown" in result
        assert "Test API" in result["report_markdown"]
        assert result["progress"] == 100.0
