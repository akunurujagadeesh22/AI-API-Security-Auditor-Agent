"""Tests for OpenAPI parsing utilities."""

import pytest

from utils.openapi_parser import (
    build_api_summary,
    extract_endpoints,
    fetch_spec_content,
    load_bundled_spec_for_url,
    normalize_openapi_v2,
    parse_spec_content,
    substitute_path_params,
)


SAMPLE_OPENAPI3 = """
openapi: "3.0.0"
info:
  title: Test API
  version: "1.0.0"
  description: A test API for security auditing
servers:
  - url: https://api.test.com/v1
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
security:
  - bearerAuth: []
paths:
  /users:
    get:
      summary: List users
      tags: [users]
      responses:
        "200":
          description: OK
    post:
      summary: Create user
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                name:
                  type: string
      responses:
        "201":
          description: Created
  /users/{id}:
    get:
      summary: Get user by ID
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: integer
      security: []
      responses:
        "200":
          description: OK
        "404":
          description: Not found
"""

SAMPLE_SWAGGER2 = """
swagger: "2.0"
info:
  title: Legacy API
  version: "1.0"
host: api.legacy.com
basePath: /v2
schemes: [https]
paths:
  /items:
    get:
      summary: List items
      responses:
        "200":
          description: OK
"""


class TestParseSpec:
    def test_parse_yaml(self):
        spec = parse_spec_content(SAMPLE_OPENAPI3)
        assert spec["info"]["title"] == "Test API"

    def test_parse_json(self):
        import json
        spec = parse_spec_content(json.dumps({"openapi": "3.0.0", "info": {"title": "JSON API"}, "paths": {}}))
        assert spec["info"]["title"] == "JSON API"


class TestNormalize:
    def test_swagger2_normalization(self):
        spec = parse_spec_content(SAMPLE_SWAGGER2)
        normalized = normalize_openapi_v2(spec)
        assert "servers" in normalized
        assert normalized["servers"][0]["url"] == "https://api.legacy.com/v2"


class TestExtractEndpoints:
    def test_endpoint_count(self):
        spec = parse_spec_content(SAMPLE_OPENAPI3)
        endpoints = extract_endpoints(spec)
        assert len(endpoints) == 3

    def test_endpoint_methods(self):
        spec = parse_spec_content(SAMPLE_OPENAPI3)
        endpoints = extract_endpoints(spec)
        methods = {ep.method for ep in endpoints}
        assert "GET" in methods
        assert "POST" in methods

    def test_path_parameters(self):
        spec = parse_spec_content(SAMPLE_OPENAPI3)
        endpoints = extract_endpoints(spec)
        user_ep = next(ep for ep in endpoints if "{id}" in ep.path)
        assert any(p.name == "id" for p in user_ep.parameters)

    def test_max_endpoints_limit(self):
        spec = parse_spec_content(SAMPLE_OPENAPI3)
        endpoints = extract_endpoints(spec, max_endpoints=2)
        assert len(endpoints) == 2


class TestAPISummary:
    def test_build_summary(self):
        spec = parse_spec_content(SAMPLE_OPENAPI3)
        endpoints = extract_endpoints(spec)
        summary = build_api_summary(spec, "https://api.test.com/openapi.json", endpoints)
        assert summary.title == "Test API"
        assert summary.base_url == "https://api.test.com/v1"
        assert summary.total_endpoints == 3


class TestPathSubstitution:
    def test_substitute_params(self):
        result = substitute_path_params("/users/{id}/posts/{postId}", {"id": "1", "postId": "abc"})
        assert result == "/users/1/posts/abc"


class TestBundledSpecs:
    def test_load_httpbin_bundled_spec(self):
        content = load_bundled_spec_for_url("https://httpbin.org/spec.json")
        assert content is not None
        spec = parse_spec_content(content)
        assert spec["info"]["title"] == "httpbin.org"

    def test_fetch_spec_content_uses_bundled_fallback(self, monkeypatch):
        def fail_fetch(url: str, timeout: int = 15):
            return None, "HTTP 503 from https://httpbin.org/spec.json"

        monkeypatch.setattr(
            "utils.openapi_parser.fetch_url",
            fail_fetch,
        )
        content, error, note = fetch_spec_content("https://httpbin.org/spec.json")
        assert error is None
        assert content is not None
        assert note is not None
        assert "bundled" in note.lower()
