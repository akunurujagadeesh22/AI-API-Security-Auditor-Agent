"""Tests for safety guardrails."""

import pytest

from utils.safety import (
    is_safe_body,
    is_safe_method,
    is_safe_url,
    sanitize_path_parameter,
    validate_experiment,
)


class TestURLSafety:
    def test_valid_https_url(self):
        ok, reason = is_safe_url("https://api.example.com/users")
        assert ok is True

    def test_blocks_file_scheme(self):
        ok, reason = is_safe_url("file:///etc/passwd")
        assert ok is False

    def test_blocks_destructive_paths(self):
        ok, reason = is_safe_url("https://api.example.com/admin/delete")
        assert ok is False


class TestMethodSafety:
    def test_get_is_safe(self):
        ok, _ = is_safe_method("GET")
        assert ok is True

    def test_delete_is_blocked(self):
        ok, reason = is_safe_method("DELETE")
        assert ok is False
        assert "blocked" in reason.lower()

    def test_post_allowed_for_malformed_json(self):
        ok, _ = is_safe_method("POST", "malformed_json")
        assert ok is True

    def test_post_blocked_for_unknown_experiment(self):
        ok, _ = is_safe_method("POST", "verb_tampering")
        assert ok is False


class TestBodySafety:
    def test_empty_body_is_safe(self):
        ok, _ = is_safe_body(None)
        assert ok is True

    def test_sql_injection_blocked(self):
        ok, _ = is_safe_body("'; DROP TABLE users; --")
        assert ok is False


class TestPathSanitization:
    def test_numeric_id(self):
        assert sanitize_path_parameter("12345") == "999999999"

    def test_uuid(self):
        result = sanitize_path_parameter("550e8400-e29b-41d4-a716-446655440000")
        assert result == "00000000-0000-0000-0000-000000000000"


class TestValidateExperiment:
    def test_full_valid_experiment(self):
        ok, _ = validate_experiment(
            "GET",
            "https://api.example.com/users/1",
            experiment_type="no_authentication",
        )
        assert ok is True

    def test_blocked_experiment(self):
        ok, reason = validate_experiment(
            "DELETE",
            "https://api.example.com/users/1",
        )
        assert ok is False
