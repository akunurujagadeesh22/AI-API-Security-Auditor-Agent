"""Safe HTTP client for executing validation experiments."""

from __future__ import annotations

import time
from typing import Any, Optional

import httpx

from config import get_settings
from utils.safety import validate_experiment


class SafeHTTPClient:
    """HTTP client with timeouts, safety checks, and evidence capture."""

    def __init__(
        self,
        timeout: Optional[int] = None,
        default_headers: Optional[dict[str, str]] = None,
    ):
        settings = get_settings()
        self.timeout = timeout or settings.request_timeout_seconds
        self.default_headers = default_headers or {}

    def execute(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict[str, str]] = None,
        params: Optional[dict[str, Any]] = None,
        json_body: Optional[Any] = None,
        raw_body: Optional[str] = None,
        experiment_type: str = "",
    ) -> dict[str, Any]:
        """Execute a single safe HTTP request and return structured evidence."""
        body_str = raw_body
        if json_body is not None and body_str is None:
            import json

            body_str = json.dumps(json_body)

        safe, reason = validate_experiment(method, url, body_str, experiment_type)
        if not safe:
            return {
                "status_code": 0,
                "response_headers": {},
                "response_body_preview": "",
                "response_time_ms": 0.0,
                "error_message": f"Blocked by safety guard: {reason}",
                "success": False,
            }

        merged_headers = {**self.default_headers, **(headers or {})}
        start = time.perf_counter()

        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=False) as client:
                response = client.request(
                    method=method.upper(),
                    url=url,
                    headers=merged_headers,
                    params=params,
                    json=json_body if raw_body is None else None,
                    content=raw_body.encode() if raw_body else None,
                )
            elapsed_ms = (time.perf_counter() - start) * 1000

            body_preview = response.text[:2000] if response.text else ""
            return {
                "status_code": response.status_code,
                "response_headers": dict(response.headers),
                "response_body_preview": body_preview,
                "response_time_ms": round(elapsed_ms, 2),
                "error_message": None,
                "success": True,
            }
        except httpx.TimeoutException:
            return {
                "status_code": 0,
                "response_headers": {},
                "response_body_preview": "",
                "response_time_ms": (time.perf_counter() - start) * 1000,
                "error_message": "Request timed out",
                "success": False,
            }
        except httpx.RequestError as exc:
            return {
                "status_code": 0,
                "response_headers": {},
                "response_body_preview": "",
                "response_time_ms": (time.perf_counter() - start) * 1000,
                "error_message": str(exc),
                "success": False,
            }
