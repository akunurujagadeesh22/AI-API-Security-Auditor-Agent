"""OpenAPI/Swagger specification fetching and parsing utilities."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

import httpx
import yaml

from models.schemas import (
    APISummary,
    AuthenticationInfo,
    EndpointInfo,
    ParameterInfo,
)


COMMON_SPEC_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/openapi.yaml",
    "/swagger/v1/swagger.json",
    "/api/openapi.json",
]

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"

# Remote spec URLs that have a checked-in fallback when the live host is down.
BUNDLED_SPEC_URLS: dict[str, str] = {
    "https://httpbin.org/spec.json": "httpbin-openapi.json",
}


def _normalize_spec_url(url: str) -> str:
    return url.strip().rstrip("/").lower()


def load_bundled_spec_for_url(url: str) -> Optional[str]:
    """Return bundled spec content for known demo URLs, if available."""
    filename = BUNDLED_SPEC_URLS.get(_normalize_spec_url(url))
    if not filename:
        return None
    path = SAMPLES_DIR / filename
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8")


def fetch_url(url: str, timeout: int = 15) -> tuple[Optional[str], Optional[str]]:
    """Fetch URL content; returns (content, error)."""
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            response = client.get(url)
            response.raise_for_status()
            return response.text, None
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        return None, (
            f"HTTP {status} from {url}. "
            f"The remote server may be temporarily unavailable."
        )
    except Exception as exc:
        return None, str(exc)


def fetch_spec_content(
    url: str, timeout: int = 15
) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """Fetch OpenAPI content, falling back to bundled samples when configured."""
    content, error = fetch_url(url, timeout)
    if content:
        return content, None, None

    bundled = load_bundled_spec_for_url(url)
    if bundled:
        return (
            bundled,
            None,
            "Remote spec unavailable; loaded bundled local copy instead.",
        )

    return None, error, None


def parse_spec_content(content: str) -> dict[str, Any]:
    """Parse JSON or YAML OpenAPI/Swagger content."""
    content = content.strip()
    if content.startswith("{"):
        return json.loads(content)
    return yaml.safe_load(content)


def discover_openapi_url(base_url: str) -> tuple[Optional[str], Optional[str]]:
    """Try common OpenAPI paths relative to a base URL."""
    base = base_url.rstrip("/")
    for path in COMMON_SPEC_PATHS:
        candidate = f"{base}{path}"
        content, error = fetch_url(candidate)
        if content and not error:
            try:
                spec = parse_spec_content(content)
                if "paths" in spec or "swagger" in spec:
                    return candidate, None
            except Exception:
                continue
    return None, "Could not discover OpenAPI documentation at common paths"


def resolve_spec_url(url: str, input_type: str) -> tuple[Optional[str], Optional[str]]:
    """Resolve the OpenAPI spec URL from user input."""
    if input_type == "openapi_url":
        return url, None
    return discover_openapi_url(url)


def normalize_openapi_v2(spec: dict[str, Any]) -> dict[str, Any]:
    """Convert Swagger 2.0 spec to OpenAPI 3-like structure for uniform parsing."""
    if spec.get("openapi"):
        return spec

    if not spec.get("swagger"):
        return spec

    # Minimal normalization for Swagger 2.0
    normalized: dict[str, Any] = {
        "openapi": "3.0.0",
        "info": spec.get("info", {}),
        "paths": {},
        "components": {"securitySchemes": {}},
    }

    host = spec.get("host", "")
    base_path = spec.get("basePath", "")
    schemes = spec.get("schemes", ["https"])
    if host:
        normalized["servers"] = [
            {"url": f"{schemes[0]}://{host}{base_path}"}
        ]

    for path, methods in spec.get("paths", {}).items():
        normalized["paths"][path] = {}
        for method, details in methods.items():
            if method.startswith("x-"):
                continue
            normalized["paths"][path][method] = details

    security_defs = spec.get("securityDefinitions", {})
    for name, scheme in security_defs.items():
        normalized["components"]["securitySchemes"][name] = scheme

    if spec.get("security"):
        normalized["security"] = spec["security"]

    return normalized


def extract_base_url(spec: dict[str, Any], spec_url: str) -> str:
    """Determine API base URL from spec or spec URL."""
    servers = spec.get("servers", [])
    if servers:
        return servers[0].get("url", "")

    parsed = urlparse(spec_url)
    return f"{parsed.scheme}://{parsed.netloc}"


def parse_parameters(params: list[dict[str, Any]]) -> list[ParameterInfo]:
    """Convert OpenAPI parameters to ParameterInfo models."""
    result = []
    for p in params:
        schema = p.get("schema", {})
        result.append(
            ParameterInfo(
                name=p.get("name", ""),
                location=p.get("in", "query"),
                required=p.get("required", False),
                param_type=schema.get("type", p.get("type", "string")),
                description=p.get("description"),
            )
        )
    return result


def extract_endpoints(
    spec: dict[str, Any],
    max_endpoints: int = 50,
) -> list[EndpointInfo]:
    """Extract endpoint metadata from an OpenAPI specification."""
    spec = normalize_openapi_v2(spec)
    endpoints: list[EndpointInfo] = []

    for path, methods in spec.get("paths", {}).items():
        for method, details in methods.items():
            if method.lower() in ("parameters", "summary", "description"):
                continue
            if not isinstance(details, dict):
                continue

            params = parse_parameters(details.get("parameters", []))
            path_level = spec.get("paths", {}).get(path, {}).get("parameters", [])
            if isinstance(path_level, list):
                params.extend(parse_parameters(path_level))

            request_body = details.get("requestBody", {})
            body_schema = None
            if request_body:
                content = request_body.get("content", {})
                for media in content.values():
                    body_schema = media.get("schema")
                    break

            responses = {}
            for code, resp in details.get("responses", {}).items():
                responses[code] = resp

            endpoints.append(
                EndpointInfo(
                    path=path,
                    method=method.upper(),
                    summary=details.get("summary"),
                    description=details.get("description"),
                    parameters=params,
                    request_body_schema=body_schema,
                    response_schemas=responses,
                    security_requirements=details.get("security", spec.get("security", [])),
                    tags=details.get("tags", []),
                )
            )

            if len(endpoints) >= max_endpoints:
                return endpoints

    return endpoints


def extract_authentication(spec: dict[str, Any]) -> AuthenticationInfo:
    """Extract authentication schemes from the spec."""
    spec = normalize_openapi_v2(spec)
    schemes = spec.get("components", {}).get("securitySchemes", {})
    global_security = spec.get("security", [])
    return AuthenticationInfo(
        schemes=schemes,
        global_security=global_security,
        description=_describe_auth(schemes),
    )


def _describe_auth(schemes: dict[str, Any]) -> str:
    if not schemes:
        return "No authentication schemes defined in documentation"
    names = list(schemes.keys())
    types = [s.get("type", "unknown") for s in schemes.values()]
    return f"Defined schemes: {', '.join(names)} ({', '.join(types)})"


def build_api_summary(
    spec: dict[str, Any],
    spec_url: str,
    endpoints: list[EndpointInfo],
) -> APISummary:
    """Build high-level API summary from parsed spec."""
    spec = normalize_openapi_v2(spec)
    info = spec.get("info", {})
    return APISummary(
        title=info.get("title", "Unknown API"),
        version=info.get("version", "unknown"),
        base_url=extract_base_url(spec, spec_url),
        description=info.get("description"),
        authentication=extract_authentication(spec),
        total_endpoints=len(endpoints),
    )


def build_full_url(base_url: str, path: str) -> str:
    """Join base URL and endpoint path safely."""
    if path.startswith("http"):
        return path
    return urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))


def substitute_path_params(path: str, params: dict[str, str]) -> str:
    """Replace {param} placeholders in path templates."""
    result = path
    for key, value in params.items():
        result = re.sub(r"\{" + re.escape(key) + r"\}", value, result)
    return result
