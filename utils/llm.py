"""OpenAI LLM client wrapper for structured agent outputs."""

from __future__ import annotations

import json
import re
from typing import Any, Optional, TypeVar

from langchain_openai import ChatOpenAI
from pydantic import BaseModel

from config import get_settings

T = TypeVar("T", bound=BaseModel)


def get_llm(temperature: float = 0.2) -> ChatOpenAI:
    """Create a configured ChatOpenAI instance."""
    settings = get_settings()
    if not settings.openai_api_key:
        raise ValueError(
            "OPENAI_API_KEY is not set. Copy .env.example to .env and add your key."
        )
    return ChatOpenAI(
        model=settings.openai_model,
        api_key=settings.openai_api_key,
        temperature=temperature,
    )


def extract_json_from_response(text: str) -> Any:
    """Extract JSON from LLM response, handling markdown code blocks."""
    text = text.strip()
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)```", text)
    if fence_match:
        text = fence_match.group(1).strip()
    return json.loads(text)


def invoke_json_prompt(
    system_prompt: str,
    user_prompt: str,
    temperature: float = 0.2,
) -> Any:
    """Invoke LLM and parse JSON response."""
    llm = get_llm(temperature=temperature)
    messages = [
        ("system", system_prompt),
        ("human", user_prompt),
    ]
    response = llm.invoke(messages)
    content = response.content if hasattr(response, "content") else str(response)
    return extract_json_from_response(content)


def invoke_text_prompt(
    system_prompt: str,
    user_prompt: str,
    temperature: float = 0.3,
) -> str:
    """Invoke LLM and return plain text response."""
    llm = get_llm(temperature=temperature)
    messages = [
        ("system", system_prompt),
        ("human", user_prompt),
    ]
    response = llm.invoke(messages)
    return response.content if hasattr(response, "content") else str(response)
