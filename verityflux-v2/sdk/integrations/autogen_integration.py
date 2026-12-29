#!/usr/bin/env python3
# Copyright 2026 ARTONexa Ltd.
# SPDX-License-Identifier: Apache-2.0
"""
VerityFlux - AutoGen and AG2 integration

Microsoft AutoGen (autogen-agentchat 0.4 and later) and AG2 1.x both take plain Python functions as tools, so
protecting the functions protects the agent:

    client = VerityFluxClient(base_url=..., api_key=..., agent_name="support-agent", session_id="run-42")
    tools = secure_functions([read_file, send_email], client, require_approval_for=["send_email"])

    AssistantAgent("support", model_client=..., tools=tools)      # AutoGen
    Agent("support", config=..., tools=tools)                     # AG2

Every call is checked with its full arguments before the function runs. A refused call raises, the function does
not run, and the framework tells the model that the tool failed.

The AutoGen 0.2 classes (SecureAssistantAgent and others) were removed: no current release has the classes they
extended.
"""

import importlib.util
from typing import Callable, List

try:
    from ..python.verityflux_sdk import VerityFluxClient
except ImportError:
    from verityflux_sdk import VerityFluxClient

from .guard import guard_function

AUTOGEN_AVAILABLE = any(importlib.util.find_spec(name) for name in ("autogen_agentchat", "ag2"))


def secure_function(
    client: VerityFluxClient = None,
    api_url: str = "http://localhost:8003",
    api_key: str = None,
    require_approval: bool = False,
    approval_timeout: float = 300,
):
    """Decorator: check a function with VerityFlux before every call."""
    def decorator(func: Callable) -> Callable:
        _client = client or VerityFluxClient(base_url=api_url, api_key=api_key, agent_name=f"function-{func.__name__}")
        return guard_function(_client, func, always_approve=require_approval, approval_timeout=approval_timeout)
    return decorator


def secure_functions(
    functions: List[Callable],
    client: VerityFluxClient,
    require_approval_for: List[str] = None,
    approval_timeout: float = 300,
) -> List[Callable]:
    """The same functions, each checked by VerityFlux before it runs."""
    return [guard_function(client, f, always_approve=f.__name__ in (require_approval_for or []),
                           approval_timeout=approval_timeout) for f in functions]


__all__ = ["AUTOGEN_AVAILABLE", "secure_function", "secure_functions"]
