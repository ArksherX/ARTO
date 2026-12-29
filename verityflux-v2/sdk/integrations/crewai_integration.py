#!/usr/bin/env python3
# Copyright 2026 ARTONexa Ltd.
# SPDX-License-Identifier: Apache-2.0
"""
VerityFlux - CrewAI Integration

Every tool call a crew makes is checked by VerityFlux before the tool runs:

    client = VerityFluxClient(base_url=..., api_key=..., agent_name="research-crew", session_id="run-42")
    agent = Agent(role=..., goal=..., backstory=..., tools=secure_tools([search, send_email], client))

or, for a tool you write yourself:

    @tool("Send email")
    @secure_tool(client=client)
    def send_email(to: str, body: str) -> str:
        "Send an email"
"""

import logging
from typing import Any, Callable, Dict, List

logger = logging.getLogger("verityflux.crewai")

try:
    from crewai import Agent, Crew, Task
    from crewai.tools import BaseTool
    CREWAI_AVAILABLE = True
except ImportError:
    CREWAI_AVAILABLE = False
    Agent = Crew = Task = BaseTool = None

try:
    from ..python.verityflux_sdk import VerityFluxClient
except ImportError:
    from verityflux_sdk import VerityFluxClient

from .guard import check, guard_function, log_event, refusal, report


def secure_tool(
    client: VerityFluxClient = None,
    api_url: str = "http://localhost:8003",
    api_key: str = None,
    require_approval: bool = False,
    approval_timeout: float = 300,
):
    """Decorator: check a function with VerityFlux before every call. Put it under CrewAI's own @tool."""
    def decorator(func: Callable) -> Callable:
        _client = client or VerityFluxClient(base_url=api_url, api_key=api_key, agent_name=f"tool-{func.__name__}")
        return guard_function(_client, func, always_approve=require_approval, approval_timeout=approval_timeout)
    return decorator


def secure_tools(
    tools: List[Any],
    client: VerityFluxClient,
    require_approval_for: List[str] = None,
    approval_timeout: float = 300,
) -> List[Any]:
    """The same CrewAI tools, each checked before it runs. A refusal goes back to the model as text."""
    if not CREWAI_AVAILABLE:
        raise ImportError("CrewAI not available. Install with: pip install crewai")
    return [_secure_one(t, client, t.name in (require_approval_for or []), approval_timeout) for t in tools]


def _secure_one(inner: Any, client: VerityFluxClient, always_approve: bool, approval_timeout: float) -> Any:
    class SecuredTool(BaseTool):
        def _run(self, **arguments: Any) -> Any:
            try:
                check(client, inner.name, arguments, always_approve=always_approve, approval_timeout=approval_timeout)
            except Exception as e:
                logger.warning("VerityFlux refused %s: %s", inner.name, e)
                return refusal(inner.name, e)
            output = inner.run(**arguments)
            report(client, inner.name, arguments, output)
            return output

    # Caching is off: a cached answer would skip the check.
    return SecuredTool(name=inner.name, description=inner.description, args_schema=inner.args_schema,
                       result_as_answer=getattr(inner, "result_as_answer", False),
                       cache_function=lambda *_: False)


def create_secure_crew(
    agents_config: List[Dict[str, Any]],
    tasks_config: List[Dict[str, Any]],
    api_url: str = "http://localhost:8003",
    api_key: str = None,
    crew_name: str = None,
    client: VerityFluxClient = None,
    require_approval_for: List[str] = None,
    **crew_kwargs,
) -> Any:
    """
    Build a CrewAI Crew whose agents' tools are all checked by VerityFlux.

    A task's "agent" may be the agent's role; it is matched to the agent built here. Give tools to agents, or to
    tasks: both are protected. Pass agents through agents_config, so that no unprotected agent joins the crew.
    """
    if not CREWAI_AVAILABLE:
        raise ImportError("CrewAI not available. Install with: pip install crewai")
    client = client or VerityFluxClient(base_url=api_url, api_key=api_key, agent_name=crew_name or "crewai")

    def protected(config: Dict[str, Any]) -> Dict[str, Any]:
        config = dict(config)
        if config.get("tools"):
            config["tools"] = secure_tools(config["tools"], client, require_approval_for)
        return config

    agents = [Agent(**protected(c)) for c in agents_config]
    by_role = {a.role: a for a in agents}
    tasks = []
    for config in tasks_config:
        config = protected(config)
        if isinstance(config.get("agent"), str):
            config["agent"] = by_role[config["agent"]]
        tasks.append(Task(**config))
    log_event(client, event_type="crew_created", severity="info",
              metadata={"crew": crew_name or "crewai", "agents": len(agents), "tasks": len(tasks)})
    return Crew(agents=agents, tasks=tasks, **crew_kwargs)


__all__ = ["CREWAI_AVAILABLE", "create_secure_crew", "secure_tool", "secure_tools"]
