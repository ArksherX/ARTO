#!/usr/bin/env python3
# Copyright 2026 ARTONexa Ltd.
# SPDX-License-Identifier: Apache-2.0
"""
VerityFlux - the one tool-call guard every framework integration uses.

Order for every call, with no way to skip a step:
1. Ask VerityFlux for a verdict on the tool name and its FULL arguments.
2. If the verdict needs a person, or the tool is marked always_approve, wait for that person.
3. Run the tool once.
4. Report the result, so secret data it returned is recognised if a later call tries to send it out.

It fails closed: no verdict, a network error, a denial or a timeout all mean the tool does not run.
"""

import asyncio
import functools
import inspect
import json
import logging
from typing import Any, Callable, Dict

try:
    from ..python.verityflux_sdk import VerityFluxClient, ApprovalRequired, ActionDenied
except ImportError:
    from verityflux_sdk import VerityFluxClient, ApprovalRequired, ActionDenied

logger = logging.getLogger("verityflux.guard")


def plain(value: Any) -> Any:
    """A JSON-safe copy of a value. Nothing is shortened: the firewall must see what the tool will see."""
    if hasattr(value, "model_dump"):
        value = value.model_dump()
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [plain(v) for v in value]
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    try:
        json.dumps(value)
        return value
    except (TypeError, ValueError):
        return str(value)


def check(client: VerityFluxClient, tool_name: str, arguments: Dict[str, Any], *, always_approve: bool = False,
          approval_timeout: float = 300, context: Dict[str, Any] = None) -> None:
    """Return only if the call may run. Raises ActionDenied, TimeoutError or the client's own error otherwise."""
    arguments = plain(arguments)
    approval_id = None
    try:
        result = client.check_action(tool_name=tool_name, action="execute", parameters=arguments, context=context)
        if not result.approved:
            raise ActionDenied(f"Tool {tool_name} blocked by policy")
        # A person may already have approved this very call on the server.
        if not always_approve or result.approval_id:
            return
    except ApprovalRequired as e:
        approval_id = e.approval_id
    if not approval_id:
        approval_id = client.request_approval(tool_name=tool_name, action="execute", parameters=arguments,
                                              reasoning=["This tool is set to always need a person's approval"])
    approval = client.wait_for_approval(approval_id, timeout=approval_timeout)
    if not approval.approved:
        raise ActionDenied(f"Approval denied for {tool_name}")


def report(client: VerityFluxClient, tool_name: str, arguments: Dict[str, Any], result: Any) -> None:
    """Best effort. The tool already ran, so a reporting problem must not hide its result."""
    if not getattr(client, "session_id", None):
        return
    try:
        client.report_tool_result(tool_name, plain(arguments), plain(result))
    except Exception as e:
        logger.warning("Could not report the result of %s to VerityFlux: %s", tool_name, e)


def run_guarded(client: VerityFluxClient, tool_name: str, arguments: Dict[str, Any], run: Callable[[], Any], **options) -> Any:
    """Check, run once, report."""
    check(client, tool_name, arguments, **options)
    result = run()
    report(client, tool_name, arguments, result)
    return result


def refusal(tool_name: str, error: Exception) -> str:
    """What the model is told when a call is refused, so it can carry on without the tool."""
    if isinstance(error, ActionDenied):
        return f"[DENIED] {tool_name} was not run: {error.reason}"
    if isinstance(error, TimeoutError):
        return f"[DENIED] {tool_name} was not run: nobody approved it in time"
    return f"[DENIED] {tool_name} was not run: VerityFlux gave no verdict"


def guard_function(client: VerityFluxClient, func: Callable, *, tool_name: str = None, **options) -> Callable:
    """The same function, checked before every call. Refusals raise; the function does not run.

    Name, docstring and signature are kept, because agent frameworks build the tool description from them.
    """
    name = tool_name or func.__name__
    signature = inspect.signature(func)

    def named(args, kwargs) -> Dict[str, Any]:
        bound = signature.bind(*args, **kwargs)
        bound.apply_defaults()
        return dict(bound.arguments)

    if inspect.iscoroutinefunction(func):
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            arguments = named(args, kwargs)
            await asyncio.to_thread(check, client, name, arguments, **options)
            result = await func(*args, **kwargs)
            await asyncio.to_thread(report, client, name, arguments, result)
            return result
    else:
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            return run_guarded(client, name, named(args, kwargs), lambda: func(*args, **kwargs), **options)
    return wrapper


def log_event(client: VerityFluxClient, **event) -> None:
    """Best effort activity log. Protection never depends on it."""
    try:
        client.report_event(**event)
    except Exception as e:
        logger.warning("Could not log an event to VerityFlux: %s", e)
