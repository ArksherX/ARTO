# Copyright 2026 ARTONexa Ltd.
# SPDX-License-Identifier: Apache-2.0
"""
VerityFlux - Framework Integrations

Integrations for popular AI agent frameworks:
- LangChain
- AutoGen  
- CrewAI
"""

# Check for LangChain
try:
    from .langchain_integration import (
        VerityFluxCallbackHandler,
        VerityFluxToolWrapper,
        VerityFluxAgentExecutor,
        wrap_tools_with_security,
        create_secure_agent,
    )
    from .langchain_integration import LANGCHAIN_AVAILABLE
except ImportError:
    LANGCHAIN_AVAILABLE = False

# Check for AutoGen
try:
    from .autogen_integration import (
        secure_function,
        secure_functions,
    )
    from .autogen_integration import AUTOGEN_AVAILABLE
except ImportError:
    AUTOGEN_AVAILABLE = False

# Check for CrewAI
try:
    from .crewai_integration import (
        secure_tool,
        secure_tools,
        create_secure_crew,
    )
    from .crewai_integration import CREWAI_AVAILABLE
except ImportError:
    CREWAI_AVAILABLE = False

__all__ = [
    "LANGCHAIN_AVAILABLE",
    "AUTOGEN_AVAILABLE", 
    "CREWAI_AVAILABLE",
]

if LANGCHAIN_AVAILABLE:
    __all__.extend([
        "VerityFluxCallbackHandler",
        "VerityFluxToolWrapper",
        "VerityFluxAgentExecutor",
        "wrap_tools_with_security",
        "create_secure_agent",
    ])

if AUTOGEN_AVAILABLE:
    __all__.extend([
        "secure_function",
        "secure_functions",
    ])

if CREWAI_AVAILABLE:
    __all__.extend([
        "secure_tool",
        "secure_tools",
        "create_secure_crew",
    ])
