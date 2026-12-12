"""Cooperative framework adapters; decisions come from a local Engine daemon."""

from .client import (
    ApprovalRequired,
    EngineClient,
    EngineSession,
    MiddlewareDenied,
    MiddlewareUnavailable,
    ProtocolError,
)

__all__ = [
    "ApprovalRequired",
    "EngineClient",
    "EngineSession",
    "MiddlewareDenied",
    "MiddlewareUnavailable",
    "ProtocolError",
]
