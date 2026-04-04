"""Shared operator principal resolution for web and API interfaces."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from flask import Request


@dataclass(frozen=True)
class OperatorPrincipal:
    """Resolved operator identity used by interface adapters."""

    principal_id: str
    actor: str
    auth_source: str
    is_authenticated: bool
    roles: tuple[str, ...] = field(default_factory=tuple)


class PrincipalResolver(Protocol):
    """Resolve the operator principal for a request."""

    def resolve(
        self,
        *,
        request: Request,
        surface: str,
        requested_actor: str | None,
        default_actor: str,
    ) -> OperatorPrincipal:
        """Return the principal for the incoming request."""


class LocalReviewPrincipalResolver:
    """Default resolver preserving the current trusted local review mode."""

    def resolve(
        self,
        *,
        request: Request,
        surface: str,
        requested_actor: str | None,
        default_actor: str,
    ) -> OperatorPrincipal:
        del request
        actor = (requested_actor or "").strip() or default_actor
        return OperatorPrincipal(
            principal_id=actor,
            actor=actor,
            auth_source=f"{surface}:local_review",
            is_authenticated=False,
            roles=("reader", "operator"),
        )
