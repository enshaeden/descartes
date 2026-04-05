"""Shared operator principal resolution for web and API interfaces."""

from __future__ import annotations

from base64 import b64decode
from dataclasses import dataclass, field
from typing import Protocol

from flask import Request
from werkzeug.security import check_password_hash

@dataclass(frozen=True)
class OperatorPrincipal:
    """Resolved operator identity used by interface adapters."""

    principal_id: str
    actor: str
    auth_source: str
    is_authenticated: bool
    roles: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class LocalOperatorAccount:
    """Local bootstrap account used by the minimal auth flow."""

    username: str
    password_hash: str
    roles: tuple[str, ...]


@dataclass(frozen=True)
class LocalOperatorAuthConfig:
    """Config backing the local Basic auth resolver."""

    realm: str
    users: tuple[LocalOperatorAccount, ...]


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


class LocalBasicPrincipalResolver:
    """Minimal real auth resolver using local Basic auth credentials."""

    def __init__(self, config: LocalOperatorAuthConfig) -> None:
        self.config = config
        self._accounts = {account.username: account for account in config.users}

    def resolve(
        self,
        *,
        request: Request,
        surface: str,
        requested_actor: str | None,
        default_actor: str,
    ) -> OperatorPrincipal:
        del requested_actor, default_actor
        username, password = _basic_auth_credentials(request)
        if username is None or password is None:
            return OperatorPrincipal(
                principal_id="anonymous",
                actor="anonymous",
                auth_source=f"{surface}:basic",
                is_authenticated=False,
                roles=(),
            )
        account = self._accounts.get(username)
        if account is None or not check_password_hash(account.password_hash, password):
            return OperatorPrincipal(
                principal_id=username,
                actor=username,
                auth_source=f"{surface}:basic",
                is_authenticated=False,
                roles=(),
            )
        return OperatorPrincipal(
            principal_id=account.username,
            actor=account.username,
            auth_source=f"{surface}:basic",
            is_authenticated=True,
            roles=account.roles,
        )


def _basic_auth_credentials(request: Request) -> tuple[str | None, str | None]:
    header = request.headers.get("Authorization", "")
    if not header.startswith("Basic "):
        return None, None
    encoded = header[6:].strip()
    if not encoded:
        return None, None
    try:
        decoded = b64decode(encoded).decode("utf-8")
    except Exception:
        return None, None
    username, separator, password = decoded.partition(":")
    if not separator:
        return None, None
    return username, password
