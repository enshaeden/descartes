"""Domain-specific exceptions."""


class IdentityLifecycleError(Exception):
    """Base exception for the service."""


class ConfigurationError(IdentityLifecycleError):
    """Raised when YAML configuration is invalid."""


class DomainValidationError(IdentityLifecycleError):
    """Raised when operator input violates domain rules."""


class NotFoundError(IdentityLifecycleError):
    """Raised when a requested record does not exist."""

