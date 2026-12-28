"""OAuth2 client access policy values."""

from enum import StrEnum
from typing import Final


class OAuth2ClientResourcePolicy(StrEnum):
    """Select the default audience or require a registered resource."""

    DEFAULT = "default"
    RESOURCE_BOUND = "resource_bound"


class OAuth2ClientUserOrganizationAccess(StrEnum):
    """Control which organizations' users may use a global OAuth2 client."""

    UNRESTRICTED = "unrestricted"
    SINGLE = "single"
    SELECTED = "selected"


class OAuth2ClientMachineOrganizationAccess(StrEnum):
    """Control which organization resources a machine client may access."""

    NONE = "none"
    SINGLE = "single"
    SELECTED = "selected"
    UNRESTRICTED = "unrestricted"


OAUTH2_CLIENT_ORGANIZATION_ACCESS_LENGTH_MAX: Final[int] = max(
    *(len(value.value) for value in OAuth2ClientUserOrganizationAccess),
    *(len(value.value) for value in OAuth2ClientMachineOrganizationAccess),
)


def organization_assignment_count_is_valid(
    *,
    mode: OAuth2ClientUserOrganizationAccess
    | OAuth2ClientMachineOrganizationAccess
    | str,
    assignment_count: int,
) -> bool:
    """Return whether an explicit assignment count matches an access mode."""
    value = mode.value if isinstance(mode, StrEnum) else mode
    if value in {"unrestricted", "none"}:
        return assignment_count == 0
    if value == "single":
        return assignment_count == 1
    if value == "selected":
        return assignment_count >= 1
    return False
