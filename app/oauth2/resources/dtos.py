"""Operator-managed resource registrations and per-client permissions."""

from typing import Annotated, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator, UUID4

from app.oauth2.clients.access import OAuth2ClientResourcePolicy
from app.oauth2.scopes import ScopeName
from app.oauth2.specs import OAuth2Specs


class ResourceSettings(BaseModel):
    """The mutable policy of an immutable resource URI."""

    model_config = ConfigDict(extra="forbid")
    scopes: list[ScopeName]
    is_active: bool

    @model_validator(mode="after")
    def check_scopes(self) -> Self:
        """Keep the resource's scope ceiling unique and bounded."""
        if (
            len(set(self.scopes)) != len(self.scopes)
            or len(" ".join(self.scopes)) > OAuth2Specs.SCOPE_LIST_LENGTH_MAX
        ):
            msg = "Use unique scopes within the scope list length limit."
            raise ValueError(msg)
        return self


class ResourceRegistration(ResourceSettings):
    """A new protected resource."""

    uri: Annotated[str, Field(max_length=OAuth2Specs.RESOURCE_URI_LENGTH_MAX)]
    is_active: bool = True


class ResourceView(ResourceRegistration):
    """Public registration data without internal database identifiers."""

    model_config = ConfigDict(from_attributes=True)
    id: UUID4 = Field(validation_alias="public_id")


class ResourceAssignment(BaseModel):
    """Authorize a bounded scope set, introspection, or both."""

    model_config = ConfigDict(extra="forbid")
    resource_id: UUID4
    scopes: list[ScopeName] | None = None
    can_introspect: bool = False


class ClientResourceAccess(BaseModel):
    """Complete resource policy, independent of client registration replacement."""

    model_config = ConfigDict(extra="forbid")
    resource_policy: OAuth2ClientResourcePolicy
    assignments: list[ResourceAssignment] = Field(
        max_length=OAuth2Specs.CLIENT_ORGANIZATION_ASSIGNMENTS_MAX
    )
