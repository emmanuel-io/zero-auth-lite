"""Technical settings for the optional MCP Server."""

import re
from pathlib import Path
from typing import Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, model_validator, SecretStr, UUID4

from app.oauth2.clients.redirect_uris import validate_redirect_uris
from app.oauth2.specs import OAuth2Specs


UUID_VERSION = 4


class MCPServerSettings(BaseModel):
    """Keep the inspector credentials separate from client grant policy."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    inspector_client_id: UUID | None = None
    inspector_client_secret: SecretStr | None = None
    ca_file: Path | None = None
    dcr_enabled: bool = False
    dcr_organization_id: UUID4 | None = None
    dcr_redirect_uris: tuple[str, ...] = ()
    demo_enabled: bool = False
    demo_client_id: UUID4 | None = None
    demo_redirect_uris: tuple[str, ...] = ()

    @property
    def registration_callbacks(self) -> tuple[str, ...]:
        """Use the demo allowlist or the dedicated operator configuration."""
        return self.demo_redirect_uris if self.demo_enabled else self.dcr_redirect_uris

    @model_validator(mode="after")
    def validate_registration(self) -> Self:
        """Require an explicit, single organization and exact HTTPS callbacks."""
        if not self.dcr_enabled:
            return self
        if self.demo_enabled:
            if self.dcr_organization_id or self.dcr_redirect_uris:
                msg = "Demo DCR uses the demo organization and callback list."
                raise ValueError(msg)
        elif not self.dcr_organization_id:
            msg = "MCP DCR requires one organization outside demo mode."
            raise ValueError(msg)
        callbacks = self.registration_callbacks
        if not callbacks or any(
            not uri.startswith("https://")
            or "*" in uri
            or len(uri) > OAuth2Specs.REDIRECT_URI_LENGTH_MAX
            for uri in callbacks
        ):
            msg = "MCP DCR requires exact HTTPS callbacks without wildcards."
            raise ValueError(msg)
        validate_redirect_uris(list(callbacks))
        return self

    @model_validator(mode="after")
    def validate_demo(self) -> Self:
        """Require distinct identities and explicit callbacks for the public demo."""
        if not self.demo_enabled:
            return self
        if (
            self.demo_client_id is None
            or self.inspector_client_id is None
            or self.inspector_client_id.version != UUID_VERSION
            or self.inspector_client_id == self.demo_client_id
        ):
            msg = "MCP demo requires distinct UUID4 public and inspector client IDs."
            raise ValueError(msg)
        if not self.inspector_client_secret or not re.fullmatch(
            r"[A-Za-z0-9._~-]{32,128}", self.inspector_client_secret.get_secret_value()
        ):
            msg = (
                "MCP demo requires a private URL-safe inspector secret "
                "of 32 to 128 characters."
            )
            raise ValueError(msg)
        if not self.demo_redirect_uris or any(
            "*" in uri or len(uri) > OAuth2Specs.REDIRECT_URI_LENGTH_MAX
            for uri in self.demo_redirect_uris
        ):
            msg = "MCP demo requires exact redirect URIs without wildcards."
            raise ValueError(msg)
        validate_redirect_uris(list(self.demo_redirect_uris))
        return self
