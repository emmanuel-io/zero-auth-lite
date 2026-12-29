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
    demo_enabled: bool = False
    demo_client_id: UUID4 | None = None
    demo_redirect_uris: tuple[str, ...] = ()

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
