"""Technical settings for the optional MCP Server."""

from pathlib import Path
from uuid import UUID

from pydantic import BaseModel, ConfigDict, SecretStr


class MCPServerSettings(BaseModel):
    """Keep the inspector credentials separate from client grant policy."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    inspector_client_id: UUID | None = None
    inspector_client_secret: SecretStr | None = None
    ca_file: Path | None = None
