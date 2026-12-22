"""App section settings."""

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyNetwork


class AppSettings(BaseModel):
    """Application runtime settings."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    environment: Literal["development", "deployment"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    openapi_artifact_dir: Path | None = None
    openapi_root_path: str = Field(default="", pattern=r"^(?:/[^/?#\s]+)*/?$")
    trusted_proxy_ips: tuple[IPvAnyNetwork, ...] = ()
    trusted_hosts: tuple[str, ...] = ()
