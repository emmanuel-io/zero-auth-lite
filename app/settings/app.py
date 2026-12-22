"""App section settings."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, IPvAnyNetwork


class AppSettings(BaseModel):
    """Application runtime settings."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    environment: Literal["development", "deployment"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    openapi_enabled: bool = True
    trusted_proxy_ips: tuple[IPvAnyNetwork, ...] = ()
    trusted_hosts: tuple[str, ...] = ()
