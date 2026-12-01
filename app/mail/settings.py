"""Settings for authentication email delivery."""

from pathlib import Path
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    model_validator,
    SecretStr,
    StringConstraints,
)

from app.core.types import EmailValue
from app.mail.schemas import EmailHeaderValue


SMTPHost = Annotated[str, StringConstraints(strip_whitespace=True)]
DEFAULT_MAIL_FROM_EMAIL = "zero-auth-lite@example.com"


class CaptureSettings(BaseModel):
    """Finite local mailbox limits, independent of workflow-token lifetime."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    retention_seconds: int = Field(default=3_600, ge=1)
    max_messages: int = Field(default=200, ge=1)
    max_message_bytes: int = Field(default=262_144, ge=1)


class MailSettings(BaseModel):
    """Mail delivery settings loaded from application configuration."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = True
    provider: Literal["smtp", "capture"] = "smtp"
    capture: CaptureSettings = CaptureSettings()
    default_from_email: EmailValue = DEFAULT_MAIL_FROM_EMAIL
    default_from_name: EmailHeaderValue | None = "Zero Auth Lite"
    reply_to_email: EmailValue | None = None
    template_dir: Path | None = None
    smtp_host: SMTPHost = "localhost"
    smtp_port: int = 1025
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_starttls: bool = False
    smtp_ssl: bool = False
    smtp_timeout_seconds: float = 10.0

    @model_validator(mode="after")
    def validate_smtp_transport(self) -> "MailSettings":
        """Reject ambiguous TLS and authentication configuration."""
        if not self.enabled or self.provider != "smtp":
            return self
        if not self.smtp_host:
            msg = "smtp_host must not be blank"
            raise ValueError(msg)
        if not 1 <= self.smtp_port <= 65535:  # noqa: PLR2004
            msg = "smtp_port must be between 1 and 65535"
            raise ValueError(msg)
        if not 0 < self.smtp_timeout_seconds < float("inf"):
            msg = "smtp_timeout_seconds must be finite and positive"
            raise ValueError(msg)
        if self.smtp_ssl and self.smtp_starttls:
            msg = "SMTP SSL and STARTTLS are mutually exclusive"
            raise ValueError(msg)

        username_configured = self.smtp_username is not None
        password_configured = self.smtp_password is not None
        if username_configured != password_configured:
            msg = "SMTP username and password must be configured together"
            raise ValueError(msg)
        if self.smtp_username is not None and not self.smtp_username.strip():
            msg = "SMTP username must not be empty"
            raise ValueError(msg)
        if self.smtp_password is not None and not self.smtp_password.get_secret_value():
            msg = "SMTP password must not be empty"
            raise ValueError(msg)
        if username_configured and not (self.smtp_ssl or self.smtp_starttls):
            msg = "SMTP authentication requires SSL or STARTTLS"
            raise ValueError(msg)
        return self
