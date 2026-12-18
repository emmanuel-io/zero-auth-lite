"""Resolve effective application sender and reply-to addresses."""

from app.mail.schemas import EmailAddress, EmailMessage
from app.mail.settings import MailSettings


def resolve_message(message: EmailMessage, settings: MailSettings) -> EmailMessage:
    """Apply the same envelope defaults for SMTP and local capture."""
    return message.model_copy(
        update={
            "from_email": message.from_email
            or EmailAddress(
                email=settings.default_from_email, name=settings.default_from_name
            ),
            "reply_to": message.reply_to
            or (
                EmailAddress(email=settings.reply_to_email)
                if settings.reply_to_email is not None
                else None
            ),
        }
    )
