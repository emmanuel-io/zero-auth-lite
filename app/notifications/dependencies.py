"""FastAPI dependencies for authentication notifications."""

from typing import Annotated

from fastapi import Depends

from app.db.dependencies import DbSessionDep
from app.notifications.protocols import NotificationPublisher
from app.notifications.publisher import NotificationOutboxPublisher


def get_notification_publisher(
    db_session: DbSessionDep,
) -> NotificationPublisher:
    """Provide an outbox publisher bound to the request transaction."""
    return NotificationOutboxPublisher(db_session)


NotificationPublisherDep = Annotated[
    NotificationPublisher, Depends(get_notification_publisher)
]
