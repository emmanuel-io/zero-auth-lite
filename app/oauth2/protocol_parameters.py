"""OAuth2 request checks that require access to raw parameter multiplicity."""

from collections import Counter

from fastapi import Request

from app.oauth2.error_codes import OAuth2ErrorCode
from app.oauth2.errors import OAuth2ProtocolError


FORM_CONTENT_TYPES = frozenset(
    {
        "application/x-www-form-urlencoded",
        "multipart/form-data",
    }
)


def _check_parameters(items: list[tuple[str, object]]) -> None:
    """Reject duplicate names and empty targets before FastAPI drops empty forms."""
    counts = Counter(name for name, _value in items)
    if counts["resource"] > 1 or ("resource", "") in items:
        raise OAuth2ProtocolError(error=OAuth2ErrorCode.INVALID_TARGET)
    if any(count > 1 for count in counts.values()):
        raise OAuth2ProtocolError(error=OAuth2ErrorCode.INVALID_REQUEST)


async def reject_repeated_protocol_parameters(request: Request) -> None:
    """Reject ambiguous repeated OAuth2 query or form parameters."""
    _check_parameters(list(request.query_params.multi_items()))

    content_type = request.headers.get("content-type", "").partition(";")[0].strip()
    if content_type not in FORM_CONTENT_TYPES:
        return
    form = await request.form()
    _check_parameters(list(form.multi_items()))
