"""Settings-driven composition for management browser routes."""

from fastapi import HTTPException, status


async def management_page_not_found(unmatched_path: str) -> None:
    """Raise an HTML-classified 404 for an unmatched management URL."""
    del unmatched_path
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
