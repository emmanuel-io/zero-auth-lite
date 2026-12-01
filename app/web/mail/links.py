"""Extract explicit workflow links without rendering or fetching message HTML."""

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlsplit

from app.settings.ui import ASCII_CONTROL_LIMIT, ASCII_DELETE, UIURLs


TEXT_URL = re.compile(r"(?<![\w:])https?://[^\s<>\"'()]+")


@dataclass(frozen=True, slots=True)
class WorkflowLink:
    """A configured workflow destination with its original query intact."""

    label: str
    url: str


class _AnchorParser(HTMLParser):
    """Read href attributes as data; no HTML is inserted into the application."""

    def __init__(self) -> None:
        """Initialize an empty list of candidate anchor destinations."""
        super().__init__(convert_charrefs=True)
        self.urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Collect anchor attributes without treating any markup as executable."""
        if tag == "a":
            self.urls.extend(
                value for name, value in attrs if name == "href" and value is not None
            )


def _destination(url: str) -> tuple[str, str, int, str] | None:
    """Reject browser URL ambiguities and return an exact HTTP(S) destination."""
    if (
        not url
        or "\\" in url
        or any(
            character.isspace()
            or ord(character) < ASCII_CONTROL_LIMIT
            or ord(character) == ASCII_DELETE
            for character in url
        )
    ):
        return None
    try:
        parsed = urlsplit(url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
            or "%" in parsed.netloc
        ):
            return None
        return (
            parsed.scheme,
            parsed.hostname.lower(),
            parsed.port
            if parsed.port is not None
            else (443 if parsed.scheme == "https" else 80),
            parsed.path,
        )
    except ValueError:
        return None


def workflow_links(
    text_body: str | None, html_body: str | None, urls: UIURLs
) -> list[WorkflowLink]:
    """Allow only exact configured workflow origins/paths with one nonempty token.

    Parsing never validates or consumes the workflow token. Confirmation remains
    owned by the normal top-level workflow page and its existing identity logic.
    """
    destinations = (
        (urls.verification, "Verify email or confirm email change"),
        (urls.password_reset, "Reset password"),
        (urls.invitation, "Accept invitation"),
    )
    parser = _AnchorParser()
    try:
        parser.feed(html_body or "")
        parser.close()
    except (AssertionError, ValueError):
        # Malformed HTML must remain inspectable as escaped source. Text links
        # still work even when the standard-library parser rejects a declaration.
        parser.urls.clear()
    candidates = [*TEXT_URL.findall(text_body or ""), *parser.urls]
    result = []
    seen: set[str] = set()
    for candidate in candidates:
        destination = _destination(candidate)
        if destination is None or candidate in seen:
            continue
        tokens = parse_qs(urlsplit(candidate).query, keep_blank_values=True).get(
            "token", []
        )
        if len(tokens) != 1 or not tokens[0]:
            continue
        for configured_url, label in destinations:
            if destination == _destination(configured_url):
                result.append(WorkflowLink(label=label, url=candidate))
                seen.add(candidate)
                break
    return result
