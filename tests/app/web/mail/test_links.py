"""Workflow link extraction and exact configured destination policy."""

import pytest
from app.settings.ui import UIURLs
from app.web.mail.links import workflow_links


pytestmark = pytest.mark.unit
URLS = UIURLs(
    verification="https://auth.example/verify-email",
    password_reset="https://auth.example/reset-password",  # noqa: S106
    invitation="https://auth.example/accept-invite",
)


@pytest.mark.parametrize("path", ["verify-email", "reset-password", "accept-invite"])
def test_rendered_links_keep_queries_and_decode_html_attributes(path: str) -> None:
    """Keep a real query intact and deduplicate matching text/HTML alternatives."""
    url = f"https://auth.example/{path}?token=a_b-c&context=x%2By"
    links = workflow_links(
        url, f'<a href="{url.replace("&", "&amp;")}">Continue</a>', URLS
    )
    assert len(links) == 1
    assert links[0].url == url
    assert links[0].label


@pytest.mark.parametrize(
    "url",
    [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "javascript:https://auth.example/verify-email?token=x",
        "//auth.example/verify-email?token=x",
        "/verify-email?token=x",
        "https://evil.example/verify-email?token=x",
        "http://auth.example/verify-email?token=x",
        "https://auth.example:444/verify-email?token=x",
        "https://auth.example:0/verify-email?token=x",
        "https://auth.example.evil/verify-email?token=x",
        "https://auth.example@evil.example/verify-email?token=x",
        "https://user@auth.example/verify-email?token=x",
        "https://auth.example/management?token=x",
        "https://auth.example/verify-email/extra?token=x",
        "https://auth.example/%76erify-email?token=x",
        "https://auth.example/../verify-email?token=x",
        "https://auth.example/verify-email?token=x#fragment",
        "https://auth.example/verify-email",
        "https://auth.example/verify-email?token=",
        "https://auth.example/verify-email?token=a&token=b",
        "https://auth.example\\@evil.example/verify-email?token=x",
        "https://%61uth.example/verify-email?token=x",
        "https://auth.example:invalid/verify-email?token=x",
        "https://[broken/verify-email?token=x",
        "https://auth.example/verify-email?token=x\n",
        "https://auth.example/verify-email?token=x\x7f",
        "https://auth.example/verify-email?token=x\x00",
    ],
)
def test_unsafe_or_unconfigured_href_is_not_clickable(url: str) -> None:
    """Never promote unsafe attributes, different origins or ambiguous destinations."""
    assert workflow_links(None, f'<a href="{url}">Unsafe</a>', URLS) == []


def test_html_only_message_supports_explicit_links_without_remote_resources() -> None:
    """Inspect href data without loading scripts, images, forms or stylesheet URLs."""
    html = """<script src="https://evil.example/script.js"></script>
    <img src="https://evil.example/pixel.png">
    <a href="https://auth.example:443/verify-email?token=real">Verify</a>"""
    links = workflow_links(None, html, URLS)
    assert [link.url for link in links] == [
        "https://auth.example:443/verify-email?token=real"
    ]
    assert workflow_links(None, None, URLS) == []


def test_destinations_follow_explicit_workflow_configuration() -> None:
    """Honor configured external frontends without trusting the incoming Host header."""
    urls = UIURLs(verification="https://frontend.example/custom-verification")
    url = "https://frontend.example/custom-verification?token=real"
    assert workflow_links(url, None, urls)[0].url == url
    assert (
        workflow_links("https://frontend.example/verify-email?token=x", None, urls)
        == []
    )


def test_malformed_html_remains_inspectable_with_plain_text_links() -> None:
    """Fall back to rendered text when an unsupported HTML declaration is malformed."""
    url = "https://auth.example/verify-email?token=real"
    assert [link.url for link in workflow_links(url, "<![broken]>", URLS)] == [url]
    assert workflow_links(None, "<![broken]>", URLS) == []
