"""Branch tests for OAuth2 client policy decisions."""

from unittest.mock import Mock

import pytest
from app.oauth2.clients.access import (
    OAuth2ClientMachineOrganizationAccess,
    OAuth2ClientUserOrganizationAccess,
)
from app.oauth2.clients.management.errors import (
    InvalidOAuth2ClientPayloadError,
    OAuth2ClientManagementErrorReason,
)
from app.oauth2.clients.management.machine_organization_access import (
    OAuth2ClientMachineOrganizationAccessService,
)
from app.oauth2.clients.management.policy import OAuth2ClientPolicy
from app.oauth2.clients.management.user_organization_policy import (
    user_organization_policy_narrowed,
)
from app.oauth2.grants.types import OAuth2GrantType
from app.oauth2.settings import OAuth2Settings


pytestmark = pytest.mark.integration


@pytest.mark.parametrize(
    ("grant_types", "redirect_uris", "confidential", "consent"),
    [
        ([], [], True, True),
        (["unknown"], [], True, True),
        ([OAuth2GrantType.AUTHORIZATION_CODE], [], True, True),
        ([OAuth2GrantType.CLIENT_CREDENTIALS], [], False, True),
        ([OAuth2GrantType.REFRESH_TOKEN], [], True, True),
        (
            [OAuth2GrantType.AUTHORIZATION_CODE],
            ["https://client.example/callback"],
            False,
            False,
        ),
        (
            [OAuth2GrantType.AUTHORIZATION_CODE],
            ["https://client.example/callback#fragment"],
            True,
            True,
        ),
        (
            [OAuth2GrantType.AUTHORIZATION_CODE],
            ["http://client.example/callback"],
            True,
            True,
        ),
        (
            [OAuth2GrantType.AUTHORIZATION_CODE],
            ["https://client.example/callback", "https://client.example/callback"],
            True,
            True,
        ),
    ],
)
def test_client_policy_rejects_each_invalid_configuration(
    grant_types: list[str],
    redirect_uris: list[str],
    confidential: bool,  # noqa: FBT001
    consent: bool,  # noqa: FBT001
) -> None:
    """Cover each client-policy rejection independently."""
    policy = OAuth2ClientPolicy(
        OAuth2Settings(
            authorization_code_enabled=True,
            client_credentials_enabled=True,
            refresh_token_enabled=True,
        )
    )
    with pytest.raises(InvalidOAuth2ClientPayloadError):
        policy.validate(
            grant_types=grant_types,
            redirect_uris=redirect_uris,
            is_confidential=confidential,
            requires_consent=consent,
        )


def test_client_policy_accepts_each_supported_flow() -> None:
    """Accept a composable authorization-code and refresh configuration."""
    OAuth2ClientPolicy(
        OAuth2Settings(
            authorization_code_enabled=True,
            refresh_token_enabled=True,
        )
    ).validate(
        grant_types=[
            OAuth2GrantType.AUTHORIZATION_CODE,
            OAuth2GrantType.REFRESH_TOKEN,
        ],
        redirect_uris=["https://client.example/callback"],
        is_confidential=True,
        requires_consent=True,
    )


def test_client_policy_rejects_encoded_callback_parameter() -> None:
    """The service also protects registrations from non-JSON transports."""
    with pytest.raises(InvalidOAuth2ClientPayloadError) as caught:
        OAuth2ClientPolicy(OAuth2Settings()).validate(
            grant_types=["authorization_code"],
            redirect_uris=["https://client.example/callback?x=1&%69ss="],
            is_confidential=False,
            requires_consent=True,
        )
    assert (
        caught.value.reason
        is OAuth2ClientManagementErrorReason.REDIRECT_URI_RESERVED_PARAMETER
    )


def test_client_policy_keeps_reason_and_context_separate() -> None:
    """Keep diagnostic grant names out of the stable publishable reason."""
    policy = OAuth2ClientPolicy(OAuth2Settings())

    with pytest.raises(InvalidOAuth2ClientPayloadError) as caught:
        policy.validate(
            grant_types=["unknown_b", "unknown_a"],
            redirect_uris=[],
            is_confidential=True,
            requires_consent=True,
        )

    assert (
        caught.value.reason is OAuth2ClientManagementErrorReason.UNSUPPORTED_GRANT_TYPES
    )
    assert caught.value.context == ("unknown_a", "unknown_b")


@pytest.mark.parametrize("message", [None, "private redirect parser detail"])
def test_untyped_redirect_validation_errors_remain_private(
    monkeypatch: pytest.MonkeyPatch, message: str | None
) -> None:
    """Preserve private diagnostics separately from public validation reasons."""
    failure = ValueError() if message is None else ValueError(message)
    monkeypatch.setattr(
        "app.oauth2.clients.management.policy.validate_redirect_uris",
        Mock(side_effect=failure),
    )
    with pytest.raises(InvalidOAuth2ClientPayloadError) as caught:
        OAuth2ClientPolicy(OAuth2Settings()).validate(
            grant_types=["authorization_code"],
            redirect_uris=[],
            is_confidential=True,
            requires_consent=True,
        )
    assert caught.value.reason is None
    assert caught.value.diagnostic == str(failure)


def test_disabled_client_grants_are_reported_explicitly() -> None:
    """Client registration must respect the server's enabled grant subset."""
    with pytest.raises(InvalidOAuth2ClientPayloadError) as caught:
        OAuth2ClientPolicy(OAuth2Settings(client_credentials_enabled=False)).validate(
            grant_types=["client_credentials"],
            redirect_uris=[],
            is_confidential=True,
            requires_consent=False,
        )
    assert caught.value.reason is OAuth2ClientManagementErrorReason.DISABLED_GRANT_TYPES


@pytest.mark.parametrize(
    ("before", "after", "previous", "current", "narrowed"),
    [
        ("unrestricted", "unrestricted", set(), set(), False),
        ("unrestricted", "selected", set(), {1}, True),
        ("selected", "unrestricted", {1}, set(), False),
        ("selected", "selected", {1}, {1, 2}, False),
        ("selected", "single", {1, 2}, {1}, True),
    ],
)
def test_user_organization_policy_detects_only_removed_authority(
    before: str, after: str, previous: set[int], current: set[int], *, narrowed: bool
) -> None:
    """Extensions preserve sessions while restrictions require revocation."""
    assert (
        user_organization_policy_narrowed(
            previous_mode=OAuth2ClientUserOrganizationAccess(before),
            current_mode=OAuth2ClientUserOrganizationAccess(after),
            previous_organization_ids=previous,
            current_organization_ids=current,
        )
        is narrowed
    )


@pytest.mark.parametrize(
    ("before", "after", "previous", "current", "narrowed"),
    [
        ("none", "selected", set(), {1}, False),
        ("selected", "none", {1}, set(), True),
        ("unrestricted", "selected", set(), {1}, True),
        ("selected", "unrestricted", {1}, set(), False),
        ("selected", "selected", {1}, {1, 2}, False),
        ("selected", "single", {1, 2}, {1}, True),
    ],
)
def test_machine_organization_policy_detects_removed_authority(
    before: str, after: str, previous: set[int], current: set[int], *, narrowed: bool
) -> None:
    """Require token-family revocation exactly when machine authority narrows."""
    assert (
        OAuth2ClientMachineOrganizationAccessService._policy_narrowed(  # noqa: SLF001
            previous_mode=OAuth2ClientMachineOrganizationAccess(before),
            current_mode=OAuth2ClientMachineOrganizationAccess(after),
            previous_organization_ids=previous,
            current_organization_ids=current,
        )
        is narrowed
    )
