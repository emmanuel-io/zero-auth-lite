"""Drive Zero Auth Lite's existing operator forms in the local HTTPS lab."""

import re

from prepare import ISSUER


def submit(client, path, fields, *, form_path=None):
    """Submit the existing operator form with its browser CSRF token."""
    page = client.get(form_path or path).raise_for_status().text
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page)[1]
    reply = client.post(
        path, headers={"Origin": ISSUER}, data={"csrf_token": csrf, **fields}
    )
    if reply.status_code != 303:
        raise RuntimeError("The operator form was rejected")


def register_resource(client, scopes):
    """Prove that the enabled application can be configured without restarting."""
    resource = ISSUER + "/mcp"
    if client.get(resource).status_code != 503:
        raise RuntimeError("Expected the unregistered resource diagnostic")
    registry = "/management/operator/oauth2/resources"
    submit(
        client,
        registry,
        {"uri": resource, "scopes": " ".join(scopes), "is_active": "true"},
    )
    page = client.get(registry).raise_for_status().text
    resource_id = re.search(r"<code>([a-f0-9-]+)</code>", page)[1]
    return resource_id
