"""OpenAPI normalization leaves non-operation and reference objects intact."""

from typing import Any

import pytest
from app.core.openapi import document_request_id_response_header
from app.openapi import _operations


pytestmark = pytest.mark.unit


def test_request_id_headers_skip_metadata_and_references() -> None:
    """Only concrete responses receive response-header declarations."""
    reference = {"$ref": "#/components/responses/Shared"}
    response = {"description": "OK"}
    schema: dict[str, Any] = {
        "paths": {
            "/metadata": [],
            "/example": {
                "summary": "A path summary",
                "get": {
                    "responses": {"200": response, "404": reference, "500": "invalid"}
                },
            },
        }
    }
    document_request_id_response_header(schema)
    assert "X-Request-ID" in response["headers"]
    assert reference == {"$ref": "#/components/responses/Shared"}
    assert _operations(schema) == [schema["paths"]["/example"]["get"]]
