"""Regression tests for secret-bearing OPNsense search responses."""

from copy import deepcopy

from mcp_opnsense.redaction import redact_credentials


def test_search_results_redact_nested_credentials_without_mutation():
    response = {"rows": [{"name": "vpn-server", "prv_payload": "private key",
                          "crt_payload": "public certificate"},
                         {"name": "user", "password": "hash", "%apikeys": "token",
                          "nested": {"privkey": "wg key", "pubkey": "public"}}]}
    original = deepcopy(response)
    clean = redact_credentials(response)
    assert clean["rows"][0]["prv_payload"] == "[REDACTED]"
    assert clean["rows"][0]["crt_payload"] == "public certificate"
    assert clean["rows"][1]["password"] == "[REDACTED]"
    assert clean["rows"][1]["%apikeys"] == "[REDACTED]"
    assert clean["rows"][1]["nested"] == {"privkey": "[REDACTED]", "pubkey": "public"}
    assert response == original
