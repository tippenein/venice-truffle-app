"""Unit tests for the Venice client, the attestation parser and the gate checker.

No network. The client's transport is injected, so every assertion is about
what the client actually sends and how it parses what comes back.
"""

from __future__ import annotations

import pytest

from conftest import FakeTransport, make_response, ATTESTATION_BODY
from venice_client import VeniceApiError, VeniceClient
import foreground

pytestmark = pytest.mark.asyncio

KEY = "test-key"


def client(transport) -> VeniceClient:
    return VeniceClient(api_key=KEY, transport=transport)


# --- key validation ----------------------------------------------------

async def test_verify_hits_rate_limits_not_models(transport):
    ok, message = await client(transport).verify()
    assert ok is True
    assert [c["path"] for c in transport.calls] == ["/api_keys/rate_limits"]
    assert "tier-2" in message and "41.25" in message


async def test_verify_reports_auth_failure(transport):
    bad = FakeTransport({"GET /api_keys/rate_limits": make_response(
        {"error": {"code": "UNAUTHORIZED"}}, status=401)})
    ok, message = await client(bad).verify()
    assert ok is False
    assert "rejected" in message
    assert [c["path"] for c in bad.calls] == ["/api_keys/rate_limits"]


async def test_rate_limits_shape(transport):
    data = await client(transport).rate_limits()
    assert data["accessPermitted"] is True
    assert data["apiTier"]["id"] == "tier-2"
    assert data["balances"] == {"USD": 41.25}
    assert len(data["rateLimits"]) == 2


# --- models ------------------------------------------------------------

async def test_models_reports_capability_flags(transport):
    models = await client(transport).models("text")
    assert [m["id"] for m in models] == ["e2ee-glm-5-3-flash", "glm-4.6"]
    assert models[0]["model_spec"]["capabilities"]["supportsTeeAttestation"] is True


# --- chat --------------------------------------------------------------

async def test_chat_carries_usage_and_balance(transport):
    body, balance = await client(transport).chat(
        [{"role": "user", "content": "hi"}], "e2ee-glm-5-3-flash")
    assert body["id"] == "chatcmpl-abc123"
    assert balance["x-venice-balance-usd"] == "40.9"
    assert transport.calls[0]["headers"]["Authorization"] == f"Bearer {KEY}"


async def test_retryable_on_429(transport):
    rate = FakeTransport({"POST /chat/completions": make_response(
        {"error": {"code": "RATE_LIMIT_EXCEEDED"}}, status=429,
        headers={"retry-after": "7"})})
    with pytest.raises(VeniceApiError) as exc:
        await client(rate).chat([{"role": "user", "content": "hi"}], "glm-4.6")
    assert exc.value.retryable is True
    assert exc.value.retry_after_seconds == 7


# --- attestation -------------------------------------------------------

async def test_attestation_needs_no_key(transport):
    report = await client(transport).tee_attestation("e2ee-glm-5-3-flash", "n-SENT")
    call = transport.calls[0]
    assert call["headers"] == {"Accept": "application/json"}
    assert "Authorization" not in call["headers"]
    assert call["params"] == {"model": "e2ee-glm-5-3-flash", "nonce": "n-SENT"}
    assert report["signing_address"] == "0xAbCd"


async def test_attestation_freshness_reads_live_field_names():
    # live report names them signing_public_key / request_nonce, not the docs' names
    assert foreground.attestation_is_fresh(ATTESTATION_BODY.json(), "n-SENT") is True
    assert foreground.attestation_is_fresh({"nonce": "n-SENT"}, "n-SENT") is True
    assert foreground.attestation_is_fresh({"request_nonce": "other"}, "n-SENT") is False
    assert foreground.read_attestation_key(ATTESTATION_BODY.json()) == "MFkw..."
    assert foreground.read_attestation_key({}) == ""


async def test_summarize_flags_missing_verified():
    summary = foreground.summarize_attestation(ATTESTATION_BODY.json(), "n-SENT")
    assert summary["verified"] is None          # no verified field in the live report
    assert summary["nonce_fresh"] is True
    assert summary["signing_key_present"] is True
    assert summary["intel_quote_present"] is True


async def test_nonce_is_32_bytes_hex():
    assert len(foreground.new_nonce()) == 64
    assert all(c in "0123456789abcdef" for c in foreground.new_nonce())


async def test_signature_is_authenticated(transport):
    sig = await client(transport).tee_signature("e2ee-glm-5-3-flash", "chatcmpl-abc123")
    call = transport.calls[0]
    assert call["headers"]["Authorization"] == f"Bearer {KEY}"
    assert sig["verified"] is True


# --- checker prompt / answer parsing ------------------------------------

def test_checker_prompt_names_the_pinned_rubric():
    prompt = foreground.build_checker_prompt({
        "verdict": "PASS", "session_id": "bot-1", "rubric_sha": "sha-abc",
        "rubric_json": '{"checks":["py_compile"]}',
        "checks": [{"name": "results json", "rc": 0, "expected_rc": 0, "passed": True}],
        "diff": {"commits": 1, "insertions": 4, "vacuous": False}})
    assert "sha-abc" in prompt
    assert "PASS" in prompt
    assert "vacuous" in prompt


def test_checker_prompt_marks_unrecorded_sha():
    assert "not recorded" in foreground.build_checker_prompt({"verdict": "FAIL"})


def test_answer_parsing_survives_drift():
    assert foreground.parse_checker_answer(
        "JUDGEMENT: disagree\nCONFIDENCE: low, the diff is empty\n"
        "VACUOUS: yes\nMISSES: dtype drift") == {
        "judgement": "disagree", "confidence": "low, the diff is empty",
        "vacuous": "yes", "misses": "dtype drift"}
    # a model that never labels anything returns empty fields, not a crash
    assert foreground.parse_checker_answer("looks fine to me") == {
        "judgement": "", "confidence": "", "vacuous": "", "misses": ""}