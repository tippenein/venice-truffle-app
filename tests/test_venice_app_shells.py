"""App-shell tests: drive the registered foreground tools through AppHarness.

The client is built inside each handler, so the shell test patches the client
factory once and every tool runs against the same fake transport.
"""

from __future__ import annotations

import pytest

from conftest import FakeTransport, make_response
from venice_client import VeniceClient
import foreground
from truffile.app_runtime import AppHarness


@pytest.fixture
def shell(monkeypatch, transport):
    # The enclave echoes the nonce we sent, so the attestation route has to
    # build its body from the request rather than from a canned blob.
    live = FakeTransport(
        transport._responses,
        responders={"GET /tee/attestation": lambda m, p, params, j, h: make_response(
            {"model_name": params["model"], "signing_address": "0xAbCd",
             "signing_algo": "ecdsa", "signing_public_key": "MFkw...",
             "request_nonce": params["nonce"], "intel_quote": "deadbeef"})},
    )
    monkeypatch.setattr(
        foreground, "_client",
        lambda: VeniceClient(api_key="test-key", transport=live))
    return AppHarness(fg_app=foreground.app), live


def result_of(harness_result, tool_name):
    for call in harness_result.tool_calls:
        if call["tool"] == tool_name:
            return call["result"]
    raise AssertionError(f"{tool_name} was not called")


async def test_all_eight_tools_are_registered(shell):
    harness, _ = shell
    names = {t["function"]["name"] for t in harness._fg_app.openai_tools()}
    assert names == {"list_models", "chat_external", "generate_image", "web_search",
                     "web_scrape", "check_limits_and_balance", "tee_attestation",
                     "fleet_gate_check"}


async def test_list_models_shell(shell):
    harness, _ = shell
    res = await harness.run_fg(calls=[("list_models", {"model_type": "text",
                                                       "only_tee": True})])
    assert res.success is True
    payload = result_of(res, "list_models")
    assert payload["status"] == "success"
    assert [m["id"] for m in payload["models"]] == ["e2ee-glm-5-3-flash"]


async def test_check_limits_shell(shell):
    harness, transport = shell
    res = await harness.run_fg(calls=[("check_limits_and_balance", {})])
    payload = result_of(res, "check_limits_and_balance")
    assert payload["tier"] == "tier-2"
    assert payload["balances"] == {"USD": 41.25}
    assert payload["key_hint"] == "te***"  # mask_key keeps 2 chars for keys of 8 or fewer
    assert transport.calls[0]["path"] == "/api_keys/rate_limits"


async def test_tee_attestation_shell(shell):
    harness, transport = shell
    res = await harness.run_fg(calls=[("tee_attestation",
                                      {"model": "e2ee-glm-5-3-flash"})])
    payload = result_of(res, "tee_attestation")
    assert payload["summary"]["signing_address"] == "0xAbCd"
    assert payload["summary"]["nonce_fresh"] is True   # generated nonce echoed back
    assert "Authorization" not in transport.calls[0]["headers"]
    # the app generates the nonce; a caller cannot supply one and replay a report
    assert len(payload["nonce"]) == 64
    assert all(c in "0123456789abcdef" for c in payload["nonce"])


async def test_fleet_gate_check_shell_agrees_and_attests(shell):
    harness, transport = shell
    res = await harness.run_fg(calls=[("fleet_gate_check", {
        "session_id": "bot-20261127-164518",
        "verdict": "PASS",
        "rubric_json": '{"checks":["py_compile","pipeline run","results json"]}',
        "rubric_sha": "sha-pin",
        "checks": [{"name": "results json", "rc": 0, "expected_rc": 0, "passed": True}],
        "diff": {"commits": 1, "insertions": 4, "deletions": 0, "vacuous": False},
    })])
    assert res.success is True
    payload = result_of(res, "fleet_gate_check")
    assert payload["status"] == "success"
    assert payload["agrees"] is True
    assert payload["external_verdict"]["misses"] == "dtype drift, silent file writes"
    assert payload["rubric_sha"] == "sha-pin"
    assert payload["attestation"]["nonce_fresh"] is True
    assert payload["signature"]["verified"] is True
    assert payload["checker"]["request_id"] == "chatcmpl-abc123"
    # attestation first (no key), then the chat, then the signature (key)
    paths = [c["path"] for c in transport.calls]
    assert paths == ["/tee/attestation", "/chat/completions", "/tee/signature"]
    assert "the reviewer judged the rubric" in payload["limit"]


async def test_fleet_gate_check_reports_call_failure(shell, monkeypatch):
    harness, _ = shell
    from conftest import make_response
    bad = FakeTransport({"POST /chat/completions": make_response(
        {"error": {"code": "INSUFFICIENT_BALANCE"}}, status=402)})
    monkeypatch.setattr(foreground, "_client",
                        lambda: VeniceClient(api_key="test-key", transport=bad))
    res = await harness.run_fg(calls=[("fleet_gate_check", {
        "session_id": "bot-1", "verdict": "PASS", "rubric_json": "{}",
        "checks": [], "diff": {}})])
    payload = result_of(res, "fleet_gate_check")
    assert payload["status"] == "error"
    assert "external gate check failed" in payload["message"]
    assert "spend limit" in payload["message"]


async def test_fleet_gate_check_no_verdict_is_not_a_disagreement(shell, monkeypatch):
    harness, _ = shell
    drifted = FakeTransport({"POST /chat/completions": make_response(
        {"id": "chatcmpl-drift",
         "choices": [{"message": {"content": "looks fine to me"}}]})})
    monkeypatch.setattr(foreground, "_client",
                        lambda: VeniceClient(api_key="test-key", transport=drifted))
    res = await harness.run_fg(calls=[("fleet_gate_check", {
        "session_id": "bot-2", "verdict": "PASS", "rubric_json": "{}",
        "checks": [], "diff": {}})])
    payload = result_of(res, "fleet_gate_check")
    assert payload["status"] == "success"
    # an unparsed answer must not come back as a verdict of disagreement
    assert payload["verdict_state"] == "no_verdict"
    assert payload["agrees"] is None
    assert "no parseable judgement" in payload["message"]


async def test_verify_entrypoint_reports_success(shell):
    harness, transport = shell
    ok, message = await foreground.verify()
    assert ok is True
    assert "tier-2" in message

async def test_generate_image_and_search_shell(shell):
    harness, transport = shell
    res = await harness.run_fg(calls=[
        ("generate_image", {"prompt": "a glowing orb"}),
        ("web_search", {"query": "TDX quote verification", "limit": 3}),
        ("web_scrape", {"url": "https://docs.venice.ai/"}),
    ])
    assert res.success is True
    assert result_of(res, "generate_image")["status"] == "success"
    assert result_of(res, "web_search")["results"][0]["url"] == "https://x"
    assert result_of(res, "web_scrape")["content"] == "page body"
    assert [c["path"] for c in transport.calls] == [
        "/image/generate", "/augment/search", "/augment/scrape"]
