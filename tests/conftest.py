"""Test fixtures for the Venice app.

The client takes an injectable transport, so unit tests never touch the network.
The fake here speaks the client's own `Response` shape (status_code, headers,
content) rather than the runtime's FakeHttpResponse, which carries no headers
and would silently drop the balance and retry-after headers we assert on.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Optional

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from venice_client import Response  # noqa: E402


class FakeTransport:
    """Routes `METHOD <path>` to a canned Response and records every call.

    `responders` overrides a route with a callable that sees the request, which
    is what the attestation route needs: the enclave echoes the nonce we sent,
    so a canned body cannot prove freshness for a randomly generated one.
    """

    def __init__(self, responses: Optional[dict[str, Any]] = None,
                 responders: Optional[dict[str, Any]] = None) -> None:
        self._responses = responses or {}
        self._responders = responders or {}
        self.calls: list[dict[str, Any]] = []

    async def request(self, method: str, url: str, *, params=None, json=None,
                      headers=None) -> Response:
        path = url.split("/api/v1", 1)[-1].split("?")[0].rstrip("/") or "/"
        self.calls.append({"method": method.upper(), "path": path,
                           "params": params, "json": json, "headers": headers})
        key = f"{method.upper()} {path}"
        for registered, responder in self._responders.items():
            if key == registered or key.startswith(registered):
                return responder(method, path, params, json, headers)
        for registered, response in self._responses.items():
            if key == registered or key.startswith(registered):
                return response
        raise AssertionError(f"no fake response registered for {key}")

    async def close(self) -> None:
        return None


def make_response(payload: Any, status: int = 200,
                  headers: Optional[dict[str, str]] = None) -> Response:
    return Response(status, headers or {},
                    json.dumps(payload).encode("utf-8"))


RATE_LIMITS_OK = make_response({
    "data": {
        "accessPermitted": True,
        "apiTier": {"id": "tier-2"},
        "balances": {"USD": 41.25},
        "keyExpiration": "2027-01-01T00:00:00Z",
        "rateLimits": [
            {"model": "e2ee-glm-5-3-flash", "requestsPerMinute": 30},
            {"model": "gpt-4o", "requestsPerMinute": 10},
        ],
    }
})

MODELS_BODY = make_response({"data": [
    {"id": "e2ee-glm-5-3-flash", "type": "text", "context_length": 1000000,
     "model_spec": {"name": "GLM 5.3 Flash (private)",
                    "pricing": {"input": {"usd": 0.16}, "output": {"usd": 0.54}},
                    "capabilities": {"supportsTeeAttestation": True,
                                     "supportsE2EE": True,
                                     "supportsFunctionCalling": True,
                                     "supportsReasoning": True}}},
    {"id": "glm-4.6", "type": "text", "context_length": 200000,
     "model_spec": {"name": "GLM 4.6",
                    "pricing": {"input": {"usd": 0.2}, "output": {"usd": 1.0}},
                    "capabilities": {"supportsTeeAttestation": False,
                                     "supportsFunctionCalling": True}}},
]})

CHAT_BODY = make_response(
    {"id": "chatcmpl-abc123",
     "choices": [{"message": {"content": "JUDGEMENT: agree\nCONFIDENCE: high, evidence matches\n"
                                     "VACUOUS: no\nMISSES: dtype drift, silent file writes"}}]},
    headers={"x-venice-balance-usd": "40.9",
             "x-ratelimit-remaining-requests": "29"})

ATTESTATION_BODY = make_response({
    "model_name": "e2ee-glm-5-3-flash",
    "signing_address": "0xAbCd",
    "signing_algo": "ecdsa",
    "signing_public_key": "MFkw...",
    "request_nonce": "n-SENT",
    "intel_quote": "deadbeef",
})

SIGNATURE_BODY = make_response({"signature": "0x123", "verified": True})


@pytest.fixture
def transport() -> FakeTransport:
    return FakeTransport({
        "GET /api_keys/rate_limits": RATE_LIMITS_OK,
        "GET /models": MODELS_BODY,
        "POST /chat/completions": CHAT_BODY,
        "GET /tee/attestation": ATTESTATION_BODY,
        "GET /tee/signature": SIGNATURE_BODY,
        "POST /image/generate": make_response({"data": [{"b64_json": "AAAA"}]}),
        "POST /augment/search": make_response({"results": [{"title": "TDX quotes", "url": "https://x"}]}),
        "POST /augment/scrape": make_response({"content": "page body"}),
    })