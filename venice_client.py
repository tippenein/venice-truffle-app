"""Venice API client with injectable auth and transport.

The transport is a constructor argument so tests can pass a fake without any
network. The default transport is stdlib urllib run off the event loop, so the
app has no third-party dependency.

Key design point: `verify()` hits GET /api_keys/rate_limits, NOT GET /models.
/models returns 200 with a bad key, so it cannot validate anything.
/api_keys/rate_limits authenticates, and it also carries the balance and the
per-model rate limits, so it does double duty for check_limits_and_balance.
"""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

import venice_common as common


class Response:
    """Minimal response object the client and tests both understand."""

    def __init__(self, status_code: int, headers: dict[str, str], content: bytes) -> None:
        self.status_code = status_code
        self.headers = headers
        self.content = content

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        try:
            return json.loads(self.text)
        except (ValueError, json.JSONDecodeError):
            return None


class StdlibTransport:
    """Default transport: stdlib urllib, off the event loop."""

    def __init__(self, timeout: float = 120.0) -> None:
        self._timeout = timeout

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: Optional[dict[str, Any]] = None,
        json: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> Response:
        return await asyncio.to_thread(
            self._request, method, url, params, json, headers
        )

    def _request(
        self,
        method: str,
        url: str,
        params: Optional[dict[str, Any]],
        json: Optional[dict[str, Any]],
        headers: Optional[dict[str, str]],
    ) -> Response:
        if params:
            url = f"{url}?{urllib.parse.urlencode(params, doseq=True)}"
        body = None
        if json is not None:
            body = json.dumps(json).encode("utf-8")
        request = urllib.request.Request(url, method=method, data=body,
                                       headers=dict(headers or {}))
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as resp:
                return Response(resp.status, dict(resp.headers), resp.read())
        except urllib.error.HTTPError as exc:
            try:
                payload = exc.read()
            except Exception:  # noqa: BLE001 - body may already be consumed
                payload = b""
            return Response(exc.code, dict(exc.headers or {}), payload)
        except urllib.error.URLError as exc:
            raise VeniceApiError(
                f"Venice transport error: {exc}",
                status_code=None,
                error_code="TRANSPORT_ERROR",
                raw=str(exc),
            ) from exc

    async def close(self) -> None:
        return None


class VeniceApiError(RuntimeError):
    """Typed Venice failure carrying status, error code and retry guidance."""

    def __init__(
        self,
        message: str,
        *,
        status_code: Optional[int] = None,
        error_code: str = "",
        raw: str = "",
        retry_after_seconds: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.raw = raw
        self.retry_after_seconds = retry_after_seconds
        self.retryable = common.is_retryable(status_code, error_code)


class VeniceClient:
    def __init__(
        self,
        api_key: Optional[str] = None,
        *,
        base_url: str = common.BASE_URL,
        transport: Optional[Any] = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else common.read_api_key()
        self.base_url = base_url.rstrip("/")
        self.transport = transport if transport is not None else StdlibTransport()

    @property
    def masked_api_key(self) -> str:
        return common.mask_key(self.api_key)

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[dict[str, Any]] = None,
        payload: Optional[dict[str, Any]] = None,
    ) -> Response:
        response = await self.transport.request(
            method,
            f"{self.base_url}{path}",
            params=params,
            json=payload,
            headers=self._headers(),
        )
        status = getattr(response, "status_code", 0)
        if status in common.AUTH_STATUSES:
            code = common.error_code_from_payload(response.json())
            raise VeniceApiError(
                f"Venice auth failed ({status})",
                status_code=status,
                error_code=code,
                raw=response.text[:500],
            )
        if status >= 400:
            code = common.error_code_from_payload(response.json())
            if status == 402 or code in common.SPEND_CODES:
                raise VeniceApiError(
                    f"Venice spend limit ({status}) {code}".strip(),
                    status_code=status,
                    error_code=code,
                    raw=response.text[:500],
                    retry_after_seconds=common.parse_retry_after_seconds(response),
                )
            raise VeniceApiError(
                f"Venice request failed ({status}) {code}".strip(),
                status_code=status,
                error_code=code,
                raw=response.text[:500],
                retry_after_seconds=common.parse_retry_after_seconds(response),
            )
        return response

    # --- validation ---------------------------------------------------------

    async def rate_limits(self) -> dict[str, Any]:
        """GET /api_keys/rate_limits. Works with an inference key.

        Returns the whole `data` object: accessPermitted, apiTier, balances,
        keyExpiration, and rateLimits[] with one entry per model.
        """
        response = await self._request("GET", "/api_keys/rate_limits")
        payload = response.json() or {}
        data = payload.get("data") if isinstance(payload, dict) else None
        return data if isinstance(data, dict) else {}

    async def verify(self) -> tuple[bool, str]:
        """Validate the key. /models returns 200 on a bad key, so do not use it."""
        try:
            data = await self.rate_limits()
        except VeniceApiError as exc:
            return False, f"Venice key rejected: {exc} (status={exc.status_code})"
        except Exception as exc:  # noqa: BLE001
            return False, f"Venice verification failed: {exc}"

        if not data.get("accessPermitted", False):
            return False, "Venice key accepted but accessPermitted is false"

        balances = data.get("balances") or {}
        tier = (data.get("apiTier") or {}).get("id", "unknown")
        models = len(data.get("rateLimits") or [])
        usd = balances.get("USD")
        return True, (
            f"Venice key valid (tier={tier}, {models} model limits read, "
            f"balance USD={usd}, key={self.masked_api_key})"
        )

    # --- text ---------------------------------------------------------------

    async def models(self, model_type: str = "text") -> list[dict[str, Any]]:
        response = await self._request("GET", "/models", params={"type": model_type})
        payload = response.json() or {}
        data = payload.get("data") if isinstance(payload, dict) else payload
        if isinstance(data, list):
            return [m for m in data if isinstance(m, dict)]
        return []

    async def chat(
        self,
        messages: list[dict[str, str]],
        model: str,
        *,
        venice_parameters: Optional[dict[str, Any]] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        stream: bool = False,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        payload: dict[str, Any] = {"model": model, "messages": messages, "stream": stream}
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if temperature is not None:
            payload["temperature"] = temperature
        if venice_parameters:
            payload["venice_parameters"] = venice_parameters
        response = await self._request("POST", "/chat/completions", payload=payload)
        body = response.json() or {}
        return (body if isinstance(body, dict) else {}), common.balance_from_headers(response)

    # --- media --------------------------------------------------------------

    async def generate_image(
        self, prompt: str, model: str = common.DEFAULT_IMAGE_MODEL,
        **overrides: Any,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        payload: dict[str, Any] = {"model": model, "prompt": prompt}
        payload.update({k: v for k, v in overrides.items() if v is not None})
        response = await self._request("POST", "/image/generate", payload=payload)
        body = response.json() or {}
        return (body if isinstance(body, dict) else {}), common.balance_from_headers(response)

    # --- tools ------------------------------------------------------------

    async def augment_search(self, query: str, limit: int = 10,
                             search_provider: str = "brave") -> dict[str, Any]:
        payload = {"query": query, "limit": limit, "search_provider": search_provider}
        response = await self._request("POST", "/augment/search", payload=payload)
        body = response.json() or {}
        return body if isinstance(body, dict) else {}

    async def augment_scrape(self, url: str) -> dict[str, Any]:
        response = await self._request("POST", "/augment/scrape", payload={"url": url})
        body = response.json() or {}
        return body if isinstance(body, dict) else {}

    # --- TEE attestation --------------------------------------------------
    # The point of these two: a verdict produced by a Venice model can be
    # attributed to a specific hardware enclave rather than to this box.
    # Verified live 2026-12-01: /tee/attestation answers 200 with no
    # Authorization header, so the check needs no key and leaks no key.

    async def tee_attestation(self, model: str, nonce: str) -> dict[str, Any]:
        """GET /tee/attestation?model=&nonce=.

        The nonce must be 32 bytes hex-encoded (64 chars); shorter nonces are
        rejected by some providers. It is echoed back as `request_nonce`, which
        is what makes the report fresh rather than replayed.
        """
        response = await self.transport.request(
            "GET",
            f"{self.base_url}{common.ATTESTATION_PATH}",
            params={"model": model, "nonce": nonce},
            headers={"Accept": "application/json"},
        )
        status = getattr(response, "status_code", 0)
        if status >= 400:
            raise VeniceApiError(
                f"Venice attestation failed ({status})",
                status_code=status,
                error_code=common.error_code_from_payload(response.json()),
                raw=response.text[:500],
            )
        body = response.json() or {}
        return body if isinstance(body, dict) else {}

    async def tee_signature(self, model: str, request_id: str) -> dict[str, Any]:
        """GET /tee/signature?model=&request_id= for a given completion.

        Proves the completion came from the attested enclave. The endpoint is
        authenticated, so it does consume the key.
        """
        response = await self._request(
            "GET",
            common.SIGNATURE_PATH,
            params={"model": model, "request_id": request_id},
        )
        body = response.json() or {}
        return body if isinstance(body, dict) else {}

    async def close(self) -> None:
        close = getattr(self.transport, "close", None)
        if close is None:
            return
        result = close()
        if asyncio.iscoroutine(result):
            await result