"""Standalone Venice key check: verify_venice_api_key(api_key) -> (bool, str).

Kept separate from the client so the manifest validator and the tests can call
it without importing the foreground app. /models returns 200 for a bad key, so
this hits /api_keys/rate_limits, which authenticates and also carries the tier,
the balance and the per-model rate limits.
"""

from __future__ import annotations

import asyncio

from venice_client import VeniceClient


def verify_venice_api_key(api_key: str) -> tuple[bool, str]:
    if not (api_key or "").strip():
        return False, "Venice API key is empty"
    client = VeniceClient(api_key=api_key.strip())
    try:
        ok, message = asyncio.run(client.verify())
    except Exception as exc:  # noqa: BLE001
        return False, f"Venice verification raised: {exc}"
    finally:
        asyncio.run(client.close())
    return ok, message


if __name__ == "__main__":
    import os

    key = os.environ.get("VENICE_API_KEY", "")
    passed, message = verify_venice_api_key(key)
    print(message)
    raise SystemExit(0 if passed else 1)
