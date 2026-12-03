"""Venice foreground app: cloud inference tools plus the fleet gate checker.

Tools are registered at module import with the `@app.tool` decorator, which is
the native shape; only `app.run()` sits behind the `__main__` guard so
firmware's entrypoint probe does not hang. `--verify` checks the key and exits,
which is what the manifest's text-step validator calls.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import secrets
import time
from typing import Any, Optional

from truffile.app_runtime import ForegroundApp, ToolSpec, err, ok
from truffile.app_runtime.icons import phosphor_icon_url

import venice_common as common
import venice_config as config
from venice_client import VeniceApiError, VeniceClient
from tools import TOOLS_BY_NAME

app = ForegroundApp("venice")


def _client() -> VeniceClient:
    return VeniceClient()


def _usage(body: dict[str, Any]) -> dict[str, Any]:
    usage = body.get("usage")
    return usage if isinstance(usage, dict) else {}


def _content(body: dict[str, Any]) -> str:
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices:
        return ""
    first = choices[0] if isinstance(choices[0], dict) else {}
    message = first.get("message")
    if isinstance(message, dict):
        return str(message.get("content") or "")
    return str(first.get("text") or "")


# --- attestation helpers -----------------------------------------------

def new_nonce() -> str:
    """32 bytes, hex-encoded. Shorter nonces are rejected by some providers."""
    return secrets.token_hex(32)


def read_attestation_key(report: dict[str, Any]) -> str:
    for field in common.ATTESTATION_KEY_FIELDS:
        value = report.get(field)
        if value:
            return str(value)
    return ""


def attestation_is_fresh(report: dict[str, Any], nonce: str) -> bool:
    """The report must echo the nonce we sent, otherwise it may be a replay."""
    for field in common.ATTESTATION_NONCE_FIELDS:
        if report.get(field) == nonce:
            return True
    return False


def summarize_attestation(report: dict[str, Any], nonce: str) -> dict[str, Any]:
    return {
        "model": report.get("model") or report.get("model_name") or "",
        "tee_provider": report.get("tee_provider") or "",
        "signing_algo": report.get("signing_algo") or "",
        "signing_address": report.get("signing_address") or "",
        "signing_key_present": bool(read_attestation_key(report)),
        "intel_quote_present": bool(report.get("intel_quote")),
        "nvidia_quote_present": bool(report.get("nvidia_quote")),
        "verified": report.get("verified"),
        "nonce_fresh": attestation_is_fresh(report, nonce),
        "debug_mode": bool(report.get("debug_mode") or report.get("debugEnclave")),
    }


# --- fleet gate checker -----------------------------------------------

CHECKER_SYSTEM = (
    "You are an outside reviewer of a code-change verification gate. You did not run the "
    "checks and you cannot see the filesystem; you judge the rubric, the reported per-check "
    "outcomes, and the diff that was judged. Be blunt and specific. Two things matter most: "
    "whether the verdict is justified by the evidence given, and what the rubric would miss. "
    "Do not restate the inputs back."
)

CHECKER_PROMPT_TEMPLATE = """Gate verdict under review: {verdict}
Session: {session_id}
Rubric sha (pinned, so we know which rubric judged this): {rubric_sha}

Rubric:
{rubric_json}

Per-check outcomes as recorded:
{checks_json}

Diff the gate judged:
{diff_json}

Answer in exactly these four labelled lines:
JUDGEMENT: agree or disagree with the recorded verdict
CONFIDENCE: high, medium or low, and why in one clause
VACUOUS: whether this verdict actually judged a change
MISSES: the bug classes this rubric would not catch, as a short list
"""


def build_checker_prompt(payload: dict[str, Any]) -> str:
    return CHECKER_PROMPT_TEMPLATE.format(
        verdict=payload.get("verdict", ""),
        session_id=payload.get("session_id", ""),
        rubric_sha=payload.get("rubric_sha") or "not recorded",
        rubric_json=payload.get("rubric_json", ""),
        checks_json=json.dumps(payload.get("checks", []), indent=2),
        diff_json=json.dumps(payload.get("diff", {}), indent=2),
    )


def parse_checker_answer(text: str) -> dict[str, str]:
    """Pull the four labelled lines out; a model that drifts returns what parsed."""
    out = {"judgement": "", "confidence": "", "vacuous": "", "misses": ""}
    for line in text.splitlines():
        head, _, rest = line.partition(":")
        key = head.strip().lower()
        if key in out and rest.strip():
            out[key] = rest.strip()
    return out


# --- media ceilings ----------------------------------------------------

def _media_payload(item: Any) -> str:
    """Pull the base64 payload out of a media item, whichever name it uses."""
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        for field in ("b64_json", "b64_content", "b64", "base64", "content"):
            value = item.get(field)
            if isinstance(value, str) and value:
                return value
    return ""


def write_media(payload: str, kind: str, index: int) -> str:
    """Decode a base64 payload into media/ next to the app and return the path."""
    directory = os.path.join(os.getcwd(), "media")
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, f"{kind}-{int(time.time())}-{index}.bin")
    try:
        raw = base64.b64decode(payload)
    except Exception:  # noqa: BLE001 - the payload may already be raw text
        raw = payload.encode("utf-8", errors="replace")
    with open(path, "wb") as handle:
        handle.write(raw)
    return path


def spill_media(items: list[Any], kind: str) -> list[Any]:
    """Replace any payload over the documented ceiling with a disk path."""
    ceiling = common.BASE64_CEILINGS[kind]
    out: list[Any] = []
    for index, item in enumerate(items):
        payload = _media_payload(item)
        if not payload or len(payload) <= ceiling:
            out.append(item)
            continue
        out.append({"path": write_media(payload, kind, index),
                    "bytes": len(payload), "inline": False})
    return out


# --- tools -------------------------------------------------------------

def _spec(name: str, extra: dict[str, Any] | None = None) -> ToolSpec:
    """Build the ToolSpec from tools.py so names, titles and descriptions
    have one source. tools.py is the metadata; this module is the behaviour."""
    tool = TOOLS_BY_NAME[name]
    fields = {"name": tool.name, "description": tool.description,
              "icon": phosphor_icon_url(tool.icon), "title": tool.title,
              "annotations": dict(tool.annotations)}
    fields.update(extra or {})
    return ToolSpec(**fields)


@app.tool(_spec("list_models"))
async def list_models(model_type: str = "text", only_tee: bool = False) -> dict:
    try:
        models = await _client().models(model_type)
    except VeniceApiError as exc:
        return err(f"Venice model list failed: {exc}")
    rows = []
    for model in models:
        spec = model.get("model_spec") or {}
        caps = spec.get("capabilities") or {}
        if only_tee and not caps.get("supportsTeeAttestation"):
            continue
        pricing = spec.get("pricing") or {}
        rows.append({
            "id": model.get("id"),
            "name": spec.get("name"),
            "type": model.get("type"),
            "context_length": model.get("context_length"),
            "input_usd": (pricing.get("input") or {}).get("usd"),
            "output_usd": (pricing.get("output") or {}).get("usd"),
            "tee_attestable": caps.get("supportsTeeAttestation"),
            "e2ee": caps.get("supportsE2EE"),
            "function_calling": caps.get("supportsFunctionCalling"),
            "reasoning": caps.get("supportsReasoning"),
        })
    return ok(
        f"{len(rows)} {model_type} models",
        models=rows,
        note="prices and capability flags are live from the API, not cached",
    )


@app.tool(_spec("chat_external"))
async def chat_external(prompt: str, model: str = "", system_prompt: str = "",
                        max_tokens: Optional[int] = None,
                        temperature: Optional[float] = None) -> dict:
    chosen = model or config.DEFAULT_CHECKER_MODEL
    messages = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": prompt})
    try:
        body, balance = await _client().chat(messages, chosen, max_tokens=max_tokens,
                                             temperature=temperature)
    except VeniceApiError as exc:
        return err(f"Venice chat failed: {exc} (retryable={exc.retryable})")
    return ok(
        _content(body),
        model=chosen,
        request_id=body.get("id") or "",
        usage=_usage(body),
        balance=balance,
    )


@app.tool(_spec("generate_image"))
async def generate_image(prompt: str, model: str = "",
                         size: Optional[str] = None) -> dict:
    chosen = model or config.DEFAULT_IMAGE_MODEL
    try:
        body, balance = await _client().generate_image(prompt, chosen, size=size)
    except VeniceApiError as exc:
        return err(f"Venice image generation failed: {exc}")
    data = body.get("data") or body.get("images") or []
    count = len(data) if isinstance(data, list) else 0
    images = spill_media(data, "image") if isinstance(data, list) else data
    return ok(f"generated {count} image(s) with {chosen}", images=images,
              balance=balance, model=chosen)


@app.tool(_spec("web_search"))
async def web_search(query: str, limit: int = 10,
                     search_provider: str = "brave") -> dict:
    try:
        body = await _client().augment_search(query, limit, search_provider)
    except VeniceApiError as exc:
        return err(f"Venice web search failed: {exc}")
    results = body.get("results") or body.get("links") or []
    rows = results if isinstance(results, list) else []
    return ok(f"{len(rows)} results", query=query, provider=search_provider,
              results=rows)


@app.tool(_spec("web_scrape"))
async def web_scrape(url: str) -> dict:
    try:
        body = await _client().augment_scrape(url)
    except VeniceApiError as exc:
        return err(f"Venice scrape failed: {exc}")
    text = body.get("content") or body.get("text") or ""
    if isinstance(text, list):
        text = "\n".join(str(part) for part in text)
    return ok(f"scraped {url}", url=url, content=str(text))


@app.tool(_spec("check_limits_and_balance"))
async def check_limits_and_balance() -> dict:
    client = _client()
    try:
        data = await client.rate_limits()
    except VeniceApiError as exc:
        return err(f"Venice limits read failed: {exc}")
    balances = data.get("balances") or {}
    tier = (data.get("apiTier") or {}).get("id", "unknown")
    limits = data.get("rateLimits") or []
    return ok(
        f"tier={tier} access_permitted={data.get('accessPermitted')} model_limits={len(limits)}",
        tier=tier,
        balances=balances,
        rate_limits=limits,
        access_permitted=data.get("accessPermitted"),
        key_expiration=data.get("keyExpiration"),
        key_hint=client.masked_api_key,
    )


@app.tool(_spec("tee_attestation"))
async def tee_attestation(model: str) -> dict:
    # The nonce comes from here, never from the caller. A nonce the verified
    # party picks lets a captured (nonce, report) pair be replayed and still
    # read as fresh.
    sent = new_nonce()
    try:
        report = await _client().tee_attestation(model, sent)
    except VeniceApiError as exc:
        return err(f"Venice attestation failed: {exc}")
    summary = summarize_attestation(report, sent)
    return ok(
        f"attestation for {model}: verified={summary['verified']} "
        f"nonce_fresh={summary['nonce_fresh']} signing_address={summary['signing_address'] or 'none'}",
        model=model, nonce=sent, summary=summary, raw=report,
        note="parse defensively: the live report names signing_public_key and request_nonce, "
             "and may carry no verified field at all",
    )


@app.tool(_spec("fleet_gate_check"))
async def fleet_gate_check(session_id: str, verdict: str, rubric_json: str,
                           checks: Optional[list[dict[str, Any]]] = None,
                           diff: Optional[dict[str, Any]] = None,
                           rubric_sha: str = "",
                           model: str = "") -> dict:
    chosen = model or config.DEFAULT_CHECKER_MODEL
    payload = {
        "session_id": session_id,
        "verdict": verdict,
        "rubric_json": rubric_json,
        "rubric_sha": rubric_sha,
        "checks": checks or [],
        "diff": diff or {},
    }
    client = _client()
    nonce = new_nonce()

    attestation = {}
    try:
        attestation = summarize_attestation(await client.tee_attestation(chosen, nonce), nonce)
    except Exception as exc:  # noqa: BLE001 - evidence, not a gate on the call
        attestation = {"error": str(exc), "nonce_fresh": False, "verified": None}

    try:
        body, balance = await client.chat(
            [{"role": "system", "content": CHECKER_SYSTEM},
             {"role": "user", "content": build_checker_prompt(payload)}],
            chosen,
        )
    except VeniceApiError as exc:
        return err(f"external gate check failed: {exc}")

    text = _content(body)
    parsed = parse_checker_answer(text)
    request_id = body.get("id") or ""

    signature = {}
    if request_id:
        try:
            signature = await client.tee_signature(chosen, request_id)
        except Exception as exc:  # noqa: BLE001
            signature = {"error": str(exc)}

    judgement = parsed.get("judgement", "").lower()
    if not judgement:
        state = "no_verdict"
        agrees = None
    elif judgement.startswith("agree"):
        state = "agrees"
        agrees = True
    else:
        state = "disagrees"
        agrees = False
    label = {
        "agrees": "outside reviewer agrees",
        "disagrees": "outside reviewer disagrees",
        "no_verdict": "outside reviewer returned no parseable judgement",
    }[state]
    return ok(
        f"external check on {session_id}: recorded {verdict} -> {label} "
        f"({parsed.get('confidence') or 'unrated'}); "
        f"attested={attestation.get('verified')} nonce_fresh={attestation.get('nonce_fresh')}",
        session_id=session_id,
        recorded_verdict=verdict,
        external_verdict=parsed,
        verdict_state=state,
        agrees=agrees,
        checker={"model": chosen, "request_id": request_id, "usage": _usage(body),
                 "balance": balance},
        attestation=attestation,
        signature=signature,
        rubric_sha=rubric_sha,
        limit="the reviewer judged the rubric and the reported outcomes; it did not re-execute the checks",
    )


async def verify() -> tuple[bool, str]:
    """Key check for the manifest validator. Hits /api_keys/rate_limits."""
    try:
        client = _client()
    except RuntimeError as exc:
        return False, str(exc)
    return await client.verify()


def main() -> int:
    parser = argparse.ArgumentParser(prog="venice-foreground")
    parser.add_argument("--verify", action="store_true",
                       help="check the API key and exit instead of serving tools")
    args = parser.parse_args()
    if args.verify:
        passed, message = asyncio.run(verify())
        print(message)
        return 0 if passed else 1
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())