# Venice Truffle app

Truffle SDK app (`org.deepshard.venice`) for the Venice API. It runs as a foreground
process on the orb and exposes eight MCP tools, so Truffle can get a second opinion
from an outside model instead of grading its own work.

The models that matter here are the private ones: only models carrying both
end-to-end encryption and TEE attestation make an external verdict attributable to
a specific enclave rather than to the process that produced it.

## Tools

| Tool | What it does |
| --- | ---|
| `chat_external` | One completion from a Venice model, used as an outside checker on a verdict Truffle produced itself |
| `fleet_gate_check` | Runs the fleet rubric, then asks Venice to judge the verdict for vacuity and semantic gaps |
| `tee_attestation` | Signing key and enclave quotes for a model, with a nonce generated here so the report is tied to this request |
| `check_limits_and_balance` | Rate limits and remaining balance for the key |
| `list_models` | Models by type, optionally filtered to TEE + E2EE only |
| `generate_image` | Image generation; a payload over the base64 ceiling is written to `media/` and returned as a path |
| `web_search` | Source-backed search |
| `web_scrape` | Page body extraction |

## Files

- `truffile.yaml` — the native v4 manifest used for install (multi-connection)
- `truffile.cli.yaml` — v2 variant for the CLI builder, which rejects the native v4 shape
- `foreground.py` — foreground process, tool registration, and the `--verify` entrypoint
- `venice_client.py` — API client
- `venice_common.py`, `venice_config.py`, `venice_foreground.py`, `tools.py`
- `tests/` — unit tests plus app-shell tests that drive the registered tools through `AppHarness`

## Install

The manifest has a hard key gate. The `text` step's validator runs
`python ./foreground.py --verify`, which hits the rate-limits endpoint; an empty or
invalid key exits 1 and a non-zero validator aborts the install. There is no
install-without-a-key path.

One-step, non-interactive deploy from a machine on the local network:

```sh
truffile deploy ./venice --answers-file answers.json --non-interactive
```

`answers.json` is `{"api_key": "sk-vic_..."}`. The key must match the manifest field
name `api_key`, not `apikey`; a wrong key in the answers file leaves the environment
variable unset and the validator aborts the install. The answers file is excluded from the
uploaded bundle, so the key never ships inside it. Get the key at
https://venice.ai in the account API section.

`--dry-run` is local preflight only. Firmware still validates the full v4 manifest at
deploy.

## Failure paths and annotations

- A 402 or a spend-limit code raises its own message naming the spend limit, not the
  generic request failure, so a drained key is readable from the error.
- A transport failure (socket timeout, DNS, refused connection) carries no status code
  and is marked retryable, so the retry guidance fires on the failure most worth retrying.
- `fleet_gate_check` reports `verdict_state` as `agrees`, `disagrees` or `no_verdict`. An
  answer the parser cannot read is `no_verdict`, never a disagreement.
- The five endpoints that bill (`chat_external`, `fleet_gate_check`, `generate_image`,
  `web_search`, `web_scrape`) are marked `readOnlyHint: false`. The three that only read
  (`list_models`, `check_limits_and_balance`, `tee_attestation`) are marked read-only.

## Tests

```sh
python -m pytest
```

The shell tests patch the client factory once and run every tool against a fake
transport, including the attestation route, which has to build its body from the
request because the enclave echoes the nonce.