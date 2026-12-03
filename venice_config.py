"""Venice app configuration.

Everything comes from the environment or from venice_common; nothing here is
hardcoded per user. The fleet-gate checker model is a separate default from the
image model because the checker wants reasoning + long context, not a small
privacy model.
"""

from __future__ import annotations

import os

import venice_common as common

# --- API ---------------------------------------------------------------
BASE_URL = os.getenv("VENICE_BASE_URL", common.BASE_URL)
API_KEY_ENV = common.API_KEY_ENV

# --- models -----------------------------------------------------------
# Cheapest TEE-attestable model with reasoning, code optimisation and 1M
# context (live /models, 2026-12-01). Function calling is on.
DEFAULT_CHECKER_MODEL = os.getenv("VENICE_CHECKER_MODEL", "e2ee-glm-5-3-flash")
# The only TEE-attestable model that also supports a response schema, so it is
# the choice when the checker verdict must come back as strict JSON.
STRUCTURED_CHECKER_MODEL = "e2ee-kimi-k3-1-pro-p"
DEFAULT_IMAGE_MODEL = os.getenv("VENICE_IMAGE_MODEL", common.DEFAULT_IMAGE_MODEL)

# --- TEE attestation -------------------------------------------------
# Verified live on 2026-12-01 with no Authorization header: the endpoint
# answers 200 unauthenticated and echoes the request nonce.
ATTESTATION_PATH = "/tee/attestation"
SIGNATURE_PATH = "/tee/signature"
NONCE_HEX_BYTES = 64  # 32 bytes, hex-encoded; TEE providers reject shorter

# --- fleet gate ------------------------------------------------------
FLEET_ROOT = os.getenv("FLEET_ROOT", "/var/lib/agent-runtime/agents/main/fleet")
GATE_RUBRIC_TIMEOUT_NOTE = "rubric lives outside every worktree at chmod 0444"