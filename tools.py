"""Venice app tool metadata.

One source of names, titles, descriptions and icons. foreground.py imports this
and builds each ToolSpec from it, so the manifest, the tool list and the
handlers cannot drift apart. Descriptions carry the parameter list and an
example, because the model reading them is the only caller.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    name: str
    title: str
    description: str
    icon: str
    annotations: dict[str, bool] = field(default_factory=dict)


READ_ONLY = {"readOnlyHint": True, "destructiveHint": False}
# These four endpoints bill per call or per token. Marking them read-only would
# let a harness run them without confirmation, so the spend would be silent.
SPEND = {"readOnlyHint": False, "destructiveHint": False}

TOOLS = [
    ToolDefinition(
        name="list_models",
        title="List Venice Models",
        description=(
            "List Venice models with live pricing, context length and capability flags. Use this "
            "before choosing a model.\n\n"
            "Parameters:\n"
            "- model_type (optional): 'text', 'image', 'video' or 'audio'; default 'text'.\n"
            "- only_tee (optional): true narrows to models whose answers are hardware-attestable.\n\n"
            "Example:\nlist_models(model_type='text', only_tee=True)"
        ),
        icon="brain",
        annotations=READ_ONLY,
    ),
    ToolDefinition(
        name="chat_external",
        title="Chat External Model",
        description=(
            "Send a prompt to a Venice cloud model and return the completion with token counts and "
            "remaining balance. This is inference outside Truffle-1, so it is the path for a second "
            "opinion this box did not produce.\n\n"
            "Parameters:\n"
            "- prompt (required): the user message.\n"
            "- model (optional): model id; defaults to the TEE checker model. Run list_models for options.\n"
            "- system_prompt (optional): system message.\n"
            "- max_tokens (optional): output cap.\n"
            "- temperature (optional): sampling temperature.\n\n"
            "Example:\nchat_external(prompt='Why can a rubric that only checks exit codes pass a broken change?')"
        ),
        icon="chat",
        annotations=SPEND,
    ),
    ToolDefinition(
        name="generate_image",
        title="Generate Image",
        description=(
            "Generate an image from a prompt with a Venice image model.\n\n"
            "Parameters:\n"
            "- prompt (required): image description.\n"
            "- model (optional): image model id; defaults to the app image model.\n"
            "- size (optional): output size hint.\n\n"
            "Example:\ngenerate_image(prompt='isometric diagram of a worktree fleet on one host')"
        ),
        icon="image",
        annotations=SPEND,
    ),
    ToolDefinition(
        name="web_search",
        title="Web Search",
        description=(
            "Web search through Venice's /augment/search endpoint. Web search is a separate billed "
            "endpoint, not a model capability, so it is priced per call rather than per token.\n\n"
            "Parameters:\n"
            "- query (required): search query.\n"
            "- limit (optional): result count, default 10.\n"
            "- search_provider (optional): 'brave' or 'x', default 'brave'.\n\n"
            "Example:\nweb_search(query='Intel TDX attestation quote verification')"
        ),
        icon="globe",
        annotations=SPEND,
    ),
    ToolDefinition(
        name="web_scrape",
        title="Web Scrape",
        description=(
            "Fetch one URL through Venice's /augment/scrape endpoint and return readable text. Use it "
            "for a page whose body you need, not a page you only need to find.\n\n"
            "Parameters:\n"
            "- url (required): absolute http(s) URL.\n\n"
            "Example:\nweb_scrape(url='https://docs.venice.ai/')"
        ),
        icon="file",
        annotations=SPEND,
    ),
    ToolDefinition(
        name="check_limits_and_balance",
        title="Check Limits and Balance",
        description=(
            "Read the key's tier, balance, spend limits and per-model rate limits from "
            "GET /api_keys/rate_limits. This is also the endpoint that proves a key works, since "
            "GET /models returns 200 for a bad key. Takes no arguments.\n\n"
            "Example:\ncheck_limits_and_balance()"
        ),
        icon="heartbeat",
        annotations=READ_ONLY,
    ),
    ToolDefinition(
        name="tee_attestation",
        title="TEE Attestation",
        description=(
            "Fetch the hardware attestation report for a Venice model: the enclave quote, the signing "
            "key and the signing address, freshened by a nonce. This is the evidence that an answer "
            "came from a specific attested enclave rather than from a server you take on trust. "
            "Needs no API key.\n\n"
            "Parameters:\n"
            "- model (required): a model id whose capabilities include TEE attestation.\n\n"
            "Example:\ntee_attestation(model='e2ee-glm-5-3-flash')"
        ),
        icon="shield",
        annotations=READ_ONLY,
    ),
    ToolDefinition(
        name="fleet_gate_check",
        title="Fleet Gate Check",
        description=(
            "Have an external TEE-attested Venice model judge a fleet gate verdict, and return that "
            "second verdict with the attestation that makes it attributable to a specific enclave. "
            "The fleet gate is a rubric a session cannot edit, but the same root process runs the "
            "session, the gate and the registry write, so its verdict is self-attested. This is the "
            "second opinion from outside the box.\n\n"
            "Parameters:\n"
            "- session_id (required): fleet session id, e.g. 'bot-20261127-164518'.\n"
            "- verdict (required): the recorded gate verdict, 'PASS' or 'FAIL'.\n"
            "- rubric_json (required): the rubric JSON the gate used, as text.\n"
            "- checks (required): per-check outcomes as [{name, rc, expected_rc, passed, notes}].\n"
            "- diff (required): the judged diff as {commits, insertions, deletions, files, summary, vacuous}.\n"
            "- rubric_sha (optional): the pinned sha256 of the rubric, so the judgement says which rubric was judged.\n"
            "- model (optional): checker model id; defaults to the TEE checker model.\n\n"
            "The reviewer reads the rubric and the reported outcomes; it does not re-execute the checks. "
            "It is strong on the failure mode the fleet already names: a PASS on a zero-diff tree, and a "
            "rubric that misses a bug class.\n\n"
            "Example:\nfleet_gate_check(session_id='bot-20261127-164518', verdict='PASS', rubric_json='{...}', checks=[{'name':'results json','rc':0,'expected_rc':0,'passed':true}], diff={'commits':1,'insertions':4,'deletions':0,'vacuous':false})"
        ),
        icon="shield-check",
        annotations=SPEND,
    ),
]

TOOLS_BY_NAME = {tool.name: tool for tool in TOOLS}
