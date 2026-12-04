"""Conservative UTF-8 byte limits, independent of a provider's tokenizer."""
import json

# Leave ample room for output and provider-specific tokenization. This is a hard
# safety bound, not a claim that bytes and model tokens are interchangeable.
MAX_PROMPT_BYTES = 96_000
MAX_REQUEST_BYTES = 192_000
MAX_CONTEXT_BYTES = 24_000


def check_budget(value, limit=MAX_PROMPT_BYTES):
    encoded = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    if len(encoded.encode("utf-8")) > limit:
        raise ValueError("Patcher input exceeds the safe input budget. Narrow the approved fields or shorten the instructions; approved values were not truncated.")


def bounded_context(context):
    """Omit optional entries as whole JSON objects, never cut a target or mask."""
    kept = {name: [] for name in context}
    omitted = 0
    for name, entries in context.items():
        for entry in entries:
            candidate = {**kept, name: [*kept[name], entry]}
            if len(json.dumps(candidate, ensure_ascii=False).encode("utf-8")) <= MAX_CONTEXT_BYTES:
                kept = candidate
            else:
                omitted += 1
    return kept, omitted
