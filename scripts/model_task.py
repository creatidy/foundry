"""One fixed text task using Router's scoped inference client, not admin APIs."""

import json
import re
import sys


PROMPT = "Turn these notes into a short checklist: save the draft, review the figures, email the report."
OUTPUT_LIMIT = 256


def _completion(identity, model, request, response):
    # Only the unprofiled, native-default runtime-inventory path is supported.
    route = response["route"]
    target = route["target"]
    selection = route["selection"]
    selected = selection["selected"]
    decision = route["decision_id"]
    execution = response["execution"]
    context = execution["execution_requirements"]
    pin = {"resource_id": identity["resource_id"], "model": model, "decision_id": decision}
    quality = request["requirement"]
    # The cap demands output capacity at selection, not a retained quality floor.
    capacity = {**quality, "hard_constraints": {**quality["hard_constraints"],
                                               "minimum_output_tokens": OUTPUT_LIMIT}}
    if (any(type(v) is not int or v != 2 for v in (response["schema_version"], route["schema_version"],
            selection["decision_schema_version"], context["schema_version"]))
            or route["status"] != "selected" or route["pinned"] is not True
            or not re.fullmatch(r"rd-[0-9a-f]{32}", decision)
            or target["resource"] != identity or target["model"] != model
            or target.get("reasoning_effort") is not None
            or selection["selection_input_kind"] != "runtime_inventory"
            or selection["requirement"] != capacity or selected["identity"] != model
            or selected["reasoning_effort"] is not None
            or execution["model"] != request["model"] + "@" + decision
            or execution["reasoning_effort"] is not None
            or context != {"schema_version": 2, "requirement": quality,
                           "binding": {**request["binding"], "pinned_target": pin},
                           "profile_policy_version": None, "profile_expansion": None,
                           "reasoning_effort": None}):
        raise ValueError
    return {"model": execution["model"], "execution_requirements": context,
            "max_completion_tokens": OUTPUT_LIMIT, "stream": False,
            "messages": [{"role": "user", "content": PROMPT}]}


def run_task(api, identity, execute=False):
    """Check readiness afresh; only explicit execution sends the prompt, once."""
    if (not isinstance(identity, dict) or identity.get("provider") != "strata"
            or identity.get("entitlement") != "local_ungated"
            or identity.get("channel") != "server_direct_http" or "variant" in identity
            or not all(isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9._:-]{0,63}", value)
                       for value in (identity.get("resource_id"), identity.get("model")))):
        raise ValueError("Expected a local Strata resource with native defaults.")
    model = {"provider": identity["provider"], "model": identity["model"], "variant": "unconfigured"}
    # Router estimates one plain text message at ceil(characters / 4).
    floor = {"minimum_input_context_tokens": (len(PROMPT) + 3) // 4}
    request = {
        "schema_version": 1,
        "model": f"sr-pin:{identity['resource_id']}/{model['provider']}/{model['model']}/unconfigured",
        "requirement": {"task_level": "L0", "capability_minima": {}, "hard_constraints": floor},
        "binding": {**floor, "maximum_output_tokens": OUTPUT_LIMIT},
    }
    try:
        completion = _completion(identity, model, request, api("/v1/route", request))
    except (KeyError, TypeError, ValueError, OSError):
        print("Check the selected model, its token limits and scoped key in Router. No task sent.", file=sys.stderr)
        raise ValueError("Router could not confirm the selected local route and task requirements.") from None
    if execute is not True:
        print("Local task route ready. No inference requested.")
        return

    try:
        result = api("/v1/chat/completions", completion)
        choices = result["choices"]
        if (result["object"] != "chat.completion" or result["model"] != completion["model"]
                or not isinstance(choices, list) or len(choices) != 1 or choices[0]["finish_reason"] != "stop"):
            raise ValueError
        message = choices[0]["message"]
        text = message["content"]
        if (message["role"] != "assistant" or message.get("tool_calls") or message.get("refusal")
                or not isinstance(text, str) or not text.strip() or len(text) > 4096):
            raise ValueError
    except (KeyError, TypeError, ValueError, OSError):
        print("Task outcome uncertain. Check Router activity before retrying.", file=sys.stderr)
        raise ValueError("No complete local task result confirmed. No retry attempted.") from None
    print("Model reply:", json.dumps(text, ensure_ascii=True))
