#!/usr/bin/env python3
"""Launch isolated Kilo with SR as its only provider, or inspect MI advice without inference."""

import argparse
import getpass
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from first_run import binary, private_directory, profile_env, save_json, setup_directory
from issue_work import Router, WorkflowError, request_json, router_origin


# Discovery offers ordinary logical model IDs only.
MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}")
PROVIDER = "foundry-sr"
STRATA = "http://127.0.0.1:8080"
QWEN = {name: "qwen4-35b-a3b-custom-qwen4-35b-a3b-" + name.removeprefix("qwen4-")
         for name in ("qwen4-compact", "qwen4-balanced")}
COMPACT_PIN = f"sr-pin:strata-compact/strata/{QWEN['qwen4-compact']}/unconfigured"
FIXED_COMPACT = re.compile(
    rf"sr-pin:[A-Za-z0-9_.:-]+/strata/{re.escape(QWEN['qwen4-compact'])}/(none|low|high|xhigh)"
)
RECOVERY = "Check the local route grant and current Compact evidence in SR, then restart make kilo."


def compact_choices(extension):
    # SR #290: these efforts are fixed by the exact pin, not bare-model variants.
    if (not isinstance(extension, dict) or type(extension.get('capabilities_version')) is not int
            or extension['capabilities_version'] != 1 or not isinstance(extension.get('pinned_routes'), list)):
        print(f"Unsupported SR Compact catalog; expected capabilities v1. {RECOVERY}", file=sys.stderr)
        return {}
    choices = {}
    seen = set()
    for row in extension['pinned_routes']:
        pin = row.get('model') if isinstance(row, dict) else None
        match = FIXED_COMPACT.fullmatch(pin) if isinstance(pin, str) else None
        if not match:
            print(f"Skipping unknown SR pin. {RECOVERY}", file=sys.stderr)
            continue
        if pin in seen:
            raise WorkflowError(f"Duplicate SR pin. {RECOVERY}")
        seen.add(pin)
        effort = match[1]
        label, reasoning = row.get('label'), row.get('reasoning')
        limits = {"context": row.get('total_context_window_tokens'),
                  "input": row.get('effective_input_limit_tokens'),
                  "output": row.get('effective_output_limit_tokens')}
        if (not isinstance(label, str) or not label.strip() or not label.isprintable()
                or '{' in label or 'sr-pin:' in label or not isinstance(reasoning, dict)
                or reasoning.get('mode') != 'enumerated' or reasoning.get('allowed_levels') != [effort]
                or row.get('reasoning_effort') != effort or row.get('default_reasoning_effort') != effort
                or row.get('request_scope') is not None or row.get('output_limit_control') is False
                or not all(type(n) is int and 0 < n < 2**53 for n in limits.values())):
            print(f"Skipping stale or incomplete Compact evidence. {RECOVERY}", file=sys.stderr)
            continue
        choices[pin] = {"name": f"{label} (thinking: {effort})", "limit": limits}
    return choices


def catalog(origin, key, *, allow_empty=False, include_fixed=False):
    try:
        response = request_json(origin + "/v1/models", token=key, stage="SR model discovery")
    except WorkflowError as error:
        raise WorkflowError(f"{error}. {RECOVERY}") from None
    models = {}
    for row in model_rows(response):
        if not isinstance(row, dict):
            continue
        model, metadata = row.get("id"), row.get("x_scarcity_router")
        if (isinstance(model, str) and MODEL_ID.fullmatch(model) and not model.startswith("sr-pin:")
                and isinstance(metadata, dict) and metadata.get("kind") == "logical_model"):
            models[model] = {"name": model}
    if include_fixed and 'x_scarcity_router' in response:
        models.update(compact_choices(response['x_scarcity_router']))
    elif include_fixed and models:
        print(f"No verified Compact thinking choices advertised. Check SR capability v1 support. {RECOVERY}",
              file=sys.stderr)
    if not models and not allow_empty:
        raise WorkflowError(f"SR lists no usable models for this key. Check source readiness and adoption. {RECOVERY}")
    return models


def strata_models():
    response = request_json(STRATA + "/v1/models", stage="Local Strata model discovery")
    models = {row["id"] for row in model_rows(response) if isinstance(row.get("id"), str)}
    for alias, model in QWEN.items():
        print(f"{alias}: {'advertised' if model in models else 'not advertised'} ({model})")
    print("This checks Strata only. It does not register models in SR, measure capability, or run inference.")


def model_rows(response):
    rows = response.get("data")
    if not isinstance(rows, list):
        raise WorkflowError("Model discovery returned an invalid catalog")
    return (row for row in rows if isinstance(row, dict))


def launch(kilo, root, origin, key, model, *, fixed=None):
    env = profile_env(private_directory(root / "router-client"))
    config_dir = private_directory(Path(env["XDG_CONFIG_HOME"]) / "kilo")
    entry = fixed or {"name": "Qwen4 Compact" if model == COMPACT_PIN else model}
    model_ref = f"{PROVIDER}/{model}"
    config = {
        "enabled_providers": [PROVIDER], "autoupdate": False, "share": "disabled",
        "model": model_ref, "small_model": model_ref,
        "provider": {PROVIDER: {"npm": "@ai-sdk/openai-compatible", "name": "Foundry / Scarcity Router",
                                "options": {"baseURL": origin + "/v1", "apiKey": "{env:FOUNDRY_SR_INFERENCE_KEY}"},
                                 "models": {model: entry}}},
        "permission": {"bash": "ask", "edit": "ask", "external_directory": "ask", "webfetch": "ask", "websearch": "ask"},
    }
    env.update(FOUNDRY_SR_INFERENCE_KEY=key, KILO_DISABLE_MODELS_FETCH="1")
    print(f"Workspace: {Path.cwd()}\nProvider: Scarcity Router ({origin})\nModel: {entry['name']}", flush=True)
    command = [kilo, "--pure", str(Path.cwd()), "--model", model_ref]
    if fixed:
        print(f"Target: {model}\nIf refused: {RECOVERY}", flush=True)
        # Keep session data, but never merge a previous launch's routes into this one.
        with tempfile.TemporaryDirectory(dir=env['TMPDIR']) as directory:
            env['XDG_CONFIG_HOME'] = directory
            save_json(private_directory(Path(directory) / 'kilo') / 'kilo.json', config)
            return subprocess.run(command, env=env, check=False).returncode
    save_json(config_dir / "kilo.json", config)
    return subprocess.run(command, env=env, check=False).returncode


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--advice", action="store_true", help="Verify the SR selection projection without running a model")
    action.add_argument("--strata-models", action="store_true", help="Check the two local Qwen variants without inference")
    parser.add_argument("--model", default=os.environ.get("MODEL"),
                        help="Exact logical model ID, or strata-compact for the fixed local resource")
    parser.add_argument("--minimum-context", type=int, default=os.environ.get("MINIMUM_CONTEXT") or "4096",
                        help="Minimum context for SR selection")
    args = parser.parse_args(argv)
    try:
        if sys.platform != "linux":
            raise WorkflowError("Run the launcher in Linux or WSL2")
        if args.strata_models:
            strata_models()
            return 0
        if args.advice and args.model:
            raise WorkflowError("MI advice is task-based and does not qualify a named model; unset MODEL")
        if not 1 <= args.minimum_context <= 1_000_000:
            raise WorkflowError("Choose a minimum context between 1 and 1000000")
        origin = os.environ.get("FOUNDRY_ROUTER_ORIGIN")
        if not origin:
            origin = "http://127.0.0.1:8787"
        origin = router_origin(origin)
        kilo = None
        if not args.advice:
            if Path("/etc/kilo").exists():
                raise WorkflowError("Managed Kilo config can override SR-only settings; launch refused")
            kilo = binary("kilo")
            if not kilo:
                raise WorkflowError("Install Kilo for VS Code in WSL or set FOUNDRY_SETUP_KILO to its Linux binary")
        key = os.environ.get("FOUNDRY_SR_INFERENCE_KEY")
        if not key and sys.stdin.isatty() and sys.stderr.isatty():
            print(f"Use a dedicated SR inference client key for {origin}; not an OpenAI key or an admin claim.", file=sys.stderr)
            key = getpass.getpass("SR inference key: ").strip()
        if not key:
            raise WorkflowError("Set FOUNDRY_SR_INFERENCE_KEY or run from a private terminal to enter the key")
        if args.advice:
            result = Router(origin, key, args.minimum_context).select()
            print(f"SR selection (no inference): {result['model']} / {result['variant']}")
            print(f"Target: {result['resource']}; minimum context requested: {args.minimum_context}")
            print(f"Verified MI projection: {result['mi_selection']}")
            print("This does not verify the active publication or its applicability to this target.")
            print("This recommendation is for a short text task, not a coding benchmark or a guarantee of tool support.")
            return 0
        # This explicit choice is for the registered, unconfigured resource,
        # which is not listed as an adopted logical model by /v1/models.
        if args.model == "strata-compact":
            catalog(origin, key, allow_empty=True)  # Authenticate without inference.
            return launch(kilo, setup_directory(), origin, key, COMPACT_PIN)
        models = catalog(origin, key, include_fixed=not args.model)
        model = QWEN.get(args.model, args.model)
        if model and model not in models:
            raise WorkflowError(f"{model} is not in this client's SR catalog. Available: {', '.join(sorted(models))}")
        if not model:
            options = sorted(models)
            for idx, item in enumerate(options, 1):
                print(f"  {idx}. {models[item]['name']}")
                if item.startswith('sr-pin:'):
                    print(f"     Target: {item}")
            if not sys.stdin.isatty():
                raise WorkflowError("Use a terminal for fixed efforts or make kilo MODEL=<logical id>")
            choice = input("SR model number (Enter to cancel): ").strip()
            if not choice:
                return 0
            if not re.fullmatch(r"[0-9]{1,6}", choice) or not 1 <= int(choice) <= len(options):
                raise WorkflowError("Model number is outside the displayed catalog")
            model = options[int(choice) - 1]
            if model.startswith('sr-pin:'):
                return launch(kilo, setup_directory(), origin, key, model, fixed=models[model])
        print("Use a key scoped only to the intended model or local source. Prompts can consume configured capacity or quota.")
        return launch(kilo, setup_directory(), origin, key, model)
    except (WorkflowError, OSError, ValueError, EOFError) as error:
        print(f"Foundry: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
