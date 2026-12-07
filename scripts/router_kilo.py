#!/usr/bin/env python3
"""Launch isolated Kilo with SR as its only provider, or inspect MI advice without inference."""

import argparse
import getpass
import os
from pathlib import Path
import re
import subprocess
import sys

from first_run import binary, private_directory, profile_env, save_json, setup_directory
from issue_work import Router, WorkflowError, request_json, router_origin


# Discovery offers ordinary logical model IDs only.
MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}")
PROVIDER = "foundry-sr"
STRATA = "http://127.0.0.1:8080"
QWEN = {name: "qwen4-35b-a3b-custom-qwen4-35b-a3b-" + name.removeprefix("qwen4-")
         for name in ("qwen4-compact", "qwen4-balanced")}
COMPACT_PIN = f"sr-pin:strata-compact/strata/{QWEN['qwen4-compact']}/unconfigured"


def catalog(origin, key, *, allow_empty=False):
    response = request_json(origin + "/v1/models", token=key, stage="SR model discovery")
    models = {}
    for row in model_rows(response):
        if not isinstance(row, dict):
            continue
        model, metadata = row.get("id"), row.get("x_scarcity_router")
        if (isinstance(model, str) and MODEL_ID.fullmatch(model) and not model.startswith("sr-pin:")
                and isinstance(metadata, dict) and metadata.get("kind") == "logical_model"):
            models[model] = metadata
    if not models and not allow_empty:
        raise WorkflowError("SR lists no logical models for this key. Check that the source is ready, adopted, and granted to this client.")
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


def launch(kilo, root, origin, key, model):
    env = profile_env(private_directory(root / "router-client"))
    config_dir = private_directory(Path(env["XDG_CONFIG_HOME"]) / "kilo")
    name = "Qwen4 Compact" if model == COMPACT_PIN else model
    model_ref = f"{PROVIDER}/{model}"
    config = {
        "enabled_providers": [PROVIDER], "autoupdate": False, "share": "disabled",
        "model": model_ref, "small_model": model_ref,
        "provider": {PROVIDER: {"npm": "@ai-sdk/openai-compatible", "name": "Foundry / Scarcity Router",
                                "options": {"baseURL": origin + "/v1", "apiKey": "{env:FOUNDRY_SR_INFERENCE_KEY}"},
                                 "models": {model: {"name": name}}}},
        "permission": {"bash": "ask", "edit": "ask", "external_directory": "ask", "webfetch": "ask", "websearch": "ask"},
    }
    save_json(config_dir / "kilo.json", config)
    env.update(FOUNDRY_SR_INFERENCE_KEY=key, KILO_DISABLE_MODELS_FETCH="1")
    print(f"Workspace: {Path.cwd()}\nProvider: Scarcity Router ({origin})\nModel: {name}", flush=True)
    return subprocess.run([kilo, "--pure", str(Path.cwd()), "--model", model_ref], env=env, check=False).returncode


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--advice", action="store_true", help="Verify MI-backed SR selection without running a model")
    action.add_argument("--strata-models", action="store_true", help="Check the two local Qwen variants without inference")
    parser.add_argument("--model", default=os.environ.get("MODEL"),
                        help="Exact logical model ID, or strata-compact for the fixed local resource")
    parser.add_argument("--minimum-context", type=int, default=os.environ.get("MINIMUM_CONTEXT") or "4096",
                        help="Minimum context for MI-backed advice")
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
            print(f"MI-backed SR advice (no inference): {result['model']} / {result['variant']}")
            print(f"Target: {result['resource']}; minimum context requested: {args.minimum_context}")
            print(f"Verified MI reference: {result['mi_selection']}")
            print("This recommendation is for a short text task, not a coding benchmark or a guarantee of tool support.")
            return 0
        # This explicit choice is for the registered, unconfigured resource,
        # which is not listed as an adopted logical model by /v1/models.
        if args.model == "strata-compact":
            catalog(origin, key, allow_empty=True)  # Authenticate without inference.
            return launch(kilo, setup_directory(), origin, key, COMPACT_PIN)
        models = catalog(origin, key)
        model = QWEN.get(args.model, args.model)
        if model and model not in models:
            raise WorkflowError(f"{model} is not in this client's SR catalog. Available: {', '.join(sorted(models))}")
        if not model:
            options = sorted(models)
            for idx, item in enumerate(options, 1):
                print(f"  {idx}. {item}")
            if not sys.stdin.isatty():
                raise WorkflowError("Choose an exact SR model with make kilo MODEL=<id>")
            choice = input("SR model number (Enter to cancel): ").strip()
            if not choice:
                return 0
            if not re.fullmatch(r"[0-9]{1,6}", choice) or not 1 <= int(choice) <= len(options):
                raise WorkflowError("Model number is outside the displayed catalog")
            model = options[int(choice) - 1]
        print("Use a key scoped only to the intended model or local source. Prompts can consume configured capacity or quota.")
        return launch(kilo, setup_directory(), origin, key, model)
    except (WorkflowError, OSError, ValueError, EOFError) as error:
        print(f"Foundry: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
