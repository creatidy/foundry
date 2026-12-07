"""Refresh an existing native Router Compact route while Router is stopped."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import tempfile
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler

from scarcity_router.providers.openai_http_presets import STRATA_COMPACT_MODEL
from scarcity_router.server_config import ServerConfiguration
from scarcity_router.server_ownership import ServerOwnership
from scarcity_router.server_store import ServerStore, ServerStoreError


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def update(document, inventory):
    rows = [row for row in inventory["data"] if row["id"] == STRATA_COMPACT_MODEL]
    if len(rows) != 1:
        raise ValueError("Strata must advertise exactly one Compact model")
    context, output = (rows[0]["limit"][key] for key in ("context", "output"))
    if not all(type(value) is int and value > 0 for value in (context, output)) or output > context:
        raise ValueError("Invalid Compact limits advertised by Strata")
    route, = (r for r in document["resources"]
              if r["registration"]["identity"]["resource_id"] == "strata-compact")
    identity = route["registration"]["identity"]
    provider, = (p for p in document["providers"] if p["provider_id"] == route["endpoint_id"])
    if (identity["model"] != STRATA_COMPACT_MODEL or identity["provider"] != provider["provider_id"]
            or identity["channel"] != "server_direct_http" or identity["entitlement"] != "local_ungated"
            or provider["adapter_id"] != "strata-local" or provider["base_url"] != "http://127.0.0.1:8080"):
        raise ValueError("The existing Compact resource does not match local Strata")
    limits = ServerConfiguration.from_document(document).limits
    if context > limits.max_input_context_tokens:
        raise ValueError("Compact context exceeds the configured Router input ceiling")
    route["registration"].setdefault("capabilities", {}).update(
        context_limit_tokens=context, output_limit_tokens=output)
    max_output = max(output, limits.max_output_tokens)
    if max_output != limits.max_output_tokens:
        document.setdefault("limits", {})["max_output_tokens"] = max_output
    ServerConfiguration.from_document(document)
    return context, output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data_dir", type=Path)
    args = parser.parse_args()
    root = args.data_dir.resolve(strict=True)
    opener = build_opener(ProxyHandler({}), NoRedirect())
    with opener.open("http://127.0.0.1:8080/v1/models", timeout=5) as response:
        inventory = json.loads(response.read(1024 * 1024))
    ownership = ServerOwnership(root)
    try:
        store = ServerStore.open(root, migrate=False)
        try:
            previous = store.load_configuration_document()
            if previous is None or store.admin_identity() is None:
                raise ValueError("Expected an existing configured Router and administrator")
            document = store.load_configuration_document()
            context, output = update(document, inventory)
            if document != previous:
                backup = Path(tempfile.mkdtemp(prefix="before-compact-limits-", dir=root.parent))
                shutil.copytree(root, backup / "data")
                print(f"Private backup: {backup / 'data'}", flush=True)
                store.save_configuration_document(document, datetime.now(timezone.utc).isoformat())
        finally:
            store.close()
    finally:
        ownership.close()
    print(f"Compact: context={context}, output={output}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ServerStoreError, ValueError, KeyError, TypeError) as error:
        raise SystemExit(f"Cannot refresh Compact limits: {error}") from None
