"""Select a local Strata model on the operator's authenticated Router."""

import re
from typing import NoReturn


ORIGIN = "http://127.0.0.1:8080"
COMPACT = "qwen4-35b-a3b-custom-qwen4-35b-a3b-compact"
TARGET = {"provider": "strata", "model": COMPACT, "channel": "server_direct_http",
          "entitlement": "local_ungated"}


def _refuse(message: str) -> NoReturn:
    print(message)
    raise ValueError(message)


def _rows(document, key):
    rows = document.get(key) if isinstance(document, dict) else None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        _refuse(f"Invalid {key} response during local model selection")
    return rows


def _binding(api):
    providers = _rows(api("/control/providers"), "providers")
    resources = _rows(api("/control/resources"), "resources")
    endpoints = [p for p in providers if p.get("adapter_id") == "strata-local"
                 and p.get("base_url") == ORIGIN]
    if len(endpoints) > 1 or (endpoints and endpoints[0].get("credential_configured") is not False):
        _refuse("Check for duplicate or credentialed local Strata endpoints in Router")
    endpoint = endpoints[0].get("provider_id") if endpoints else "strata"
    if not endpoints and any(p.get("provider_id") == endpoint for p in providers):
        _refuse("Router provider 'strata' already names a different endpoint")

    matches = []
    for row in resources:
        identity = row.get("identity")
        if (not isinstance(identity, dict) or not row.get("resource_id")
                or identity.get("resource_id") != row["resource_id"]):
            _refuse("Invalid Router resource identity")
        if identity.get("model") == COMPACT and identity.get("provider") == "strata" and "variant" not in identity:
            matches.append(row)
    if len(matches) > 1:
        _refuse("Resolve duplicate default Strata Compact resources in Router")
    resource_id = matches[0].get("resource_id") if matches else "strata-compact"
    if not all(isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]*", key)
               for key in (endpoint, resource_id)):
        _refuse("Invalid local Router identifier")
    expected = {**TARGET, "resource_id": resource_id}
    if matches:
        row = matches[0]
        if (not endpoints or row.get("endpoint_id") != endpoint or row.get("enabled") is not True
                or row.get("worker_id") is not None or row["identity"] != expected):
            _refuse("Check the existing Compact resource and local endpoint in Router")
    elif any(row["resource_id"] == resource_id for row in resources):
        _refuse("Router resource 'strata-compact' already names a different route")
    return endpoint, expected, not endpoints, not matches


def choose_route(api):
    """Return Router's permitted preview unchanged for revision-bound key issuance."""
    # Router's strata-local preset only covers Compact, not Balanced.
    models = [m for m in _rows(api.models(), "data") if m.get("id") == COMPACT]
    if len(models) != 1:
        _refuse(f"Serve exactly one Qwen4 Compact model at {ORIGIN}/v1/models; Balanced is not supported")
    print(f"1. Local Strata: {COMPACT} (native default, {ORIGIN}, no paid fallback)")
    try:
        choice = input("Enter 1 to register or reuse this model in Router, or blank to cancel: ")
    except EOFError:
        choice = ""
    if choice.strip() != "1":
        _refuse("No local model selected")

    endpoint, identity, add_provider, add_resource = _binding(api)
    if add_resource:
        limits = models[0].get("limit")
        if (not isinstance(limits, dict) or not all(type(limits.get(k)) is int for k in ("context", "output"))
                or not 0 < limits["output"] <= limits["context"]):
            _refuse("Strata must advertise valid Compact context and output limits")

    if add_provider:
        api("/control/providers", {"provider_id": endpoint, "adapter_id": "strata-local", "base_url": ORIGIN})
    if add_resource:
        api("/control/resources", {"endpoint_id": endpoint, "registration": {
            "identity": identity, "freshness_ttl_seconds": 120,
            "capabilities": {"context_limit_tokens": limits["context"], "output_limit_tokens": limits["output"]},
        }})

    routes = _rows(api("/control/client-routes"), "routes")
    selected = [route for route in routes if route.get("identity") == identity]
    if len(selected) != 1:
        _refuse("Router did not preview a unique matching local route")
    route = selected[0]
    revision = route.get("route_revision")
    if (route.get("adapter_configured") is not True or route.get("administrator_refusals") != []
            or not isinstance(revision, str) or not revision.strip()):
        _refuse("Router cannot authorize this route; check adapter and administrator policy")
    # The preview omits the endpoint. Recheck it after capturing the revision.
    if _binding(api) != (endpoint, identity, False, False):
        _refuse("Router binding changed during selection; retry")
    return route
