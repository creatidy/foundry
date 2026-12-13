import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from local_model import choose_route


MODEL = "qwen4-35b-a3b-custom-qwen4-35b-a3b-compact"
PROVIDER = {"provider_id": "strata", "adapter_id": "strata-local", "base_url": "http://127.0.0.1:8080"}
IDENTITY = {"resource_id": "strata-compact", "channel": "server_direct_http", "provider": "strata",
            "model": MODEL, "entitlement": "local_ungated"}


class Router:
    def __init__(self):
        self.inventory = [{"id": MODEL, "limit": {"context": 8192, "output": 4095}}]
        self.providers = []
        self.resources = []
        self.preview = {"identity": IDENTITY, "adapter_configured": True,
                        "administrator_refusals": [], "route_revision": "a" * 64}
        self.posts = []

    def models(self):
        return {"data": self.inventory}

    def __call__(self, path, body=None):
        if body is None:
            return {"/control/providers": {"providers": self.providers},
                    "/control/resources": {"resources": self.resources},
                    "/control/client-routes": {"routes": [self.preview]}}[path]
        self.posts.append((path, body))
        if path == "/control/providers":
            self.providers.append(dict(body, credential_configured=False))
        elif path == "/control/resources":
            identity = body["registration"]["identity"]
            self.resources.append({"resource_id": identity["resource_id"], "identity": identity,
                                   "endpoint_id": body["endpoint_id"], "enabled": True})
        else:
            raise AssertionError(path)


class LocalModelTests(unittest.TestCase):
    def setUp(self):
        self.api = Router()
        self.output = self.enterContext(patch("sys.stdout", new_callable=io.StringIO))
        self.answer = self.enterContext(patch("builtins.input", return_value="1"))

    def test_create_from_inventory_then_reuse_without_writes(self):
        self.api.inventory.insert(0, {"id": "other\x1b[2J"})
        self.assertIs(choose_route(self.api), self.api.preview)
        provider, resource = self.api.posts
        self.assertEqual(provider, ("/control/providers", PROVIDER))
        self.assertEqual(resource[1]["endpoint_id"], "strata")
        registration = resource[1]["registration"]
        self.assertEqual(registration["identity"], IDENTITY)
        self.assertEqual(registration["capabilities"], {"context_limit_tokens": 8192, "output_limit_tokens": 4095})
        self.assertNotIn("strata_reasoning_build", resource[1])
        self.assertNotIn("\x1b", self.output.getvalue())
        self.api.posts.clear()
        self.assertIs(choose_route(self.api), self.api.preview)
        self.assertFalse(self.api.posts)

    def test_cancel_or_unverified_inventory_never_registers(self):
        for inventory in ([], [{"id": "balanced"}], self.api.inventory * 2,
                          [{"id": MODEL, "limit": {"context": 100, "output": True}}]):
            api = Router()
            api.inventory = inventory
            with self.subTest(inventory=inventory), self.assertRaises(ValueError):
                choose_route(api)
            self.assertFalse(api.posts)
        self.answer.return_value = ""
        with self.assertRaises(ValueError):
            choose_route(self.api)
        self.assertFalse(self.api.posts)

    def test_refuse_collisions_disabled_or_paid_bindings_without_repair(self):
        self.api.providers = [dict(PROVIDER, credential_configured=False, base_url="https://example.invalid")]
        with self.assertRaises(ValueError):
            choose_route(self.api)
        self.api.providers[0].update(PROVIDER)
        for changes in ({"enabled": False}, {"endpoint_id": "other"},
                        {"identity": dict(IDENTITY, entitlement="payg_metered")},
                        {"identity": dict(IDENTITY, model="other")}):
            self.api.resources = [{"resource_id": "strata-compact", "identity": IDENTITY,
                                   "enabled": True, "endpoint_id": "strata", **changes}]
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                choose_route(self.api)
        self.assertFalse(self.api.posts)

    def test_only_exact_permitted_preview_is_usable(self):
        original = self.api.preview
        for changes in ({"administrator_refusals": ["resource_blocked"]}, {"adapter_configured": False},
                        {"route_revision": None}, {"identity": dict(IDENTITY, entitlement="payg_metered")}):
            self.api.preview = dict(original, **changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                choose_route(self.api)

    def test_recheck_endpoint_after_preview(self):
        class ReboundRouter(Router):
            def __call__(self, path, body=None):
                if path == "/control/client-routes":
                    self.providers[0]["adapter_id"] = "generic-openai"
                return super().__call__(path, body)

        with self.assertRaises(ValueError):
            choose_route(ReboundRouter())
