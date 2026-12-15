import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import router_kilo
import local_model


def compact(effort):
    return {
        "model": f"sr-pin:local-{effort}/strata/qwen4-35b-a3b-custom-qwen4-35b-a3b-compact/{effort}",
        "label": "Strata (local Qwen4 Compact)", "reasoning_effort": effort,
        "default_reasoning_effort": effort, "reasoning": {"mode": "enumerated", "allowed_levels": [effort]},
        "total_context_window_tokens": 262144, "effective_input_limit_tokens": 8192,
        "effective_output_limit_tokens": 256, "output_limit_control": None,
        "minimum_request_output_limit_tokens": None,
    }


class RouterKiloTests(unittest.TestCase):
    def test_explicit_compact_summary_without_mi_uses_only_exact_local_target(self):
        resource = {**local_model.TARGET, "resource_id": "custom-local"}
        model = {"provider": "strata", "model": local_model.COMPACT, "variant": "unconfigured"}
        decision = "rd-" + "a" * 32
        target = {"resource": resource, "model": model}
        reply = {"route": {"decision_id": decision, "target": target}}
        completion = {"id": "request", "choices": [{"finish_reason": "stop", "message": {"content": "ok"}}],
                      "x_scarcity_router": {"request_id": "request", "decision_id": decision}}
        router = router_kilo.Router("http://127.0.0.1:8787", "synthetic", 4096, local_compact=True)
        with patch.object(router, "post", side_effect=[reply, completion]) as post:
            result = router.summarize({"title": "test"}, router.select())
            self.assertIsNone(result["mi_selection"])
            constraints = post.call_args_list[0].args[1]["requirement"]["hard_constraints"]
            self.assertEqual(constraints["required_model"], {"provider": "strata", "model": local_model.COMPACT})
            self.assertEqual(constraints["minimum_input_context_tokens"], 4096)
            self.assertEqual(post.call_args.args[1]["model"],
                             f"sr-pin:custom-local/strata/{local_model.COMPACT}/unconfigured@{decision}")
        for obj, change in [(resource, {"entitlement": "paid"}), (resource, {"model": "other"}),
                            (model, {"variant": "high"}), (target, {"reasoning_effort": "low"})]:
            with self.subTest(change=change), patch.dict(obj, change), patch.object(router, "post", return_value=reply):
                with self.assertRaises(router_kilo.WorkflowError):
                    router.select()

    def test_projection_cannot_qualify_default_strata_for_mi(self):
        target = {"resource": {"resource_id": "strata-compact"},
                  "model": {"provider": "strata", "model": router_kilo.QWEN["qwen4-compact"],
                            "variant": "unconfigured"}}
        reply = {"route": {"decision_id": "rd-" + "a" * 32, "target": target}, "decision": {},
                 "mi_projection": {"schema_version": 1, "request_id": "b" * 32},
                 "mi_utilization": {"source": "model_intelligence", "version": "mi.utilization-working/1",
                                    "identifier": "urn:mi:utilization:sha256:" + "c" * 64}}
        router = router_kilo.Router("http://127.0.0.1:8787", "synthetic", 4096)
        with patch.object(router, "post", side_effect=[reply, {"valid": True}]):
            with self.assertRaisesRegex(router_kilo.WorkflowError, "explicit reasoning effort"):
                router.select()

    def test_fixed_effort_refresh_uses_only_current_selection_and_its_limits(self):
        high, off = compact("high"), compact("none")
        high["effective_output_limit_tokens"] = 512
        extension = {"capabilities_version": 1, "pinned_routes": [high, off]}
        response = {"data": [], "x_scarcity_router": extension}
        configs = []

        def inspect(command, *, env, check):
            path = Path(env["XDG_CONFIG_HOME"]) / "kilo/kilo.json"
            text = path.read_text()
            self.assertNotIn("synthetic-key", text)
            config = json.loads(text)
            self.assertEqual(config["model"], command[-1])
            self.assertEqual(config["model"], config["small_model"])
            self.assertEqual(config["enabled_providers"], ["foundry-sr"])
            self.assertNotIn("agent", config)
            self.assertEqual(config["permission"]["bash"], "ask")
            provider = config["provider"]["foundry-sr"]
            self.assertEqual(provider["options"]["baseURL"], "http://127.0.0.1:18887/v1")
            self.assertEqual(config["model"], "foundry-sr/" + next(iter(provider["models"])))
            configs.append((path, provider["models"]))
            return router_kilo.subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {
                "FOUNDRY_SETUP_DIR": root, "FOUNDRY_SR_INFERENCE_KEY": "synthetic-key",
                "FOUNDRY_ROUTER_ORIGIN": "http://127.0.0.1:18887"}, clear=True), \
                patch.object(router_kilo, "binary", return_value="/bin/kilo"), \
                patch.object(router_kilo, "request_json", return_value=response) as request, \
                patch.object(router_kilo.subprocess, "run", side_effect=inspect), \
                patch.object(sys.stdin, "isatty", return_value=True), patch("builtins.input", return_value="1"), \
                patch("sys.stderr", new_callable=io.StringIO) as errors:
            for row, output in [(high, 512), (off, 256)]:
                self.assertEqual(router_kilo.main([]), 0)
                path, models = configs[-1]
                self.assertFalse(path.exists())
                self.assertEqual(models, {row["model"]: {
                    "name": f"Strata (local Qwen4 Compact) (thinking: {row['reasoning_effort']})",
                    "limit": {"context": 262144, "input": 8192, "output": output}}})
                extension["pinned_routes"].remove(row)
            self.assertEqual(router_kilo.main([]), 1)
            # SR omits the extension entirely after the last attestation is withdrawn.
            del response["x_scarcity_router"]
            response["data"] = [{"id": "ordinary", "x_scarcity_router": {"kind": "logical_model"}}]
            with patch("builtins.input", return_value=""):
                self.assertEqual(router_kilo.main([]), 0)
            self.assertEqual(len(configs), 2)
            self.assertIn("No verified Compact thinking choices", errors.getvalue())
            self.assertEqual(router_kilo.main([]), 0)
            self.assertEqual(list(configs[-1][1]), ["ordinary"])
            request.side_effect = router_kilo.WorkflowError("HTTP 403")
            self.assertEqual(router_kilo.main([]), 1)
            self.assertIn("HTTP 403", errors.getvalue())
            self.assertIn("restart make kilo", errors.getvalue())
            self.assertEqual(len(configs), 3)

    def test_unverified_choices_never_become_selectable(self):
        off = compact("none")
        invalid = [compact("medium"), dict(off, reasoning_effort=None), dict(off, default_reasoning_effort="low"),
                   dict(off, total_context_window_tokens=None), dict(off, effective_input_limit_tokens=None),
                   dict(off, label="{env:FOUNDRY_SR_INFERENCE_KEY}"),
                   dict(off, reasoning={"mode": "on_off", "allowed_levels": []}),
                   dict(off, reasoning={"mode": "unknown", "allowed_levels": []})]
        with patch("sys.stderr", new_callable=io.StringIO) as errors:
            for row in invalid:
                self.assertFalse(router_kilo.compact_choices({"capabilities_version": 1, "pinned_routes": [row]}))
            self.assertFalse(router_kilo.compact_choices({"capabilities_version": 2, "pinned_routes": [off]}))
            self.assertIn("expected capabilities v1", errors.getvalue())

    def test_explicit_compact_uses_visible_router_and_never_uses_an_alias(self):
        with patch.dict(os.environ, {"FOUNDRY_SR_INFERENCE_KEY": "test"}, clear=True), \
                patch.object(router_kilo, "binary", return_value="/bin/kilo"), \
                patch.object(router_kilo, "setup_directory", return_value=Path("/unused")), \
                patch.object(router_kilo, "request_json", return_value={"data": []}) as request, \
                patch.object(router_kilo, "launch", return_value=0) as launch:
            self.assertEqual(router_kilo.main(["--model", "strata-compact"]), 0)
            request.assert_called_once_with("http://127.0.0.1:8787/v1/models", token="test",
                                            stage="SR model discovery")
            launch.assert_called_once_with("/bin/kilo", Path("/unused"), "http://127.0.0.1:8787", "test",
                                           router_kilo.COMPACT_PIN)

    def test_only_discovered_logical_models_are_selectable(self):
        response = {"data": [
            {"id": "chat", "x_scarcity_router": {"kind": "routing_alias"}},
            {"id": "sr-pin:test", "x_scarcity_router": {"kind": "logical_model"}},
            {"id": "qwen", "x_scarcity_router": {"kind": "logical_model"}},
        ]}
        with patch.object(router_kilo, "request_json", return_value=response):
            self.assertEqual(list(router_kilo.catalog("http://127.0.0.1:18887", "test")), ["qwen"])

    def test_launch_uses_only_sr_and_does_not_store_key(self):
        with tempfile.TemporaryDirectory() as root, patch.object(router_kilo.subprocess, "run") as run, patch.dict(
                os.environ, {"OPENAI_API_KEY": "foreign", "KILO_CONFIG_CONTENT": "foreign"}):
            run.return_value.returncode = 0
            origin = "http://127.0.0.1:18887"
            model = router_kilo.QWEN["qwen4-compact"]
            self.assertEqual(router_kilo.launch("/bin/kilo", Path(root), origin, "synthetic", model), 0)
            args = run.call_args.args[0]
            env = run.call_args.kwargs["env"]
            text = (Path(env["XDG_CONFIG_HOME"]) / "kilo/kilo.json").read_text()
            config = json.loads(text)
            self.assertEqual(args[-1], config["model"])
            self.assertEqual(config["enabled_providers"], ["foundry-sr"])
            self.assertEqual(config["provider"]["foundry-sr"]["options"]["baseURL"], origin + "/v1")
            self.assertNotIn("synthetic", text)
            self.assertNotIn("OPENAI_API_KEY", env)
            self.assertNotIn("KILO_CONFIG_CONTENT", env)

    def test_compact_launch_preserves_standard_agent_and_model_limits(self):
        with tempfile.TemporaryDirectory() as root, patch.object(router_kilo.subprocess, "run") as run:
            run.return_value.returncode = 0
            router_kilo.launch("/bin/kilo", Path(root), "http://127.0.0.1:8787", "test", router_kilo.COMPACT_PIN)
            config_dir = Path(run.call_args.kwargs["env"]["XDG_CONFIG_HOME"])
            config = json.loads((config_dir / "kilo/kilo.json").read_text())
            model = config["provider"]["foundry-sr"]["models"][router_kilo.COMPACT_PIN]
            self.assertEqual(model, {"name": "Qwen4 Compact"})
            self.assertNotIn("default_agent", config)
            self.assertNotIn("agent", config)
            self.assertEqual(config["permission"]["bash"], "ask")


if __name__ == "__main__":
    unittest.main()
