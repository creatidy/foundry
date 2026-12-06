import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import router_kilo


class RouterKiloTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
