"""First-run profile and handoff tests; no account or external service needed."""

import io
import json
import os
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import first_run


class FirstRunTests(unittest.TestCase):
    def test_select_repository_on_expected_forge_only(self):
        self.assertEqual("creatidy/foundry", first_run.repository("https://forgejo.creatidy.com/Creatidy/foundry/"))
        for value in ("http://forgejo.creatidy.com/creatidy/foundry", "https://else.invalid/o/r",
                      "../foundry", "creatidy/foundry/issues/1", "creatidy/foundry?key=secret"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                first_run.repository(value)

    def test_config_uses_selected_model_and_repository_without_credentials(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {
                "FORGEJO_ACCESS_TOKEN": "synthetic-forgejo", "OPENAI_API_KEY": "synthetic-openai",
                "KILO_CONFIG_CONTENT": "foreign override"}):
            directory = Path(tmp)
            state = {"repo": "creatidy/foundry", "model": "openai/testing"}
            env, workdir = first_run.configured_profile(directory, state, "/usr/bin/forgejo-mcp", connected=True)
            path = Path(env["XDG_CONFIG_HOME"]) / "kilo/kilo.json"
            self.assertEqual(directory / "projects/creatidy/foundry", workdir)
            self.assertEqual(0o600, path.stat().st_mode & 0o777)
            config = json.loads(path.read_text())
            self.assertEqual("openai/testing", config["model"])
            self.assertEqual(config["model"], config["small_model"])
            self.assertEqual(["openai"], config["enabled_providers"])
            self.assertEqual("deny", config["permission"]["bash"])
            self.assertIn("from creatidy/foundry", config["command"]["foundry-issue"]["template"])
            self.assertEqual(["/usr/bin/forgejo-mcp", "--transport", "stdio", "--url", first_run.FORGEJO],
                             config["mcp"]["forgejo"]["command"])
            self.assertNotIn("synthetic-", path.read_text())
            self.assertNotIn("FORGEJO_ACCESS_TOKEN", env)
            self.assertNotIn("OPENAI_API_KEY", env)
            self.assertNotIn("KILO_CONFIG_CONTENT", env)
            first_run.configured_profile(directory, state, "/usr/bin/forgejo-mcp")
            self.assertNotIn("mcp", json.loads(path.read_text()))

    def test_handoff_resumes_the_same_isolated_profile(self):
        with redirect_stdout(io.StringIO()) as output, mock.patch.dict(os.environ, {}, clear=True):
            first_run.forgejo_handoff("creatidy/foundry", Path("/tmp/profile with space"))
        self.assertIn("FOUNDRY_SETUP_DIR='/tmp/profile with space'", output.getvalue())
        self.assertIn("FOUNDRY_SETUP_FORGEJO_REPO=creatidy/foundry", output.getvalue())


if __name__ == "__main__":
    unittest.main()
