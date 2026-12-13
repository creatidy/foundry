import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from model_task import run_task


MODEL = "qwen4-35b-a3b-custom-qwen4-35b-a3b-compact"
IDENTITY = {"resource_id": "local-1", "provider": "strata", "channel": "server_direct_http",
            "model": MODEL, "entitlement": "local_ungated"}
PIN = f"sr-pin:local-1/strata/{MODEL}/unconfigured"
DECISION = "rd-" + "a" * 32
EXACT = PIN + "@" + DECISION
QUALITY = {"task_level": "L0", "capability_minima": {}, "hard_constraints": {"minimum_input_context_tokens": 24}}
BINDING = {"minimum_input_context_tokens": 24, "maximum_output_tokens": 256}
ROUTE = call("/v1/route", {"schema_version": 1, "model": PIN, "requirement": QUALITY, "binding": BINDING})


def selected():
    model = {"provider": "strata", "model": MODEL, "variant": "unconfigured"}
    pin = {"resource_id": "local-1", "model": model, "decision_id": DECISION}
    return {
        "schema_version": 2,
        "route": {
            "schema_version": 2, "status": "selected", "pinned": True, "decision_id": DECISION,
            "target": {"resource": IDENTITY.copy(), "model": model, "quota_pools": []},
            "selection": {
                "decision_schema_version": 2, "selection_input_kind": "runtime_inventory",
                "selected": {"identity": model, "reasoning_effort": None},
                "requirement": {**QUALITY, "hard_constraints": {"minimum_input_context_tokens": 24,
                                                               "minimum_output_tokens": 256}},
            },
        },
        "execution": {
            "model": EXACT, "reasoning_effort": None,
            "execution_requirements": {"schema_version": 2, "requirement": QUALITY,
                                       "binding": {**BINDING, "pinned_target": pin},
                                       "profile_policy_version": None, "profile_expansion": None,
                                       "reasoning_effort": None},
        },
    }


class ModelTaskTests(unittest.TestCase):
    def setUp(self):
        self.output = io.StringIO()
        for stream in ("stdout", "stderr"):
            redirect = patch.object(sys, stream, self.output)
            redirect.start()
            self.addCleanup(redirect.stop)

    def test_readiness_only_sends_structural_demands(self):
        api = Mock(return_value=selected())
        run_task(api, IDENTITY)
        self.assertEqual(api.call_args_list, [ROUTE])
        self.assertIn("No inference", self.output.getvalue())

    def test_one_exact_completion_and_only_escaped_assistant_text(self):
        response = selected()
        text = "Save draft\n\x1b[2JReview figures\u202e"
        message = {"role": "assistant", "content": text, "reasoning_content": "private"}
        api = Mock(side_effect=[response, {"object": "chat.completion", "model": EXACT,
                                           "choices": [{"finish_reason": "stop", "message": message}]}])
        run_task(api, IDENTITY, execute=True)
        self.assertEqual(api.call_args_list, [ROUTE, call("/v1/chat/completions", {
            "model": EXACT, "execution_requirements": response["execution"]["execution_requirements"],
            "max_completion_tokens": 256, "stream": False,
            "messages": [{"role": "user", "content": "Turn these notes into a short checklist: "
                          "save the draft, review the figures, email the report."}],
        })])
        self.assertEqual(self.output.getvalue(), f"Model reply: {json.dumps(text)}\n")

    def test_rejects_nonlocal_or_ambiguous_pin_before_request(self):
        api = Mock()
        for change in ({"entitlement": "payg_metered"}, {"model": "bad/other"}, {"variant": "high"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                run_task(api, {**IDENTITY, **change}, True)
        api.assert_not_called()

    def test_no_inference_on_refusal_or_drift(self):
        for path, value in [
            ("execution", None), ("route.status", "no_solution"), ("route.pinned", False),
            ("route.target.resource.entitlement", "payg_metered"), ("route.decision_id", "rd-" + "b" * 32),
            ("execution.model", "alternative"), ("execution.reasoning_effort", "high"),
            ("execution.execution_requirements.binding.maximum_output_tokens", 512),
            ("execution.execution_requirements.binding.pinned_target.resource_id", "other"),
            ("execution.execution_requirements.requirement", {}),
        ]:
            response = selected()
            node = response
            *keys, field = path.split(".")
            for key in keys:
                node = node[key]
            node[field] = value
            api = Mock(return_value=response)
            with self.subTest(path=path), self.assertRaises(ValueError):
                run_task(api, IDENTITY, True)
            self.assertEqual(api.call_args_list, [ROUTE])

    def test_no_retry_or_diagnostic_leak_on_uncertain_result(self):
        for failure in (TimeoutError("private"), {"error": "private"},
                        {"object": "chat.completion", "model": EXACT, "choices": [
                            {"finish_reason": "length", "message": {"role": "assistant", "content": "private"}}]}):
            api = Mock(side_effect=[selected(), failure])
            with self.assertRaises(ValueError) as error:
                run_task(api, IDENTITY, True)
            self.assertEqual(api.call_count, 2)
            self.assertNotIn("private", str(error.exception) + self.output.getvalue())
