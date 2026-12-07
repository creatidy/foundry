"""Offline checks for the Kilo review prompt contract, not live dispatch."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
LOOP = " ".join((ROOT / ".kilo/command/loop.md").read_text(encoding="utf-8").split())
AGENT = (ROOT / ".kilo/agent/review-architect.md").read_text(encoding="utf-8")
ARCHITECT = " ".join(AGENT.split())


class WorkflowContractTests(unittest.TestCase):
    def test_only_current_non_approval_invokes_architect_before_response(self):
        invalid = LOOP.index("missing, malformed, or stale review is a technical failure")
        approve = LOOP.index("A current, valid `APPROVE` bypasses the architect")
        non_approve = LOOP.index("`REQUEST_CHANGES` or `COMMENT` requires assessment")
        dispatch = LOOP.index("subagent_type: review-architect")
        response = LOOP.index("Verify the architect's evidence before acting")
        self.assertEqual(sorted({invalid, approve, non_approve, dispatch, response}),
                         [invalid, approve, non_approve, dispatch, response])
        self.assertIn("require independent `APPROVE` and recheck head, base and checks", LOOP)

    def test_local_fix_disputed_evidence_and_owner_escalation(self):
        for disposition, role_guard, action in (
            ("IN_SCOPE_FIX", "within existing authority and accepted behavior",
             "Fix reproducible in-scope blockers and get fresh independent review"),
            ("NO_MATERIAL_FINDING", "within the assigned reviewer mandate",
             "Do not patch out-of-mandate or immaterial concerns"),
            ("NEEDS_EVIDENCE", "name the gap and a concrete authorized check",
             "perform the available authorized checks before deciding"),
            ("OWNER_DECISION_NEEDED", "give the exact decision, options, consequences",
             "report the exact decision, options, consequences and evidence"),
        ):
            with self.subTest(disposition=disposition):
                self.assertIn(disposition, ARCHITECT)
                self.assertIn(role_guard, ARCHITECT)
                self.assertIn(action, LOOP)
        self.assertIn("Compare the cost of system expansion with clarifying or narrowing acceptance", ARCHITECT)
        self.assertIn("identify the owning boundary and recommend the smallest coherent correction", ARCHITECT)
        self.assertIn("A cross-cutting defect may still be fixable within scope", LOOP)
        self.assertIn("Advice never replaces the original verdict", LOOP)

    def test_stale_checkout_and_incomplete_assessment_fail_closed(self):
        gate = LOOP.split("After the architect returns", 1)[1]
        for requirement in (
            "before using a recorded assessment, read the actual local branch and HEAD",
            "require a clean checkout on the selected PR branch at the frozen HEAD",
            "the same open, unmerged PR targeting `develop` and exact frozen HEAD/base",
            "Check the assessment's echoed review reference, SHAs, verdict, field types, and dispositions",
            "exactly one assessment per original finding and material COMMENT limitation, no unknown references",
            "Empty assessments are valid only without concerns",
            "Technically prevented or incomplete coverage is not a completed assessment",
        ):
            with self.subTest(requirement=requirement):
                self.assertIn(requirement, gate)

    def test_reentry_and_retry_stay_with_the_original_review(self):
        for requirement in (
            "recover the outstanding review for this candidate from the PR discussion",
            "Reuse an existing valid assessment of that exact review on reentry",
            "record the pending attempt against that review before invoking",
            "existing PR discussion alongside the original review, keyed to its reference and frozen SHAs",
            "at most one retry after changing the failed condition, on the same review",
            "do not self-assess or spend another whole-PR review to bypass this gate",
        ):
            with self.subTest(requirement=requirement):
                self.assertIn(requirement, LOOP)

    def test_architect_permissions_only_allow_read_only_evidence(self):
        header = AGENT.split("---", 2)[1]
        self.assertIn("mode: subagent", header)
        self.assertIn('  "*": deny', header)
        self.assertIn('"**/*.env*": deny', header)
        self.assertIn("external_directory: deny", header)
        self.assertEqual(
            {line for line in header.splitlines() if line.endswith(": allow")},
            {
                '    "*": allow',
                "  glob: allow",
                '  "forgejo-mcp_get_issue_by_index": allow',
                '  "forgejo-mcp_list_issue_comments": allow',
                '  "forgejo-mcp_get_pull_request_by_index": allow',
            },
        )


if __name__ == "__main__":
    unittest.main()
