"""Static check of the review agent's read-only permission boundary."""

from pathlib import Path
import unittest


AGENT = Path(__file__).resolve().parents[1] / ".kilo/agent/review-architect.md"


class WorkflowContractTests(unittest.TestCase):
    def test_architect_permissions_only_allow_read_only_evidence(self):
        header = AGENT.read_text(encoding="utf-8").split("---", 2)[1]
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
