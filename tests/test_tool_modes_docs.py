"""Regression tests for the named-tool mode coverage contract (#39)."""
import json
import os
import re
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def read_repo(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


class ToolModesDocumentation(unittest.TestCase):
    def test_standards_method_requires_public_source_tool_modes(self):
        standards = read_repo("skills/cyberlab/references/standards.md")
        section = re.search(r"## The method\n(?P<body>.*?)\n## ", standards, re.S)
        self.assertIsNotNone(section)
        body = section.group("body")
        self.assertRegex(body, r"names a tool")
        self.assertRegex(body, r"plausible modes")
        self.assertRegex(body, r"source or documentation")
        self.assertRegex(body, r"never an evaluation capture")
        self.assertRegex(body, r"not traced")

    def test_brief_format_has_tool_modes_and_trace_mode_labels(self):
        mission = read_repo("skills/cyberlab/references/mission.md")
        self.assertIn("- Tool modes: <tool> = <mode>", mission)
        self.assertIn("public source or documentation", mission)
        self.assertIn("never infer a mode from an evaluation capture", mission)
        trace_line = next(line for line in mission.splitlines() if line.startswith("- Traces:"))
        self.assertIn("<tool mode it covers", trace_line)

    def test_handoff_uncertainty_lists_uncovered_modes(self):
        skill = read_repo("skills/cyberlab/SKILL.md")
        uncertainty = next(line for line in skill.splitlines() if line.startswith("Uncertainty:"))
        self.assertIn("uncovered tool modes", uncertainty)
        self.assertIn("why it was not traced", uncertainty)

    def test_fuzzer_eval_covers_tcp_udp_or_flags_gap(self):
        evals = json.loads(read_repo("skills/cyberlab/evals/evals.json"))["evals"]
        matches = [
            e for e in evals
            if "fuzzer" in e["prompt"].lower()
            and "tcp" in e["prompt"].lower()
            and "udp" in e["prompt"].lower()
        ]
        self.assertEqual(len(matches), 1)
        expectations = "\n".join(matches[0]["expectations"]).lower()
        self.assertIn("tool modes", expectations)
        self.assertIn("tcp", expectations)
        self.assertIn("udp", expectations)
        self.assertIn("uncertainty", expectations)
        self.assertIn("evaluation capture", expectations)


if __name__ == "__main__":
    unittest.main()
