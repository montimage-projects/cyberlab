"""Checks for the post-hoc re-test of the #91 rules on the benign-noise traces (issue #53, AC3).

Run from the repo root: python3 -m unittest discover -s tests
These tests never start Docker: they check that the committed report records, for every
(scenario, #91 SID) pair mapped in mechanism.md, the alert count of the committed replay output.
"""
import hashlib
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MECHANISM = os.path.join(ROOT, "skills", "cyberlab", "assets", "labs", "benign-noise", "mechanism.md")
POSTHOC = os.path.join(ROOT, "examples", "2026-12-03-benign-noise-posthoc")
ENGINES = {"Snort": "Snort 3.7.3.0", "Suricata": "Suricata 7.0.17"}


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def mapped_pairs(text=None):
    """{(scenario, engine, sid)} from the '#91 rules to re-test' column of mechanism.md."""
    text = read(MECHANISM) if text is None else text
    section = text.split("## Patterns from #91", 1)[1].split("\n## ", 1)[0]
    pairs = set()
    for scenario, rules in re.findall(r"(?m)^\| ([a-z-]+) \| [^|]+ \| ([^|]+) \|$", section):
        for engine, sid in re.findall(r"\b(Snort|Suricata) (\d{7})\b", rules):
            pairs.add((scenario, engine, sid))
    return pairs


PASSES = ("results.tsv", "results-pass2.tsv", "results-pass3.tsv")   # first pass (#53), second (#61), third (#77)


def replay_lines(name):
    lines = read(os.path.join(POSTHOC, name)).splitlines()
    assert lines[0] == "engine\ttrace\tgid:sid\talerts", lines[0]
    return [line.split("\t") for line in lines[1:]]


def replay_counts(passes=PASSES):
    """{(engine, trace, sid): alerts} from the run.sh outputs of both passes."""
    counts = {}
    for name in passes:
        for engine, trace, key, alerts in replay_lines(name):
            if key != "-":
                counts[(engine, trace, key.split(":")[1])] = int(alerts)
    return counts


def report_rows(text=None):
    """{(scenario, engine, sid): (alerts, verdict)} from the report's alert table."""
    text = read(os.path.join(POSTHOC, "README.md")) if text is None else text
    rows = {}
    for scenario, engine, sid, alerts, verdict in re.findall(
            r"(?m)^\| ([a-z-]+) \| (Snort|Suricata) [0-9.]+ \| (\d{7}) \| (\d+) \| ([^|]+) \|$", text):
        rows[(scenario, engine, sid)] = (int(alerts), verdict.strip())
    return rows


class PostHocReport(unittest.TestCase):
    def test_mechanism_maps_at_least_the_91_rules(self):
        pairs = mapped_pairs()
        self.assertIn(("win-keepalive", "Snort", "1091053"), pairs)
        self.assertIn(("tls-retry-reset", "Suricata", "1092002"), pairs)
        self.assertIn(("internet-scan", "Snort", "1091001"), pairs)

    def test_every_mapped_pair_has_a_row_with_the_replay_count(self):
        rows, counts = report_rows(), replay_counts()
        for scenario, engine, sid in sorted(mapped_pairs()):
            with self.subTest(scenario=scenario, sid=sid):
                self.assertIn((scenario, engine, sid), rows, "no report row for a mapped #91 SID")
                alerts, verdict = rows[(scenario, engine, sid)]
                self.assertEqual(alerts, counts.get((engine.lower(), scenario, sid), 0))
                self.assertEqual(verdict, "reproduced" if alerts else "not reproduced")

    def test_every_sid_that_fired_has_a_row(self):
        rows = report_rows()
        for (engine, trace, sid), alerts in replay_counts().items():
            with self.subTest(engine=engine, trace=trace, sid=sid):
                key = (trace, engine.capitalize(), sid)
                self.assertIn(key, rows)
                self.assertEqual(rows[key][0], alerts)

    def test_a_missing_row_is_caught(self):
        text = read(os.path.join(POSTHOC, "README.md"))
        dropped = re.sub(r"(?m)^\| tls-retry-reset \| Suricata [^\n]*\n", "", text)
        self.assertNotIn(("tls-retry-reset", "Suricata", "1092002"), report_rows(dropped))

    def test_every_scenario_is_replayed_by_both_engines(self):
        seen = {tuple(l[:2]) for name in PASSES for l in replay_lines(name)}
        for scenario in re.findall(r"(?m)^## ([a-z-]+)\.pcap$", read(MECHANISM)):
            for engine in ("snort", "suricata"):
                self.assertIn((engine, scenario), seen)

    def test_report_is_labelled_post_hoc_and_lists_engines(self):
        text = read(os.path.join(POSTHOC, "README.md"))
        self.assertTrue(text.startswith("# POST-HOC re-test — not used to set any parameter\n"))
        self.assertIn("No first-pass knob default, scenario, expectation or rule was changed after seeing these results",
                      text)
        for version in ENGINES.values():
            self.assertIn(version, text)
        self.assertIn("### Deviations from #91", text)

    def test_second_pass_is_labelled_and_kept_apart(self):
        text = read(os.path.join(POSTHOC, "README.md"))
        section = text.split("## Second post-hoc pass — a variant designed after the first replay\n", 1)[1]
        section = section.split("\n## ", 1)[0]
        self.assertIn("**Post-hoc, like the first pass, and designed after it.**", section)
        self.assertIn("with the first-pass results in view", section)
        self.assertIn("No parameter, script or expectation of the variant changed after the replay", section)
        self.assertIn("No internet-scan variant was built", section)
        first = {l[1] for l in replay_lines("results.tsv")}
        second = {l[1] for l in replay_lines("results-pass2.tsv")}
        self.assertNotIn("tls-retry-reset-nat", first, "a second-pass trace must not be mixed into the first pass")
        self.assertEqual(second, first | {"tls-retry-reset-nat"})
        same = [l for l in replay_lines("results-pass2.tsv") if l[1] in first]
        self.assertEqual(same, replay_lines("results.tsv"), "the re-run must reproduce every first-pass row")
        rows = report_rows(section)
        for (engine, trace, sid), alerts in replay_counts(("results-pass2.tsv",)).items():
            if trace == "tls-retry-reset-nat":
                self.assertEqual(rows[(trace, engine.capitalize(), sid)][0], alerts)
        counts = replay_counts(("results-pass2.tsv",))
        for engine, sid in (("Snort", "1091001"), ("Suricata", "1092002")):   # zero rows included
            alerts, verdict = rows[("tls-retry-reset-nat", engine, sid)]
            self.assertEqual(alerts, counts.get((engine.lower(), "tls-retry-reset-nat", sid), 0))
            self.assertEqual(verdict, "reproduced" if alerts else "not reproduced")
        self.assertIn("Second-pass variant (designed after the first replay)", read(MECHANISM))

    def test_third_pass_is_labelled_and_kept_apart(self):
        text = read(os.path.join(POSTHOC, "README.md"))
        section = text.split("## Third post-hoc pass — real-tool variants and the US26 batch-3 rules\n", 1)[1]
        section = section.split("\n## ", 1)[0]
        self.assertIn("**Post-hoc, and designed after the batch-3 measurements.**", section)
        self.assertIn("no value was changed after this replay", section)
        third = {l[1] for l in replay_lines("results-pass3.tsv")}
        self.assertEqual(third, {"dns-cdn", "rdp-tls", "tls-nosni", "http-exe-download"})
        earlier = {l[1] for name in PASSES[:2] for l in replay_lines(name)}
        self.assertFalse(third & earlier, "a third-pass trace must not be mixed into an earlier pass")
        rows = report_rows(section)
        for (engine, trace, sid), alerts in replay_counts(("results-pass3.tsv",)).items():
            self.assertEqual(rows[(trace, engine.capitalize(), sid)], (alerts, "reproduced"))
        for rule in ("rule 440", "rule 418"):
            self.assertIn(rule, section)

    def test_committed_traces_match_their_hashes(self):
        sums = read(os.path.join(POSTHOC, "traces", "SHA256SUMS")).split("\n")
        report = read(os.path.join(POSTHOC, "README.md"))
        for line in filter(None, sums):
            digest, name = line.split()
            with self.subTest(trace=name):
                with open(os.path.join(POSTHOC, "traces", name), "rb") as fh:
                    self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), digest)
                self.assertIn("| `%s` | `%s` |" % (name, digest), report)

    def test_mechanism_points_to_the_report(self):
        self.assertIn("examples/2026-12-03-benign-noise-posthoc/README.md", read(MECHANISM))


if __name__ == "__main__":
    unittest.main()
