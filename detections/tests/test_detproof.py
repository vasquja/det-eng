"""
Gate tests, group `detproof`: detections/detproof_view.py --check-proofs, the step of
the job `proof-sidecars` of detproof-shadow.yml. The proof sidecars of detproof
(detections/proof/<T>/<stem>.proof.yml) are the source of what they hold: each one
must be for a rule, each decision in them must have its owner and its date, and the
cloud validator must be able to read each entry of `evidence`.

    ProofSidecars  the unmodified copy passes; one planted change to a sidecar is
                   rejected with the file and the part that is wrong

    python3 -B -m unittest discover -s detections/tests -p 'test_detproof.py' -v
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gatelib  # noqa: E402  (the line above makes it importable with `-t .` too)

GATE = "detections/detproof_view.py"
# A rule with a chokepoint waiver, and a cloud rule with evidence, a budget above 0 and
# expected differences.
SETNS = "detections/proof/T1611/setns_namespace_join.proof.yml"
PUBLIC = "detections/proof/T1537/aws_resource_policy_made_public.proof.yml"
PUBLIC_KEY = "T1537/aws_resource_policy_made_public.yml"


class ProofSidecars(gatelib.GateCase):
    PARTS = gatelib.DETECTIONS

    def check(self, tree):
        return tree.run(GATE, "--check-proofs")

    def test_ci_runs_the_check(self):
        commands = gatelib.ci_commands(GATE)
        self.assertIn("python3 detections/detproof_view.py --check-proofs", commands)
        # ci_step() refuses a soft step: the check is a hard gate.
        gatelib.ci_step("detproof-shadow.yml", "proof-sidecars",
                               "detections/detproof_view.py --check-proofs")

    def test_control_good_tree_is_accepted(self):
        """CONTROL: the copy holds sidecars, and the gate read each one."""
        good = self.good()
        sidecars = good.glob("detections/proof/*/*.proof.yml")
        self.assertGreater(len(sidecars), 0, "the copy holds no sidecar: the control is vacuous")
        self.assert_accepts(self.check(good),
                            rf"^OK: {len(sidecars)} proof sidecar\(s\): each one is for a rule")

    def test_control_evidence_has_no_registry(self):
        """CONTROL: the sidecar is the source of the evidence of a cloud rule (the cloud
        validator reads it), so another fixture name is not a disagreement here. The
        cloud validator fails on a fixture that does not exist."""
        tree = self.tree()
        text = tree.read(PUBLIC)
        line = next(x for x in text.splitlines() if x.startswith("  benign: "))
        tree.replace(PUBLIC, line + "\n", line[:-len(".json")] + "-other.json\n")
        self.assert_accepts(self.check(tree), r"^OK: \d+ proof sidecar\(s\): ")

    def test_rejects_evidence_entry_that_the_cloud_validator_cannot_read(self):
        tree = self.tree()
        text = tree.read(PUBLIC)
        line = next(x for x in text.splitlines() if x.startswith("  provider: "))
        tree.replace(PUBLIC, line + "\n", "")
        self.assert_rejects(self.check(tree),
                            rf"^FAIL  {PUBLIC}: evidence entry 1: want the keys trr, provider, "
                            r"note, attack, benign and marker; got ")

    def test_control_waiver_has_no_registry(self):
        """CONTROL: the sidecar is the source of a waiver (check_sufficiency.py reads
        it), so a changed reason is not a disagreement."""
        tree = self.tree()
        tree.replace(SETNS, "container runtimes are filtered", "all is well")
        self.assert_accepts(self.check(tree), r"^OK: \d+ proof sidecar\(s\): ")

    def test_control_budget_has_no_registry(self):
        """CONTROL: the sidecar is the source of a budget (score_benign.py reads it), so
        a changed budget is not a disagreement. The benign gate judges the budget."""
        tree = self.tree()
        text = tree.read(PUBLIC)
        line = next(x for x in text.splitlines() if x.startswith("  max_hits: "))
        tree.replace(PUBLIC, line + "\n", "  max_hits: 999\n")
        self.assert_accepts(self.check(tree), r"^OK: \d+ proof sidecar\(s\): ")

    def test_rejects_expected_difference_without_owner(self):
        """An expected difference has no registry (check_variants.py reads the sidecar),
        and it is a decision of a person: the check wants its owner."""
        tree = self.tree()
        text = tree.read(PUBLIC)
        start = text.index("expected_differences:")
        self.assertIn("  owner: '@vasquja'\n", text[start:])
        tree.write(PUBLIC, text[:start] + text[start:].replace("  owner: '@vasquja'\n", "", 1))
        self.assert_rejects(self.check(tree),
                            rf"^FAIL  {PUBLIC}: expected difference multi \S+ \S+: no owner$")

    def test_rejects_waiver_without_owner(self):
        tree = self.tree()
        tree.replace(SETNS, "  owner: '@vasquja'\n", "")
        self.assert_rejects(self.check(tree), rf"^FAIL  {SETNS}: waiver chokepoint: no owner$")

    def test_rejects_waiver_without_date(self):
        tree = self.tree()
        text = tree.read(SETNS)
        line = next(x for x in text.splitlines() if x.startswith("  expires: "))
        tree.replace(SETNS, line + "\n", "")
        self.assert_rejects(self.check(tree), rf"^FAIL  {SETNS}: waiver chokepoint: no expires$")

    def test_rejects_budget_that_accepts_noise_without_owner_and_date(self):
        tree = self.tree()
        text = tree.read(PUBLIC)
        start = text.index("budget:")
        end = text.index("expected_differences:")
        block = text[start:end]
        kept = "".join(line + "\n" for line in block.splitlines()
                       if not line.startswith(("  owner:", "  expires:")))
        self.assertNotEqual(kept, block, "the plant removed no line")
        tree.write(PUBLIC, text[:start] + kept + text[end:])
        self.assert_rejects(self.check(tree), rf"^FAIL  {PUBLIC}: budget: no owner and no expires$")

    def test_rejects_sidecar_for_no_rule(self):
        tree = self.tree()
        tree.write("detections/proof/T1611/no_such_rule.proof.yml", tree.read(SETNS))
        self.assert_rejects(self.check(tree),
                            r"^FAIL  detections/proof/T1611/no_such_rule\.proof\.yml: no rule file "
                            r"detections/sigma/T1611/no_such_rule\.yml$")

    def test_the_view_leaves_out_the_keys_that_detproof_does_not_know(self):
        """`--out` writes the evidence of a rule with the keys of detproof only."""
        tree = self.tree()
        self.assertIn("  provider: ", tree.read(PUBLIC))
        self.assert_accepts(tree.run(GATE, "--out", "view"), r"^Wrote view: \d+ rule\(s\), ")
        view = tree.read("view/detections/sigma/" + PUBLIC_KEY[:-len(".yml")] + ".proof.yml")
        self.assertIn("evidence:\n- attack: ../../cloud/fixtures/", view)
        for key in ("trr", "provider", "note"):
            self.assertNotRegex(view, rf"(?m)^[ -] {key}: ")

    def test_the_view_holds_the_committed_score_snapshot(self):
        """`--out` writes detections/benign/scores.json as it is committed, in the format
        of detproof. A wrong number goes into the view, so that detproof can find it, and a
        slice whose entry is not true does not get the digest that detproof computes."""
        tree = self.tree()
        self.assert_accepts(tree.run(GATE, "--out", "good"), r"^Wrote good: \d+ rule\(s\), ")
        self.assertIn('benign_scores = "benign/scores.json"\n', tree.read("good/detproof.toml"))
        good = tree.read_json("good/benign/scores.json")
        committed = tree.read_json("detections/benign/scores.json")
        rule, view_rule = PUBLIC_KEY, "detections/sigma/" + PUBLIC_KEY
        self.assertGreater(committed["rules"][rule]["hits"], 0, "the plant would change nothing")
        self.assertEqual({key: entry["hits"] for key, entry in good["rules"].items()},
                         {"detections/sigma/" + key: entry["hits"]
                          for key, entry in committed["rules"].items()})
        name = sorted(committed["slices"])[0]

        def plant(doc):
            doc["rules"][rule]["hits"] = 0
            doc["slices"][name]["events"] += 1
            return doc

        tree.edit_json("detections/benign/scores.json", plant)
        self.assert_accepts(tree.run(GATE, "--out", "bad"), r"^Wrote bad: \d+ rule\(s\), ")
        bad = tree.read_json("bad/benign/scores.json")
        self.assertEqual(bad["rules"][view_rule]["hits"], 0)
        self.assertEqual(bad["slices"][name]["sha256"], committed["slices"][name]["digest"])
        self.assertNotEqual(bad["slices"][name], good["slices"][name])


if __name__ == "__main__":
    unittest.main()
