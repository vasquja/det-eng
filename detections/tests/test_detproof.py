"""
Gate tests, group `detproof`: detections/detproof_view.py --check-proofs, the step of
the job `proof-sidecars` of detproof-shadow.yml. The proof sidecars of detproof
(detections/proof/<T>/<stem>.proof.yml) must say what the registries say, and each
decision in them must have its owner and its date.

    ProofSidecars  the unmodified copy passes; one planted change to a registry or to a
                   sidecar is rejected with the file and the part that disagrees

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
                            rf"^OK: {len(sidecars)} proof sidecar\(s\) say what the registries say")

    def test_rejects_evidence_changed_in_the_sidecar_only(self):
        """The evidence of a cloud rule still has a registry (the MANIFEST of
        validate_cloud_detections.py, which the cloud validator reads): a sidecar that
        names another fixture disagrees with it."""
        tree = self.tree()
        text = tree.read(PUBLIC)
        line = next(x for x in text.splitlines() if x.startswith("  benign: "))
        tree.replace(PUBLIC, line + "\n", line[:-len(".json")] + "-other.json\n")
        self.assert_rejects(self.check(tree),
                            rf"^FAIL  {PUBLIC}: evidence and the registries disagree$")

    def test_control_waiver_has_no_registry(self):
        """CONTROL: the sidecar is the source of a waiver (check_sufficiency.py reads
        it), so a changed reason is not a disagreement."""
        tree = self.tree()
        tree.replace(SETNS, "container runtimes are filtered", "all is well")
        self.assert_accepts(self.check(tree), r"^OK: \d+ proof sidecar\(s\) ")

    def test_control_budget_has_no_registry(self):
        """CONTROL: the sidecar is the source of a budget (score_benign.py reads it), so
        a changed budget is not a disagreement. The benign gate judges the budget."""
        tree = self.tree()
        text = tree.read(PUBLIC)
        line = next(x for x in text.splitlines() if x.startswith("  max_hits: "))
        tree.replace(PUBLIC, line + "\n", "  max_hits: 999\n")
        self.assert_accepts(self.check(tree), r"^OK: \d+ proof sidecar\(s\) ")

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

    def test_rejects_missing_sidecar(self):
        tree = self.tree()
        tree.remove(PUBLIC)
        self.assert_rejects(self.check(tree), rf"^FAIL  {PUBLIC}: the registries hold entries for "
                                              r"the rule, and the sidecar is missing$")

    def test_rejects_sidecar_for_no_rule(self):
        tree = self.tree()
        tree.write("detections/proof/T1611/no_such_rule.proof.yml", tree.read(SETNS))
        self.assert_rejects(self.check(tree),
                            r"^FAIL  detections/proof/T1611/no_such_rule\.proof\.yml: no rule file "
                            r"detections/sigma/T1611/no_such_rule\.yml$")

    def test_write_proofs_keeps_owners_and_dates_and_needs_them_for_a_new_entry(self):
        tree = self.tree()
        before = tree.read(SETNS)
        result = tree.run(GATE, "--write-proofs")
        self.assert_accepts(result, r"^Wrote \d+ proof sidecar\(s\) to detections/proof \(0 new entries, "
                                    r"0 sidecar\(s\) removed\)\.$")
        self.assertEqual(tree.read(SETNS), before)
        tree.replace(SETNS, "  owner: '@vasquja'\n", "")
        self.assert_rejects(tree.run(GATE, "--write-proofs"),
                            r"^ERROR T1611/setns_namespace_join\.yml: waiver chokepoint is new: a "
                            r"person names its owner and its date\. Give --owner and --expires$")


if __name__ == "__main__":
    unittest.main()
