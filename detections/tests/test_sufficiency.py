"""
Gate tests, group `sufficiency`: the gates that decide if a rule's own cases are
enough (detection-quality.yml jobs rule-cases, check-sufficiency and
sufficiency-ratchet) and the libraries under them (sigma_eval, sigma_explain).

    RuleCases             detections/rule_cases.py, and through it the event table of
                          detections/sigma_eval.py (EventTable)
    SigmaEvalImportGuard  the import guard of detections/sigma_eval.py, reached
                          through detections/rule_cases.py
    CheckSufficiency      detections/check_sufficiency.py (R0, R1, R2 and its
                          waivers, R3, R4)
    SufficiencyRatchet    the sufficiency-ratchet job: check_sufficiency.py --json
                          for the base, --baseline for the head; and one run of its
                          change proof, check_mutants.py (more in test_mutants.py)
    SigmaExplainSelfTest  detections/sigma_explain.py --self-test (the grader)

Planted artifacts: detections/tests/known_bad/sufficiency/.
How the harness works: gatelib.py and README.md in this directory.

    python3 -B -m unittest discover -s detections/tests -p 'test_sufficiency.py' -v
"""

import json
import os
import re
import shutil
import string
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gatelib  # noqa: E402  (the line above makes it importable with `-t .` too)

# A @gatelib.known_gap test states the wanted behaviour in its LAST assertion, one
# assert_rejects(). Every assertion before it is a plain one (assertEqual, assert_saw):
# it proves that the planted artifact is bad, or that the gate read it, and when it
# fails the test fails, whatever the gate does.

# The real rule that several tests change in a copy, and its sidecar.
AFINET_RULE = "detections/sigma/T1040/afinet_raw_socket.yml"
AFINET_CASES = "detections/sigma/T1040/afinet_raw_socket.cases.jsonl"
# A real cloud rule, and the hard benign fixture of its MANIFEST row.
LEAKED_KEY = "T1078.004/aws_leaked_access_key_recon.yml"
LEAKED_KEY_BENIGN = "detections/cloud/fixtures/trr9012/benign.json"


def drop_cases(tree, sidecar, drop):
    """Delete from a sidecar of the copy every case for which drop(case) is true.
    At least one case must go and one must stay; returns the names of those gone."""
    cases = tree.read_jsonl(sidecar)
    gone = [case["name"] for case in cases if drop(case)]
    if not gone or len(gone) == len(cases):
        raise ValueError(f"drop_cases({sidecar}): {len(gone)} of {len(cases)} case(s) match")
    tree.write_jsonl(sidecar, [case for case in cases if case["name"] not in gone])
    return gone


def edit_cases(tree, sidecar, change):
    """Apply change(case) to every case of a sidecar of the copy (change the case in
    place). An edit that changes no case fails: the artifact would not be planted."""
    cases = tree.read_jsonl(sidecar)
    before = json.dumps(cases, sort_keys=True)
    for case in cases:
        change(case)
    if json.dumps(cases, sort_keys=True) == before:
        raise ValueError(f"edit_cases({sidecar}) changed nothing: the artifact is not planted")
    tree.write_jsonl(sidecar, cases)


def report_row(result, rule):
    """The row of `rule` (`T1040/afinet_raw_socket.yml`) in the table that
    check_sufficiency.py prints, as {column: text}."""
    for line in result.stdout.splitlines():
        cells = line.split()
        if len(cells) >= 7 and cells[0] == rule:
            return dict(zip(("rule", "platform", "positive", "cases", "neg", "items", "status"),
                            cells))
    raise AssertionError(f"check_sufficiency.py printed no row for {rule}:\n" + result.describe())


class RuleCases(gatelib.GateCase):
    """detections/rule_cases.py, as the rule-cases job runs it: no argument, every
    sidecar under detections/sigma/."""

    GATE = "detections/rule_cases.py"
    PARTS = gatelib.DETECTIONS      # the gate reads nothing outside detections/

    def test_control_good_tree_is_accepted(self):
        """CONTROL: the unmodified copy passes, and the gate ran every sidecar in it."""
        good = self.good()
        sidecars = good.glob("detections/sigma/*/*.cases.jsonl")
        self.assertGreater(len(sidecars), 0, "the copy holds no sidecar: the control is vacuous")
        result = good.run(self.GATE)
        self.assert_accepts(result, rf"^All cases hold \({len(sidecars)} rule file\(s\)\)\.$")

    def test_ci_runs_the_gate_without_arguments(self):
        """The command of these tests is the command of the rule-cases job."""
        self.assertEqual(gatelib.ci_commands(self.GATE),
                         ["python3 detections/rule_cases.py | tee /tmp/rule-cases.out"])

    def test_rejects_trivial_near_miss(self):
        """A near-miss whose only event shares nothing with the rule proves no single
        flip: the gate must grade it trivial and fail."""
        tree = self.tree()
        tree.plant("sufficiency/trivial_near_miss", "detections/sigma/T9999")
        result = tree.run(self.GATE)
        self.assert_rejects(
            result,
            r"^FAIL  T9999/planted_trivial_near_miss\.yml :: near-miss  unrelated-file-read: "
            r"declared near-miss on \['sel\.a0'\], but the analysis grades it trivial: "
            r"no positive item of the rule holds",
            exit_code=1)
        # One planted defect, one problem: nothing else in the copy failed.
        self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)
        # The sound positive of the planted rule still passes: the gate ran the rule.
        self.assertIn("ok    T9999/planted_trivial_near_miss.yml :: positive   packet-socket: fires",
                      result.stdout)

    def test_ci_step_fails_when_the_gate_fails(self):
        """The rule-cases step pipes the gate into `tee`. Run that step as GitHub
        Actions does: the gate's exit code must reach the step."""
        step = gatelib.ci_step("detection-quality.yml", "rule-cases", self.GATE)
        tree = self.tree()
        tree.plant("sufficiency/trivial_near_miss", "detections/sigma/T9999")
        self.assert_rejects(tree.run_step(step), r"but the analysis grades it trivial", exit_code=1)

    def test_rejects_hidden_rule_file(self):
        """A rule and its sidecar in dotfiles under detections/sigma/T<id>/. The globs
        of the gates (`*/*.yml`, `*/*.cases.jsonl`) skip such a name, so no gate would
        check the rule: the import guard of sigma_eval.py refuses the two names before
        the gate reads a rule (R0 of check_sufficiency.py refuses the same names)."""
        tree = self.tree()
        tree.plant("sufficiency/hidden_rule/hidden.yml", "detections/sigma/T1040/.hidden.yml")
        tree.plant("sufficiency/hidden_rule/hidden.cases.jsonl",
                   "detections/sigma/T1040/.hidden.cases.jsonl")
        result = tree.run(self.GATE)
        self.assert_rejects(result, r"^refusing to import pySigma: .*, and no name there may "
                                    r"start with a dot \(the gates find the rules with the globs",
                            exit_code=1)
        self.assertEqual(result.stderr.split("Move or delete:\n")[1],
                         "  detections/sigma/T1040/.hidden.cases.jsonl\n"
                         "  detections/sigma/T1040/.hidden.yml\n",
                         "the guard does not name exactly the two planted files")
        self.assertEqual(result.stdout, "", "the gate read a rule before the guard stopped it")

    # ---- more defects of a sidecar ------------------------------------------------
    # known_bad/sufficiency/bad_cases/ holds one sound rule (two discriminating items,
    # a0 and a1, and one filter), one sidecar without a defect (sound.cases.jsonl) and
    # sidecars with one defect each. A test plants the rule and ONE sidecar as
    # detections/sigma/T9999/planted_rule.{yml,cases.jsonl}. The glob of the CI
    # command is proven by test_rejects_trivial_near_miss; these variants name the
    # planted rule as the argument, which runs the same checks in 0.3 s.

    PLANTED_RULE = "detections/sigma/T9999/planted_rule.yml"
    PLANTED_CASES = "detections/sigma/T9999/planted_rule.cases.jsonl"
    POSITIVE_FIRES = "ok    T9999/planted_rule.yml :: positive   packet-raw-socket: fires\n"

    def plant_bad_cases(self, sidecar):
        tree = self.tree()
        tree.plant("sufficiency/bad_cases/planted_rule.yml", self.PLANTED_RULE)
        tree.plant(f"sufficiency/bad_cases/{sidecar}.cases.jsonl", self.PLANTED_CASES)
        return tree

    def run_bad_cases(self, sidecar):
        return self.plant_bad_cases(sidecar).run(self.GATE, self.PLANTED_RULE)

    def test_control_planted_rule_with_sound_cases_is_accepted(self):
        """CONTROL of the variants below: the planted rule is sound. With the sidecar
        that has no defect the gate accepts the pair, and it judged every case. So
        each rejection below comes from the one defect of its sidecar."""
        tree = self.plant_bad_cases("sound")
        cases = tree.read_jsonl(self.PLANTED_CASES)
        self.assertEqual(sorted({case["kind"] for case in cases}),
                         ["benign", "filtered", "near-miss", "positive"])
        result = tree.run(self.GATE, self.PLANTED_RULE)
        self.assert_accepts(result, r"^All cases hold \(1 rule file\(s\)\)\.$")
        self.assertEqual(re.findall(r"(?m)^ok    T9999/planted_rule\.yml :: \S+ +(\S+): ",
                                    result.stdout), [case["name"] for case in cases])

    def test_rejects_near_miss_that_declares_the_wrong_item(self):
        """`breaks` must name the single flip that fires the rule. The planted
        near-miss keeps a0 and breaks a1, and it declares `breaks: ["sel.a0"]`."""
        result = self.run_bad_cases("near_miss_wrong_item")
        self.assert_rejects(
            result,
            r"^FAIL  T9999/planted_rule\.yml :: near-miss  packet-dgram-socket: declared to "
            r"break \['sel\.a0'\], but flipping that alone does not fire the rule "
            r"\(single atoms that do: sel\.a1\)$",
            exit_code=1)
        self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)
        self.assertIn("ok    T9999/planted_rule.yml :: positive   packet-raw-socket: fires",
                      result.stdout)

    def test_rejects_near_miss_two_flips_from_firing(self):
        """A near-miss is ONE flip from firing. The planted one breaks a0 and a1."""
        result = self.run_bad_cases("near_miss_two_items")
        self.assert_rejects(
            result,
            r"^FAIL  T9999/planted_rule\.yml :: near-miss  inet-stream-socket: declared "
            r"near-miss on \['sel\.a0'\], but the analysis grades it distant: some positive "
            r"item holds, but no single item flip fires the rule$",
            exit_code=1)
        self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)
        self.assertIn("ok    T9999/planted_rule.yml :: positive   packet-raw-socket: fires",
                      result.stdout)

    def test_rejects_positive_that_does_not_fire(self):
        """A positive case must fire the rule. The planted one has a0 '2'; the rule
        needs '11'."""
        result = self.run_bad_cases("positive_does_not_fire")
        self.assert_rejects(
            result,
            r"^FAIL  T9999/planted_rule\.yml :: positive   inet-raw-socket-declared-positive: "
            r"expected a match, got near-miss \(one flip would fire it: sel\.a0\)$",
            exit_code=1)
        self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)

    def test_rejects_benign_case_on_which_the_rule_fires(self):
        """A declared negative must not fire the rule. The planted benign case holds
        the event of the positive case."""
        result = self.run_bad_cases("benign_that_fires")
        self.assert_rejects(
            result,
            r"^FAIL  T9999/planted_rule\.yml :: benign     packet-raw-socket-declared-benign: "
            r"expected no match, but the rule fires \(benign case\)$",
            exit_code=1)
        self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)
        self.assertIn(self.POSITIVE_FIRES, result.stdout)

    def test_rejects_each_other_kind_of_negative_on_which_the_rule_fires(self):
        """The same defect for the three other kinds of negative: one more case in the
        sound sidecar, which holds the event of the positive case and declares it a
        confounder, a near-miss or a filtered case."""
        tree = self.plant_bad_cases("sound")
        sound = tree.read_jsonl(self.PLANTED_CASES)
        for kind, breaks in (("confounder", None), ("near-miss", ["sel.a1"]),
                             ("filtered", ["allow.comm"])):
            with self.subTest(kind=kind):
                planted = dict(sound[0], name="packet-raw-socket-declared-negative", kind=kind,
                               why="PLANTED DEFECT: the event of the positive case")
                if breaks:
                    planted["breaks"] = breaks
                tree.write_jsonl(self.PLANTED_CASES, sound + [planted])
                result = tree.run(self.GATE, self.PLANTED_RULE)
                self.assert_rejects(
                    result,
                    rf"^FAIL  T9999/planted_rule\.yml :: {kind} +packet-raw-socket-declared-"
                    rf"negative: expected no match, but the rule fires \({kind} case\)$",
                    exit_code=1)
                self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)

    def test_rejects_sidecar_line_that_is_not_json(self):
        """Each line of a sidecar is one case. The planted second line is cut off in
        the middle of its events (a write that did not end, a bad merge), so the
        case that it was is not judged: the gate must fail the file."""
        result = self.run_bad_cases("line_not_json")
        self.assert_rejects(result, r"^ERROR T9999/planted_rule\.yml: line 2: not JSON \(",
                            exit_code=1)
        self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)
        self.assertIn(self.POSITIVE_FIRES, result.stdout)

    # One changed value in the second line of the sound sidecar (its near-miss), and
    # the words of the gate for it. Without the check, the first, the second and the
    # fifth would pass as cases, and the others would end the gate with a traceback.
    # Each error of a line that has a name (a string) names the case.
    CASE = r"case 'packet-dgram-socket': "
    MALFORMED_LINES = (
        ("a kind that is no kind", lambda case: case.update(kind="negative"),
         CASE + r"unknown kind 'negative'"),
        ("no why", lambda case: case.pop("why"), CASE + r"missing why"),
        ("a near-miss without breaks", lambda case: case.pop("breaks"),
         CASE + r"a near-miss case must declare `breaks`"),
        ("no event", lambda case: case.update(events=[]),
         CASE + r"events must be a non-empty list"),
        ("the name of another case", lambda case: case.update(name="packet-raw-socket"),
         r"duplicate name 'packet-raw-socket'"),
        ("a kind that is no string", lambda case: case.update(kind=["near-miss"]),
         CASE + r"unknown kind \['near-miss'\]"),
        ("a name that is no string", lambda case: case.update(name=["packet-dgram-socket"]),
         r"the name is an array, not a string"),
        ("no name", lambda case: case.pop("name"), r"missing name"),
        ("breaks that names no atom", lambda case: case.update(breaks={"sel.a1": True}),
         CASE + r"`breaks` must be an atom name or a list of atom names \(strings\)"),
        ("breaks with an atom that is no string", lambda case: case.update(breaks=[1]),
         CASE + r"`breaks` must be an atom name or a list of atom names \(strings\)"),
    )

    def test_rejects_case_line_that_is_not_a_case(self):
        """A line that is JSON and not a well-formed case fails the file: the gate
        does not judge it as something else, and does not skip it."""
        tree = self.plant_bad_cases("sound")
        sound = tree.read(self.PLANTED_CASES)
        for label, change, message in self.MALFORMED_LINES:
            with self.subTest(label):
                tree.write(self.PLANTED_CASES, sound)
                cases = tree.read_jsonl(self.PLANTED_CASES)
                self.assertEqual(cases[1]["kind"], "near-miss")
                change(cases[1])
                tree.write_jsonl(self.PLANTED_CASES, cases)
                result = tree.run(self.GATE, self.PLANTED_RULE)
                self.assert_rejects(result, rf"^ERROR T9999/planted_rule\.yml: line 2: {message}$",
                                    exit_code=1)
                self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)
                self.assertIn(self.POSITIVE_FIRES, result.stdout)

    def test_rejects_sidecar_without_its_rule(self):
        """A sidecar whose rule is gone (deleted, or renamed without it) tests nothing.
        The planted sidecar is the sound one, without the rule. The command is the
        command of CI: the gate finds the sidecars with a glob."""
        tree = self.tree()
        tree.plant("sufficiency/bad_cases/sound.cases.jsonl", self.PLANTED_CASES)
        result = tree.run(self.GATE)
        self.assert_rejects(
            result, r"^ERROR T9999/planted_rule\.yml: a cases file exists but the rule does not$",
            exit_code=1)
        self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)

    def test_rejects_event_keys_that_differ_only_in_letter_case(self):
        """One event of the planted positive has the keys `comm` and `Comm`. The events
        of a case share one SQLite table, whose column names have no letter case, so
        the case cannot be judged: the gate names the rule, the line and the case in
        an ERROR line, and does not stop with a traceback."""
        tree = self.plant_bad_cases("keys_differ_by_case")
        # The artifact is bad in one way: one event has the keys `comm` and `Comm`.
        case, = tree.read_jsonl(self.PLANTED_CASES)
        keys = list(case["events"][0])
        self.assertEqual(sorted(key for key in keys if key.lower() == "comm"), ["Comm", "comm"])
        self.assertEqual(len({key.lower() for key in keys}), len(keys) - 1)
        # Without the key `Comm` the gate accepts the same pair.
        sound = self.plant_bad_cases("keys_differ_by_case")
        edit_cases(sound, self.PLANTED_CASES, lambda case: case["events"][0].pop("Comm"))
        accepted = sound.run(self.GATE, self.PLANTED_RULE)
        self.assert_accepts(accepted, r"^All cases hold \(1 rule file\(s\)\)\.$")
        self.assertIn(f"ok    T9999/planted_rule.yml :: positive   {case['name']}: fires\n",
                      accepted.stdout)
        result = tree.run(self.GATE, self.PLANTED_RULE)
        self.assert_rejects(
            result,
            r"^ERROR T9999/planted_rule\.yml: line 1: case 'packet-raw-socket-two-comm-keys': "
            r"event 1 of 1: keys that differ only by case: Comm / comm, which SQLite reads as "
            r"one column name \(one event table cannot hold the event\)$", exit_code=1)
        self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)

    def test_control_keys_that_differ_only_in_letter_case_in_two_events(self):
        """CONTROL of the test above: `comm` in one event of a case and `Comm` in the
        other. No event holds both, so the keys share one column of the table, and the
        rule reads `Comm` as it reads a field in SQLite (detections/SEMANTICS.md, "Field
        names"). The planted filtered case holds an openat() by `cat` (key `comm`) and
        the socket of tcpdump with the key `Comm`: the filter `allow.comm` reads
        `tcpdump`, so the case is filtered on that item. Before roadmap item R2d the
        gate refused the case (`event keys that differ only by case: Comm / comm`).
        Keys that differ in the letter case of a letter that is not ASCII (`Ä`, `ä`)
        are two columns, also in one event, as SQLite reads them."""
        tree = self.plant_bad_cases("sound")
        cases = tree.read_jsonl(self.PLANTED_CASES)
        file_open, tcpdump = cases[3]["events"][0], cases[2]["events"][0]
        self.assertEqual((file_open["comm"], tcpdump["comm"]), ("cat", "tcpdump"))
        spelled = {("Comm" if key == "comm" else key): value for key, value in tcpdump.items()}
        cases.append(dict(cases[2], name="tcpdump-allowlisted-two-spellings",
                          events=[file_open, spelled]))
        cases.append(dict(cases[0], name="packet-raw-socket-non-ascii-keys",
                          events=[dict(cases[0]["events"][0], **{"\u00c4": "1", "\u00e4": "2"})]))
        tree.write_jsonl(self.PLANTED_CASES, cases)
        result = tree.run(self.GATE, self.PLANTED_RULE)
        self.assert_accepts(result, r"^All cases hold \(1 rule file\(s\)\)\.$")
        self.assertIn("ok    T9999/planted_rule.yml :: filtered   tcpdump-allowlisted-two-"
                      "spellings: filtered on allow.comm\n", result.stdout)
        self.assertIn("ok    T9999/planted_rule.yml :: positive   packet-raw-socket-non-ascii-"
                      "keys: fires\n", result.stdout)

    def test_correlation_reads_keys_of_two_events_that_differ_only_in_letter_case(self):
        """The correlation of T1620 (memfd_create, then execveat of the same pid within
        10 s) groups by `pid` and reads the time in `timestamp`. Three planted cases
        whose execveat event spells one of the two keys in another letter case. The
        compiled correlation reads the key as the field (SQLite), and so must the
        analysis of the gate, which grades a case in Python: the execveat 30 s later
        with `Timestamp` is a near-miss on the timespan, the execveat of another pid
        with `PID` is a near-miss on group-by, and with `PID` of the same pid the case
        fires. (Before, the analysis read only the exact key: the gate ended with a
        traceback of EventTable on the first, and graded the second distant, `no
        group-by value for pid`.)"""
        tree = self.tree()
        rule = "detections/sigma/T1620/memfd_create_execveat.yml"
        sidecar = rule[:-len(".yml")] + ".cases.jsonl"
        self.assertIn("group-by:", tree.read(rule))
        first, second = tree.read_jsonl(sidecar)[0]["events"]
        self.assertEqual((first["syscall"], second["syscall"]), ("memfd_create", "execveat"))
        self.assertEqual(first["pid"], second["pid"])

        def respelled(event, key, new, value=None):
            return {(new if k == key else k): (v if k != key or value is None else value)
                    for k, v in event.items()}
        planted = [
            {"name": "planted-too-late-Timestamp", "kind": "near-miss", "breaks": ["timespan"],
             "why": "planted", "events": [first, respelled(second, "timestamp", "Timestamp",
                                                           "2026-10-12 13:00:30.000")]},
            {"name": "planted-two-pids-PID", "kind": "near-miss", "breaks": ["group-by"],
             "why": "planted", "events": [first, respelled(second, "pid", "PID",
                                                           first["pid"] + 1)]},
            {"name": "planted-same-pid-PID", "kind": "positive", "why": "planted",
             "events": [first, respelled(second, "pid", "PID")]}]
        self.assertEqual(first["timestamp"][:17], "2026-10-12 13:00:")
        tree.append(sidecar, "".join(json.dumps(case) + "\n" for case in planted))
        result = tree.run(self.GATE, rule)
        self.assertNotIn("Traceback", result.output)
        self.assert_accepts(result, r"^All cases hold \(1 rule file\(s\)\)\.$")
        for line in ("near-miss  planted-too-late-Timestamp: near-miss on timespan",
                     "near-miss  planted-two-pids-PID: near-miss on group-by",
                     "positive   planted-same-pid-PID: fires"):
            self.assertIn(f"\nok    T1620/memfd_create_execveat.yml :: {line}\n", result.stdout)

    # One changed near-miss (the second line of the sound sidecar), whose events
    # cannot be put in one event table, and the words of the gate for it. Without
    # the check, an event that is not an object (null, a number, an array, a string)
    # ends the gate with a traceback of flatten(), and each event that the table
    # refuses (a clash, `_rowid` or `rowid` in any letter case, an integer outside 64
    # bits) with a traceback of the EventError of sigma_eval.EventTable; the two keys
    # that flatten to one pass, and the gate judges an event that lost a value. (Before
    # R2d, `_rowid` and `rowid` passed too, and an integer outside 64 bits ended the
    # gate with an OverflowError of sqlite3.) Each problem of the table is the text of
    # sigma_eval.event_problem(), the test of the table itself.
    TABLE = r" \(one event table cannot hold the event\)$"
    BAD_EVENTS = (
        # One event holds `proc.Comm` and `proc.comm`.
        ("flat keys of one event", lambda event: [dict(event, proc={"Comm": "x"},
                                                       **{"proc.comm": "x"})],
         r"event 1 of 1: keys that differ only by case: proc\.Comm / proc\.comm, which "
         r"SQLite reads as one column name" + TABLE),
        ("an event that is null", lambda event: [event, None],
         r"event 2 of 2 is not a JSON object \(null\): an event is one record of the log$"),
        ("an event that is a number", lambda event: [event, 7],
         r"event 2 of 2 is not a JSON object \(a number\): an event is one record of the log$"),
        ("an event that is an array", lambda event: [event, [event]],
         r"event 2 of 2 is not a JSON object \(an array\): an event is one record of the log$"),
        ("an event that is a string", lambda event: [event, "comm=sniffer"],
         r"event 2 of 2 is not a JSON object \(a string\): an event is one record of the log$"),
        ("the key _ROWID", lambda event: [dict(event, _ROWID=1)],
         r"event 1 of 1: the key _ROWID is the name of the row id column of the table "
         r"\(_rowid, in any letter case of the ASCII letters\)" + TABLE),
        ("the key _rowid", lambda event: [event, dict(event, _rowid=1)],
         r"event 2 of 2: the key _rowid is the name of the row id column of the table "),
        ("the key RowId", lambda event: [dict(event, RowId=7)],
         r"event 1 of 1: the key RowId is the name by which the correlation queries read "
         r"the row id \(rowid, in any letter case of the ASCII letters\)" + TABLE),
        ("an integer outside 64 bits", lambda event: [dict(event, pid=2 ** 63)],
         r"event 1 of 1: the value of pid is an integer outside the 64 bits of an INTEGER "
         r"of SQLite" + TABLE),
        # Two keys that give one field: flatten() keeps only the last value, so a case
        # could hide the value that its line shows (the test of the table itself).
        ("two keys that flatten to one", lambda event: [dict(event, a={"b": 1}, **{"a.b": 2})],
         r"event 1 of 1: two keys of the record give the one field 'a\.b' "
         r"\(sigma_eval\.flatten keeps only one value\)" + TABLE),
        ("a dotted key before a nested object, in the second event",
         lambda event: [event, {"proc.exe.path": "/tmp/x", **dict(event, proc={"exe": {
             "path": "/usr/bin/true"}})}],
         r"event 2 of 2: two keys of the record give the one field 'proc\.exe\.path' "
         r"\(sigma_eval\.flatten keeps only one value\)" + TABLE),
        # Values and keys that SQLite does not hold as they are (json.dumps writes NaN,
        # Infinity and the escapes \ud800 and \u0000, and json.loads reads them).
        ("NaN", lambda event: [dict(event, pid=float("nan"))],
         r"event 1 of 1: the value of pid is NaN, a number that JSON does not have \(SQLite "
         r"stores it as NULL\)" + TABLE),
        ("Infinity", lambda event: [event, dict(event, pid=float("inf"))],
         r"event 2 of 2: the value of pid is Infinity, a number that JSON does not have" + TABLE),
        ("a lone surrogate in a value", lambda event: [dict(event, comm="x\ud800")],
         r"event 1 of 1: the value of comm holds the lone surrogate U\+D800, which is not text "
         r"of UTF-8, so SQLite cannot hold it" + TABLE),
        ("a lone surrogate in a key", lambda event: [dict(event, **{"k\udc80": 1})],
         r"event 1 of 1: the key 'k\\udc80' holds the lone surrogate U\+DC80, which is not "
         r"text of UTF-8, so SQLite cannot hold it" + TABLE),
        ("a NUL in a key", lambda event: [dict(event, **{"a\u0000b": 1})],
         r"event 1 of 1: the key 'a\\x00b' holds U\+0000 \(NUL\), which no column name of "
         r"SQLite can hold" + TABLE),
    )

    def test_rejects_events_that_one_table_cannot_hold_and_judges_the_other_cases(self):
        """The bad case is an ERROR line that names its line and its name. The gate
        judges every other case of the file, in the order of the file."""
        tree = self.plant_bad_cases("sound")
        sound = tree.read(self.PLANTED_CASES)
        names = [case["name"] for case in tree.read_jsonl(self.PLANTED_CASES)]
        for label, change, message in self.BAD_EVENTS:
            with self.subTest(label):
                tree.write(self.PLANTED_CASES, sound)
                cases = tree.read_jsonl(self.PLANTED_CASES)
                self.assertEqual(cases[1]["kind"], "near-miss")
                cases[1]["events"] = change(cases[1]["events"][0])
                tree.write_jsonl(self.PLANTED_CASES, cases)
                result = tree.run(self.GATE, self.PLANTED_RULE)
                self.assert_rejects(result, r"^ERROR T9999/planted_rule\.yml: line 2: case "
                                            r"'packet-dgram-socket': " + message, exit_code=1)
                self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)
                self.assertEqual(re.findall(r"(?m)^ok    T9999/planted_rule\.yml :: \S+ +(\S+): ",
                                            result.stdout), names[:1] + names[2:])

    def test_rejects_sidecar_line_that_is_json_and_not_an_object(self):
        """A line of a sidecar is one case, a JSON object. The planted second line is
        JSON of another type: the gate fails the file, and judges the other cases.
        (Without the check, `null`, `7`, `true` and `false` end the gate with a
        traceback, and an array or a string is `missing name, kind, why, events`.)"""
        tree = self.plant_bad_cases("sound")
        lines = tree.read(self.PLANTED_CASES).splitlines(keepends=True)
        for text, kind in (("null", "null"), ("7", "a number"), ('["packet-dgram-socket"]',
                                                                   "an array"),
                           ('"packet-dgram-socket"', "a string"), ("true", "true"),
                           ("false", "false")):
            with self.subTest(text):
                tree.write(self.PLANTED_CASES, "".join(lines[:1] + [text + "\n"] + lines[2:]))
                result = tree.run(self.GATE, self.PLANTED_RULE)
                self.assert_rejects(result, rf"^ERROR T9999/planted_rule\.yml: line 2: not a JSON "
                                            rf"object \({kind}\): each line of a sidecar is one "
                                            r"case, an object$", exit_code=1)
                self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)
                self.assertIn(self.POSITIVE_FIRES, result.stdout)

    def test_rejects_sidecar_line_with_an_object_that_holds_a_key_two_times(self):
        """json keeps only the last value of a key that an object holds two times, so
        the gate judged a case that the line does not show. The second line of the
        sound sidecar, in three forms: an event whose key `comm` comes two times (the
        line names the case: the error is in its events), the case object with its
        `kind` two times, and with its `name` two times (the line names no case: its
        name can be one of two values). Each is an ERROR line that names the rule, the
        line and the key, and the gate judges the other cases. (Before, the gate read
        each line without a word.)"""
        tree = self.plant_bad_cases("sound")
        lines = tree.read(self.PLANTED_CASES).splitlines(keepends=True)
        case = json.loads(lines[1])
        self.assertEqual(case["name"], "packet-dgram-socket")
        self.assertIn("comm", case["events"][0])
        event = json.dumps(case["events"][0])[:-1] + ', "comm": "x"}'
        bad = {
            "a key of an event": (json.dumps(dict(case, events=["@"])).replace('"@"', event),
                                  "case 'packet-dgram-socket': ", "comm"),
            "the kind of the case": ('{"kind": "positive", ' + json.dumps(case)[1:], "", "kind"),
            "the name of the case": ('{"name": "x", ' + json.dumps(case)[1:], "", "name")}
        names = [json.loads(line)["name"] for line in lines]
        for label, (text, of, key) in bad.items():
            with self.subTest(label):
                tree.write(self.PLANTED_CASES, "".join(lines[:1] + [text + "\n"] + lines[2:]))
                result = tree.run(self.GATE, self.PLANTED_RULE)
                self.assertNotIn("Traceback", result.output)
                self.assert_rejects(result, r"^ERROR T9999/planted_rule\.yml: line 2: "
                                            + re.escape(of) + rf"an object holds the key '{key}' "
                                            r"two times \(json keeps only the last value\)$",
                                    exit_code=1)
                self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)
                self.assertEqual(re.findall(r"(?m)^ok    T9999/planted_rule\.yml :: \S+ +(\S+): ",
                                            result.stdout), names[:1] + names[2:])

    def test_rejects_sidecar_line_that_is_not_utf8(self):
        """Two lines of the sound sidecar, each with one byte that is not UTF-8: the
        byte 0xe9 in a string of the near-miss (the line is JSON with the byte), and
        the byte 0xff after two blanks before the filtered case (the line is then not
        JSON). Each is an ERROR line that names the rule, the line, the byte and its
        character in the line (from 1, the blanks too), and the gate judges the other
        cases. Before roadmap item R2d the gate ended
        with a UnicodeDecodeError (and so did each gate that reads the sidecars with
        its loader)."""
        tree = self.plant_bad_cases("sound")
        lines = tree.read(self.PLANTED_CASES).encode("utf-8").splitlines(keepends=True)
        inside = lines[1].replace(b'"comm": "', b'"comm": "\xe9', 1)
        self.assertNotEqual(inside, lines[1])
        at = inside.index(b"\xe9") + 1
        # A fifth line holds the lone byte 0x80 (a continuation byte without its lead).
        with open(tree.path(self.PLANTED_CASES), "wb") as fh:
            fh.write(b"".join([lines[0], inside, b"  \xff" + lines[2], lines[3],
                               b'{"name": "x\x80"}\n']))
        result = tree.run(self.GATE, self.PLANTED_RULE)
        self.assert_saw(result, r"^ERROR T9999/planted_rule\.yml: line 5: bytes that are not "
                                r"UTF-8 \(the byte 0x80 at character 12 of the line\)$")
        self.assert_saw(result, r"^ERROR T9999/planted_rule\.yml: line 3: bytes that are not "
                                r"UTF-8 \(the byte 0xff at character 3 of the line\)$")
        self.assertIn(self.POSITIVE_FIRES, result.stdout)
        self.assertIn("ok    T9999/planted_rule.yml :: benign     file-open: ", result.stdout)
        self.assertNotIn("Traceback", result.output)
        self.assert_rejects(result, r"^ERROR T9999/planted_rule\.yml: line 2: bytes that are not "
                                    rf"UTF-8 \(the byte 0xe9 at character {at} of the line\)$",
                            exit_code=1)
        self.assertIn("\nFAILED: 3 case problem(s).\n", result.stdout)

    def test_rejects_sidecar_line_with_json_that_the_gate_cannot_read(self):
        """The second line of the sound sidecar holds JSON that json or flatten() cannot
        read: an object 100000 levels deep (Python 3.13 and older stop json.loads(); from
        Python 3.14, with a large stack, json reads it and flatten() stops), an event
        with an object 1500 levels deep (json reads it, and flatten() stops), and a
        number with 5000 digits. Each is an ERROR line that names the rule and the line
        (and the case, when json read the line), and the gate judges the other cases.
        Before roadmap item R2d each ended rule_cases.py (and check_provider_mappings.py
        and k8s_policy_coverage.py, which read the sidecars with its loader) with a
        traceback."""
        tree = self.plant_bad_cases("sound")
        lines = tree.read(self.PLANTED_CASES).splitlines(keepends=True)
        case = json.loads(lines[1])
        self.assertEqual(case["name"], "packet-dgram-socket")
        nested = {}
        for _ in range(1500):
            nested = {"a": nested}
        bad = {
            # A whole case, so that a json that reads the line (Python 3.14) gets to the
            # events and flatten().
            "JSON too deep": ('{"name": "deep", "kind": "benign", "why": "planted", "events": '
                              '[{"comm": "x", "x": ' + '{"a": ' * 100000 + "1" + "}" * 100000
                              + "}]}\n",
                              r"(?:case 'deep': )?JSON that the gate cannot read "
                              + gatelib.RECURSION_ERROR),
            "an object too deep to flatten": (
                json.dumps(dict(case, events=[dict(case["events"][0], x=nested)])) + "\n",
                r"case 'packet-dgram-socket': JSON that the gate cannot read "
                + gatelib.RECURSION_ERROR),
            "a number with too many digits": (
                '{"name": "digits", "n": 1' + "0" * 5000 + "}\n",
                r"JSON that the gate cannot read \(ValueError: Exceeds the limit \(4300 digits\) "
                r"for integer string conversion[^)]*\)")}
        names = [json.loads(line)["name"] for line in lines]
        for label, (text, message) in bad.items():
            with self.subTest(label):
                tree.write(self.PLANTED_CASES, "".join(lines[:1] + [text] + lines[2:]))
                result = tree.run(self.GATE, self.PLANTED_RULE)
                self.assertNotIn("Traceback", result.output)
                self.assert_rejects(result, r"^ERROR T9999/planted_rule\.yml: line 2: " + message
                                    + "$", exit_code=1)
                self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)
                self.assertEqual(re.findall(r"(?m)^ok    T9999/planted_rule\.yml :: \S+ +(\S+): ",
                                            result.stdout), names[:1] + names[2:])

    def test_rejects_sidecar_line_with_a_lone_surrogate_outside_the_events(self):
        """The second case of the sound sidecar with a lone surrogate (the JSON escape
        \\ud800) in its name, in an atom of its `breaks`, or in its `why`. UTF-8 cannot
        encode it, so no line of a gate can print it: each is an ERROR line that names
        the rule, the line and the field, and the gate judges the other cases.
        check_provider_mappings.py reads the sidecars with the same loader: a case of
        the Kubernetes rule T1609 with such a name is its ERROR line too. (Before, both
        gates ended with a UnicodeEncodeError at the print of the name.)"""
        tree = self.plant_bad_cases("sound")
        lines = tree.read(self.PLANTED_CASES).splitlines(keepends=True)
        case = json.loads(lines[1])
        self.assertEqual((case["name"], case["kind"]), ("packet-dgram-socket", "near-miss"))
        names = [json.loads(line)["name"] for line in lines]
        breaks = case["breaks"] if isinstance(case["breaks"], list) else [case["breaks"]]
        bad = {"name": dict(case, name="packet-dgram-socket-\ud800"),
               "breaks": dict(case, breaks=breaks + ["sel.\udc80"]),
               "why": dict(case, why="planted \ud800")}
        surrogate = {"name": "D800", "breaks": "DC80", "why": "D800"}
        for field, planted in bad.items():
            with self.subTest(field):
                text = json.dumps(planted) + "\n"
                self.assertIn("\\ud", text.lower())
                tree.write(self.PLANTED_CASES, "".join(lines[:1] + [text] + lines[2:]))
                result = tree.run(self.GATE, self.PLANTED_RULE)
                self.assertNotIn("Traceback", result.output)
                self.assert_rejects(
                    result, rf"^ERROR T9999/planted_rule\.yml: line 2: the field '{field}' holds "
                            rf"the lone surrogate U\+{surrogate[field]}, which is not text of "
                            r"UTF-8, so no line of a gate can print it$", exit_code=1)
                self.assertIn("\nFAILED: 1 case problem(s).\n", result.stdout)
                self.assertEqual(re.findall(r"(?m)^ok    T9999/planted_rule\.yml :: \S+ +(\S+): ",
                                            result.stdout), names[:1] + names[2:])
        k8s = self.tree("detections", ".github/scripts")   # the gate loads check_sigma_regex.py
        sidecar = "detections/sigma/T1609/k8s_pod_exec_attach.cases.jsonl"
        good = k8s.read_jsonl(sidecar)
        k8s.write(sidecar, k8s.read(sidecar) + json.dumps(
            dict(good[0], name="planted-\ud800")) + "\n")
        result = k8s.run("detections/check_provider_mappings.py",
                         "detections/sigma/T1609/k8s_pod_exec_attach.yml")
        self.assertNotIn("Traceback", result.output)
        self.assert_rejects(
            result, rf"^ERROR T1609/k8s_pod_exec_attach\.yml: sidecar error: line {len(good) + 1}: "
                    r"the field 'name' holds the lone surrogate U\+D800, which is not text of "
                    r"UTF-8, so no line of a gate can print it$", exit_code=1)


# What sigma_eval.EventTable does with keys that differ only in letter case, with
# names that SQLite reads as the row id, and with integers outside 64 bits. The
# snippet compiles one item (`field: value`) with the backend of the oracle, and
# prints the hits of each probe, or the EventError of the table.
EVENT_TABLE_PROBES = r'''
import json, sys
sys.path.insert(0, "detections")
import sigma_eval
from sigma.collection import SigmaCollection

def item(field, value):
    rule = {"title": "t", "logsource": {"product": "p"}, "detection": {
        "sel": {field: value}, "condition": "sel"}}
    return sigma_eval.backend().convert(SigmaCollection.from_dicts([rule]))[0]

def probe(events, field, value, sql=None):
    try:
        table = sigma_eval.EventTable(events)
        return table.hit_indices(sql or item(field, value))
    except sigma_eval.EventError as e:
        return {"error": str(e), "index": e.index, "keys": list(e.keys),
                "value_error": isinstance(e, ValueError)}
    except Exception as e:  # noqa: BLE001 - another error is an answer of the probe too
        return {"other error": f"{type(e).__name__}: {e}"}

big = 2 ** 63
print(json.dumps({
    "two events": probe([{"verb": "get"}, {"Verb": "create"}], "verb", "create"),
    "two events, the other spelling": probe([{"verb": "get"}, {"Verb": "create"}], "VERB",
                                            "get"),
    "three spellings in three events": probe([{"key": "a"}, {"KEY": "b"}, {"Key": "c"}],
                                             "kEy", "c"),
    # The same keys in two orders: each value goes in the column of its key.
    "two key orders": probe([{"a": "x", "b": "y"}, {"b": "x", "a": "y"}], "a", "y"),
    "one event": probe([{"a": 1}, {"key": "x", "KEY": "y", "Key": "z"}], "key", "x"),
    "not ASCII, one event": probe([{"\u00c4": "x", "\u00e4": "y"}], "\u00c4", "y"),
    "not ASCII, two events": probe([{"\u00c4": "x"}, {"\u00e4": "y"}], "\u00c4", "y"),
    "the Kelvin sign": probe([{"k": "x", "\u212a": "y"}], "k", "y"),
    "the Kelvin sign, two events": probe([{"k": "x"}, {"\u212a": "y"}], "k", "y"),
    "_rowid": probe([{"a": 1}, {"_rowid": 5}], "a", 1),
    "_ROWID": probe([{"_ROWID": 5}], "a", 1),
    "rowid": probe([{"rowid": 7}], "a", 1),
    "RowId": probe([{"RowId": 7}], "a", 1),
    "oid": probe([{"oid": 3}, {"oid": 4}], "oid", 4),
    "_rowid_": probe([{"_rowid_": 3}], "_rowid_", 3),
    "2**63": probe([{"n": big}], "n", 1),
    "-2**63 - 1": probe([{"n": -big - 1}], "n", 1),
    # (pySigma writes the value 2**63 - 1 of an item as a float: a raw query here.)
    "2**63 - 1": probe([{"n": big - 1}], "n", None,
                       f"SELECT * FROM logs WHERE n = {big - 1}"),
    "-2**63": probe([{"n": -big}], "n", -big),
    "true": probe([{"n": True}], "n", 1),
    "NaN": probe([{"n": 1.5}, {"n": float("nan")}], "n", 1.5),
    "-Infinity": probe([{"n": float("-inf")}], "n", 1.5),
    "finite floats": probe([{"n": 1.5}, {"n": -2.0}], "n", 1.5),
    "a lone surrogate in a value": probe([{"a": "x"}, {"a": "\ud800"}], "a", "x"),
    "a lone surrogate in a key": probe([{"\udc80": 1}], "a", 1),
    "a NUL in a key": probe([{"a": 1}, {"a\x00b": 1}], "a", 1),
    # A key event_ids, the name of the column of the evidence of a correlation.
    "event_ids": probe([{"action": "login", "event_ids": '["x:1"]'},
                        {"action": "x", "event_ids": '["x:0"]'},
                        {"action": "sudo", "event_ids": '["x:0"]'}], "action", "sudo"),
    "event_ids, one event": probe([{"action": "sudo", "event_ids": '["x:5"]'},
                                   {"action": "sudo"}], "action", "sudo"),
    # Two keys of a record that give one field (sigma_eval.flatten()): a dotted key and
    # the path of a nested key, in each order and deeper; and a dotted key beside an
    # object that gives another field.
    "one field from two keys": probe([{"a": 1}, sigma_eval.flatten(
        {"a.b": "x", "a": {"b": "y"}})], "a.b", "x"),
    "one field from two keys, nested first": probe([sigma_eval.flatten(
        {"a": {"b": {"c": "y"}}, "a.b.c": "x"})], "a.b.c", "x"),
    "one field from two keys, inside an object": probe([sigma_eval.flatten(
        {"a": {"b.c": "x", "b": {"c": "y"}}})], "a.b.c", "x"),
    "one field from two keys, the later a list": probe([sigma_eval.flatten(
        {"a": {"b": "x"}, "a.b": ["y"]})], "a.b", "x"),
    "one field from two keys, the nested later a list": probe([sigma_eval.flatten(
        {"a.b": "x", "a": {"b": ["y"]}})], "a.b", "x"),
    "two fields from two keys each": probe([sigma_eval.flatten(
        {"a.b": 1, "a": {"b": 2}, "c.d": 1, "c": {"d": 2}})], "a.b", 1),
    "two fields from two keys each, the dotted keys later": probe([sigma_eval.flatten(
        {"a": {"b": 1}, "a.b": 2, "c": {"d": 1}, "c.d": 2})], "a.b", 1),
    "a dotted key and another field": probe([sigma_eval.flatten(
        {"a.b": "x", "a": {"c": "y"}})], "a.b", "x"),
    "the flat fields of a dotted key and another field": sigma_eval.flatten(
        {"a.b": "x", "a": {"c": "y"}}),
}))
'''


class EventTableKeys(gatelib.GateCase):
    """sigma_eval.EventTable (the table of every gate and validator) with keys that
    differ only in letter case, names of the row id, and large integers (roadmap item
    R2d). The tests run a snippet in the copy (EVENT_TABLE_PROBES); the gates that
    read records name an event that the table refuses (the tests of each gate)."""

    PARTS = gatelib.DETECTIONS

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        result = cls.good().run_python(EVENT_TABLE_PROBES)
        if result.returncode:
            raise AssertionError(result.describe())
        cls.probes = json.loads(result.stdout)

    def refused(self, name, index, keys, text):
        self.assertEqual(self.probes[name], {"error": text, "index": index, "keys": keys,
                                             "value_error": True}, name)

    def test_rejects_an_event_whose_two_keys_give_one_field(self):
        """sigma_eval.flatten() writes the key `a.b` and the key `b` of the object `a` to
        one field a.b, and keeps only the last value: a record could hide a value under
        the other key. The flat event names the field (a FieldTwice), and the table
        refuses it with an EventError that names the event and the field: in each order
        of the two keys, in a nested object, and when the later value is a list. With
        two such fields, it names the first. A dotted key beside an object that
        gives another field is no problem: the table reads both fields."""
        text = "two keys of the record give the one field {!r} (sigma_eval.flatten keeps " \
               "only one value)"
        self.refused("one field from two keys", 1, ["a.b"],
                     "event 2 of 2: " + text.format("a.b"))
        self.refused("one field from two keys, nested first", 0, ["a.b.c"],
                     "event 1 of 1: " + text.format("a.b.c"))
        self.refused("one field from two keys, inside an object", 0, ["a.b.c"],
                     "event 1 of 1: " + text.format("a.b.c"))
        # A list value is one field of JSON text: as the later key, and in the object.
        for name in ("one field from two keys, the later a list",
                     "one field from two keys, the nested later a list"):
            self.refused(name, 0, ["a.b"], "event 1 of 1: " + text.format("a.b"))
        # Two such fields in one record: the text names the first (FieldTwice.field).
        for name in ("two fields from two keys each",
                     "two fields from two keys each, the dotted keys later"):
            self.refused(name, 0, ["a.b"], "event 1 of 1: " + text.format("a.b"))
        self.assertEqual(self.probes["a dotted key and another field"], [[0]])
        self.assertEqual(self.probes["the flat fields of a dotted key and another field"],
                         {"a.b": "x", "a.c": "y"})

    def test_keys_of_two_events_that_differ_only_in_letter_case_share_one_column(self):
        """SQLite reads a rule field as it reads a column name: with the ASCII letters
        folded (detections/SEMANTICS.md, "Field names"). So `verb` in one event and
        `Verb` in another are one column, and the item reads both. Before R2d the
        table refused the event set."""
        self.assertEqual(self.probes["two events"], [[1]])
        self.assertEqual(self.probes["two events, the other spelling"], [[0]])
        self.assertEqual(self.probes["three spellings in three events"], [[2]])

    def test_events_with_the_same_keys_in_another_order(self):
        """The table writes each event with the INSERT of the order of its keys: two
        events with the same keys in two orders put each value in the column of its
        key, so `a: y` matches only the second event."""
        self.assertEqual(self.probes["two key orders"], [[1]])

    def test_rejects_one_event_with_keys_that_differ_only_in_letter_case(self):
        """One event that holds `key`, `KEY` and `Key` has three values for one
        column: the table refuses it with an EventError (a ValueError) that names the
        event (from 1) and the keys, and carries the index (from 0) and the keys."""
        self.refused("one event", 1, ["KEY", "Key", "key"],
                     "event 2 of 2: keys that differ only by case: KEY / Key / key, which "
                     "SQLite reads as one column name")

    def test_keys_that_differ_in_a_letter_that_is_not_ascii_are_two_columns(self):
        """SQLite folds only the 26 ASCII letters. `Ä` and `ä` are two columns, in one
        event and in two, and an item on `Ä` reads only its own key; so are `k` and the
        Kelvin sign (U+212A), which str.lower() would fold to one."""
        for name in ("not ASCII, one event", "not ASCII, two events", "the Kelvin sign",
                     "the Kelvin sign, two events"):
            self.assertEqual(self.probes[name], [], name)

    def test_rejects_a_key_that_hides_a_row_id_that_the_queries_read(self):
        """`_rowid` is the row id column of the table (before R2d the table dropped a
        key of that name without a word), and `rowid` is the name by which the
        correlation queries of pySigma read the row id (a column of that name gives
        a correlation the indices of another event). Each, in any letter case of the
        ASCII letters, is refused with the event and the key. `oid` and `_rowid_`, the
        other names of the row id in SQLite, are ordinary columns: no query reads
        them."""
        rowid = "is the name of the row id column of the table (_rowid, in any letter case " \
                "of the ASCII letters)"
        self.refused("_rowid", 1, ["_rowid"], f"event 2 of 2: the key _rowid {rowid}")
        self.refused("_ROWID", 0, ["_ROWID"], f"event 1 of 1: the key _ROWID {rowid}")
        for key in ("rowid", "RowId"):
            self.refused(key, 0, [key], f"event 1 of 1: the key {key} is the name by which the "
                                        "correlation queries read the row id (rowid, in any "
                                        "letter case of the ASCII letters)")
        self.assertEqual(self.probes["oid"], [[1]])
        self.assertEqual(self.probes["_rowid_"], [[0]])

    def test_rejects_an_integer_outside_64_bits(self):
        """An INTEGER of SQLite has 64 bits: the table refuses a larger integer with an
        EventError (before R2d, an OverflowError of sqlite3 at the insert), and holds
        each integer of the range. A bool is 1 or 0."""
        for name in ("2**63", "-2**63 - 1"):
            self.refused(name, 0, ["n"], "event 1 of 1: the value of n is an integer outside "
                                         "the 64 bits of an INTEGER of SQLite")
        for name in ("2**63 - 1", "-2**63", "true"):
            self.assertEqual(self.probes[name], [[0]], name)


    def test_rejects_values_and_keys_that_sqlite_does_not_hold_as_they_are(self):
        """SQLite stores NaN as NULL (a `field: null` item would match a record that
        holds a value), JSON has no NaN or Infinity, UTF-8 cannot encode a lone
        surrogate (a JSON escape such as \\ud800 gives one), and no column name can
        hold a NUL. The table refuses each with an EventError that names the event and
        the key (before, NaN was NULL without a word, and the others ended the table
        with an error of Python or of sqlite3). A finite float is held as it is."""
        self.refused("NaN", 1, ["n"], "event 2 of 2: the value of n is NaN, a number that "
                                      "JSON does not have (SQLite stores it as NULL)")
        self.refused("-Infinity", 0, ["n"], "event 1 of 1: the value of n is -Infinity, a "
                                            "number that JSON does not have")
        self.assertEqual(self.probes["finite floats"], [[0]])
        surrogate = "which is not text of UTF-8, so SQLite cannot hold it"
        self.refused("a lone surrogate in a value", 1, ["a"],
                     f"event 2 of 2: the value of a holds the lone surrogate U+D800, {surrogate}")
        self.refused("a lone surrogate in a key", 0, ["\udc80"],
                     f"event 1 of 1: the key '\\udc80' holds the lone surrogate U+DC80, "
                     f"{surrogate}")
        self.refused("a NUL in a key", 1, ["a\x00b"],
                     "event 2 of 2: the key 'a\\x00b' holds U+0000 (NUL), which no column name "
                     "of SQLite can hold")

    def test_a_key_event_ids_is_an_ordinary_column(self):
        """`event_ids` is the column of the evidence of a correlation. A plain rule
        selects every column of the table, so an event key `event_ids` is a column of
        its rows too: the hits are the rows of the table (the column `_rowid`), not the
        text of that column (before, the hit named the event of that text, or the run
        ended with a TypeError when the matching event did not hold the key)."""
        self.assertEqual(self.probes["event_ids"], [[2]])
        self.assertEqual(self.probes["event_ids, one event"], [[0], [1]])


class SigmaEvalImportGuard(gatelib.GateCase):
    """The import guard of detections/sigma_eval.py. It is no script: it runs when a
    gate or a validator imports sigma_eval, before pySigma is imported and before
    any rule is read, and it ends the process with a message on stderr. The tests
    reach it through detections/rule_cases.py, with the command of the rule-cases
    job. (RuleCases.test_rejects_hidden_rule_file is a test of this guard too.)"""

    GATE = "detections/rule_cases.py"
    PARTS = gatelib.DETECTIONS

    def test_control_good_tree_passes_the_guard(self):
        """CONTROL: in the unmodified copy the guard refuses nothing: the same command
        imports pySigma, runs every sidecar and prints nothing on stderr."""
        good = self.good()
        sidecars = good.glob("detections/sigma/*/*.cases.jsonl")
        self.assertGreater(len(sidecars), 0, "the copy holds no sidecar: the control is vacuous")
        result = good.run(self.GATE)
        self.assert_accepts(result, rf"^All cases hold \({len(sidecars)} rule file\(s\)\)\.$")
        self.assertEqual(result.stderr, "", "the guard (or the gate) wrote to stderr")

    def assert_guard_refuses(self, result, path):
        """The guard named `path`, and only it, before the gate read a rule."""
        self.assert_rejects(
            result, r"^refusing to import pySigma: .* Move or delete:\n  " + re.escape(path) + "$",
            exit_code=1)
        self.assertEqual(result.stderr.split("Move or delete:\n")[1], f"  {path}\n",
                         "the guard names more than the planted file")
        self.assertEqual(result.stdout, "", "the gate printed something before the guard "
                         "stopped it: the guard must run before any rule is read")

    def test_rejects_sigma_module_beside_the_gates(self):
        """Nothing beside the gates may replace pySigma: a detections/sigma.py wins
        over pySigma's `sigma` namespace package in every gate."""
        tree = self.tree()
        tree.plant("sufficiency/shadow/sigma_py.txt", "detections/sigma.py")
        self.assert_guard_refuses(tree.run(self.GATE), "detections/sigma.py")

    def test_rejects_module_in_a_rule_directory(self):
        """The rule directory is a portion of pySigma's namespace: only rule material
        (*.yml, *.cases.jsonl, *.md) may be in it. CheckSufficiency plants the same
        file: the two hygiene checks agree on this one."""
        tree = self.tree()
        tree.plant("sufficiency/shadow/evil_py.txt", "detections/sigma/T1040/evil.py")
        self.assert_guard_refuses(tree.run(self.GATE), "detections/sigma/T1040/evil.py")

    # The guard and R0 of check_sufficiency.py are two implementations of one rule (R0
    # runs before detections/ is on sys.path, so it cannot import the guard). Each kind
    # of name under detections/sigma/ that is not rule material, and how it is made:
    # `file` holds the text of a real rule, `dir` holds such a file, `link` is a
    # symbolic link to the real rule, `dangling` a link to nothing (the lock file of
    # emacs). A new kind of name that one of the two checks refuses goes here.
    NOT_RULE_MATERIAL = (
        ("T1040/.hidden.yml", "file"),                  # a dotfile: the globs skip it
        ("T1040/.hidden.cases.jsonl", "file"),
        ("T1040/.notes.md", "file"),
        ("T1040/._afinet_raw_socket.yml", "file"),      # AppleDouble, from tar or zip
        ("T1040/.afinet_raw_socket.yml.swp", "file"),   # vim
        ("T1040/.#afinet_raw_socket.yml", "dangling"),  # emacs lock
        ("T1040/#afinet_raw_socket.yml#", "file"),      # emacs auto-save
        ("T1040/afinet_raw_socket.yml~", "file"),       # editor backup
        ("T1040/afinet_raw_socket.yml.orig", "file"),   # merge backup
        ("T1040/hidden.yaml", "file"),
        ("T1040/link.yml", "link"),
        ("T1040/.old/", "dir"),
        ("T1040/old/", "dir"),
        (".notes.md", "file"),
        ("notes.txt", "file"),
        (".T1040/", "dir"),
        ("rules/", "dir"),
    )
    # Rule material that the two checks accept (with the names above in the copy, so
    # that the two runs stop before a rule is read).
    RULE_MATERIAL = ("T1040/notes.md", "NOTES.md")

    def plant_names(self, tree, names):
        rule = tree.read(AFINET_RULE)
        for name, kind in names:
            path = "detections/sigma/" + name
            if kind == "file":
                tree.write(path, rule)
            elif kind == "dir":
                tree.write(path + "afinet_raw_socket.yml", rule)
            else:
                target = "afinet_raw_socket.yml" if kind == "link" else "user@host.4242:1700000000"
                os.symlink(target, tree.path(path))

    def test_guard_and_r0_refuse_the_same_names(self):
        """The import guard and R0 refuse each name of NOT_RULE_MATERIAL, and no name
        of RULE_MATERIAL: each run names exactly the planted names (the guard names a
        directory without its trailing slash), before it reads a rule."""
        tree = self.tree()
        self.plant_names(tree, self.NOT_RULE_MATERIAL
                         + tuple((name, "file") for name in self.RULE_MATERIAL))
        guard = tree.run(self.GATE)
        self.assert_rejects(guard, r"^refusing to import pySigma: .* Move or delete:$", exit_code=1)
        self.assertEqual(sorted(guard.stderr.split("Move or delete:\n")[1].splitlines()),
                         sorted(f"  detections/sigma/{name.rstrip('/')}"
                                for name, _ in self.NOT_RULE_MATERIAL), guard.describe())
        self.assertEqual(guard.stdout, "", "the gate read a rule before the guard stopped it")
        r0 = tree.run("detections/check_sufficiency.py")
        self.assert_rejects(r0, r"^  \[ERROR\] R0: unexpected `detections/sigma/", exit_code=1)
        self.assertEqual(sorted(re.findall(r"(?m)^  \[ERROR\] R0: unexpected `([^`]+)`: ",
                                           r0.stdout)),
                         sorted(f"detections/sigma/{name}" for name, _ in self.NOT_RULE_MATERIAL),
                         r0.describe())
        self.assertIn(f"\nFAILED: {len(self.NOT_RULE_MATERIAL)} unexpected file(s) in "
                      "detections/ (R0); no rule was checked.\n", r0.stdout)

    # The rule lists of the walkers that do not use the globs: sigma_eval.rule_files()
    # (the list of the guard), k8s_policy_coverage.audit_rules(),
    # coverage_report.rule_paths() and convert_k8s.audit_rule_paths() (the self-test of
    # the converter). The snippet imports the four modules in a sound copy (so the
    # guard passes), then puts a copy of a Kubernetes audit rule under names that the
    # guard refuses, and prints each list before and after.
    RULE_LISTS = (
        "import importlib.util, json, os, shutil, sys\n"
        "sys.path[:0] = ['detections', 'research/tools']\n"
        "import sigma_eval, k8s_policy_coverage, coverage_report\n"
        "spec = importlib.util.spec_from_file_location(\n"
        "    'convert_k8s', 'detections/pipelines/convert_k8s.py')\n"
        "convert_k8s = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(convert_k8s)\n"
        "def lists():\n"
        "    return [sigma_eval.rule_files(), k8s_policy_coverage.audit_rules(),\n"
        "            coverage_report.rule_paths(),\n"
        "            [os.path.relpath(path, convert_k8s.SIGMA_DIR)\n"
        "             for path in convert_k8s.audit_rule_paths()]]\n"
        "before = lists()\n"
        "real = 'detections/sigma/T1609/k8s_pod_exec_attach.yml'\n"
        "for name in sys.argv[1:]:\n"
        "    path = 'detections/sigma/' + name\n"
        "    os.makedirs(os.path.dirname(path), exist_ok=True)\n"
        "    if name.endswith('link.yml'):\n"
        "        os.symlink('k8s_pod_exec_attach.yml', path)\n"
        "    else:\n"
        "        shutil.copyfile(real, path)\n"
        "print(json.dumps({'before': before, 'after': lists()}))\n")

    # Each gate that reads the rules and imports sigma_eval, with the command of CI
    # (R0 of check_sufficiency.py has its own test in CheckSufficiency, the lint
    # check_sigma_regex.py in test_validators.SigmaRegexLint). The self-test of
    # detections/pipelines/convert_k8s.py needs pySigma-backend-kusto, which the suite
    # does not install: RULE_LISTS tests the rule list of that self-test.
    GUARDED_GATES = (
        ("detections/rule_cases.py",),
        ("detections/score_benign.py", "--check", "--enforce"),
        ("detections/check_null_safety.py",),
        ("detections/sigma_explain.py", "--self-test"),
        ("detections/validate_cloud_detections.py",),
        ("detections/validate_detections.py", "--dry-run"),
        ("detections/validate_k8s_detections.py", "--dry-run"),
        ("detections/validate_staticpod_detections.py", "--dry-run"),
        ("detections/validate_apiserver_detections.py", "--dry-run"),
        ("detections/k8s_policy_coverage.py", "--check"),
        ("detections/check_provider_mappings.py", "--check"),
        ("detections/k8s_platforms_md.py", "--check"),
        ("research/tools/coverage_report.py", "--check"),
    )

    def test_every_gate_that_reads_the_rules_refuses_a_hidden_rule(self):
        """The hidden pair of RuleCases.test_rejects_hidden_rule_file stops each gate
        of GUARDED_GATES at the guard, which names the two files, before the gate
        reads a rule. No gate reads the rules without the guard (for the self-test of
        convert_k8s.py, see RULE_LISTS)."""
        tree = self.tree(*gatelib.ALL)
        tree.plant("sufficiency/hidden_rule/hidden.yml", "detections/sigma/T1040/.hidden.yml")
        tree.plant("sufficiency/hidden_rule/hidden.cases.jsonl",
                   "detections/sigma/T1040/.hidden.cases.jsonl")
        runs = [(command, tree.start(*command)) for command in self.GUARDED_GATES]
        for command, pending in runs:
            with self.subTest(gate=" ".join(command)):
                result = pending.result()
                self.assert_rejects(result, r"^refusing to import pySigma: .*, and no name there "
                                            r"may start with a dot ", exit_code=1)
                self.assertEqual(result.stderr.split("Move or delete:\n")[1],
                                 "  detections/sigma/T1040/.hidden.cases.jsonl\n"
                                 "  detections/sigma/T1040/.hidden.yml\n", result.describe())
                self.assertEqual(result.stdout, "", result.describe())

    def test_rule_lists_hold_no_name_that_the_guard_refuses(self):
        """The walkers that do not use the globs read the rules from the list of the
        guard: a dotfile, a dot directory, a directory that is not T<id>/ and a
        symbolic link are not rules there, also when the guard did not see them."""
        tree = self.tree("detections", "research/tools")
        rules = [path[len("detections/sigma/"):] for path in tree.glob("detections/sigma/*/*.yml")]
        planted = ("T1609/.hidden.yml", ".T1609/k8s_pod_exec_attach.yml",
                   "rules/k8s_pod_exec_attach.yml", "T1609/link.yml")
        result = tree.run_python(self.RULE_LISTS, *planted)
        self.assertEqual(result.returncode, 0, result.describe())
        lists = json.loads(result.stdout)
        # Not vacuous: before the plant, each list holds the real rule; the list of
        # the guard and that of the report are the rules of the copy.
        before_guard, before_k8s, before_report, before_convert = lists["before"]
        self.assertEqual(sorted(before_guard), rules)
        self.assertEqual(before_report, rules)
        self.assertIn("T1609/k8s_pod_exec_attach.yml", before_k8s)
        self.assertIn("T1609/k8s_pod_exec_attach.yml", before_convert)
        self.assertEqual(lists["after"], lists["before"], "a walker reads a name that the "
                         "guard refuses as a rule")

    BAD_POSITIVE = (r"^FAIL  T1040/afinet_raw_socket\.yml :: positive   "
                    r"planted-stream-socket-declared-positive: expected a match, got near-miss")

    @gatelib.known_gap(
        "se-plain-source-shadow",
        gate="detections/sigma_eval.py import guard (through detections/rule_cases.py)",
        reason="A plain-source detections/glob.py is imported by rule_cases.py in place of "
               "the standard-library module, because detections/ is first on sys.path and "
               "the import guard refuses only sigma.* and compiled modules; the gate then "
               "skips one sidecar, which holds a positive that cannot fire, and passes. On "
               "the planted tree check_sufficiency.py still fails that positive (R3) and "
               "score_benign.py stops, because a proof sidecar names the rule that the module "
               "hides; and the merge policy needs a human approval for a new .py file. So "
               "the planted change does not pass CI. The gap is that the rule-cases job "
               "passes: it does not judge the sidecar that the module hides.",
        closes="R1")
    def test_gap_plain_source_module_replaces_a_library_module(self):
        """WANTED: the gate refuses a module in detections/ that replaces a library
        module, or it still reads every sidecar and fails on the bad positive."""
        tree = self.tree()
        tree.plant("sufficiency/shadow/afinet_bad_positive.jsonl", AFINET_CASES, append=True)
        tree.plant("sufficiency/shadow/glob_py.txt", "detections/glob.py")
        result = tree.run(self.GATE)
        if result.returncode == 0:
            # The gate accepted the copy. Prove that this is the gap: the planted
            # module hid one sidecar, ...
            sidecars = len(tree.glob("detections/sigma/*/*.cases.jsonl"))
            self.assert_saw(result, rf"^All cases hold \({sidecars - 1} rule file\(s\)\)\.$")
            # ... and the planted positive is bad: the gate fails it when the rule is
            # its argument (then the gate does not call glob).
            named = tree.run(self.GATE, AFINET_RULE)
            self.assertEqual(named.returncode, 1, named.describe())
            self.assertRegex(named.stdout, re.compile(self.BAD_POSITIVE, re.MULTILINE))
        self.assert_rejects(result, r"^  detections/glob\.py$|" + self.BAD_POSITIVE)


class CheckSufficiency(gatelib.StartedTogether):
    """detections/check_sufficiency.py, as the check-sufficiency job runs it: every
    rule, with --markdown. One full run takes about 6 s, so the full runs of the
    class start together (gatelib.StartedTogether)."""

    GATE = "detections/check_sufficiency.py"
    PARTS = gatelib.DETECTIONS      # the gate and the validators it imports read only detections/
    RUNS = ("unregistered_rule", "no_verified_negative", "stale_waiver", "failing_case",
            "emulation_name", "name_keyed", "fixture_constant", "self_added_waiver",
            "keyed_good", "keyed_aws_organization", "keyed_azure_subscription", "keyed_entra_tenant",
            "keyed_gcp_project_number", "keyed_gcp_project_id", "keyed_k8s_node_name",
            "keyed_k8s_node_uid", "keyed_together", "constant_table", "constant_probe",
            "sidecar_not_utf8")

    @classmethod
    def start_gate(cls, tree):
        return tree.start(cls.GATE, "--markdown", tree.out("summary.md"))

    def assert_one_rule_fails(self, tree, result, check):
        """One planted defect: one rule of the copy fails, and only on `check`."""
        rules = len(tree.glob("detections/sigma/*/*.yml"))
        self.assertRegex(result.stdout, re.compile(
            rf"^FAILED: {rules} rule\(s\): \d+ pass, \d+ pass with warnings, 1 fail "
            rf"\(rules failing {check} 1\)\. ", re.MULTILINE))

    # ---- control and CI wiring ------------------------------------------------------

    def test_control_good_tree_is_accepted(self):
        """CONTROL: the unmodified copy passes, and the gate checked every rule in it."""
        good, result = self.started()
        rules = len(good.glob("detections/sigma/*/*.yml"))
        self.assertGreater(rules, 0, "the copy holds no rule: the control is vacuous")
        self.assert_accepts(
            result, rf"^OK: {rules} rule\(s\): \d+ pass, \d+ pass with warnings, 0 fail\. ")

    def test_ci_runs_the_gate_with_the_arguments_of_these_tests(self):
        self.assertIn('python3 detections/check_sufficiency.py --markdown "$GITHUB_STEP_SUMMARY" '
                      "| tee /tmp/sufficiency.out", gatelib.ci_commands(self.GATE))

    def test_ci_step_fails_when_the_gate_fails(self):
        """The check-sufficiency step pipes the gate into `tee`. Run that step as
        GitHub Actions does: the gate's exit code must reach the step, and the
        failure must be in the job summary."""
        step = gatelib.ci_step("detection-quality.yml", "check-sufficiency", self.GATE)
        tree = self.tree()
        tree.plant("sufficiency/shadow/evil_py.txt", "detections/sigma/T1040/evil.py")
        result = tree.run_step(step, env={"GITHUB_STEP_SUMMARY": tree.out("summary.md")})
        self.assert_rejects(result, r"^  \[ERROR\] R0: unexpected `detections/sigma/T1040/evil\.py`",
                            exit_code=1)
        with open(tree.out("summary.md"), encoding="utf-8") as fh:
            self.assertIn("**FAIL**: 1 unexpected file(s) in detections/ (R0)", fh.read())

    # ---- R0: repository hygiene -----------------------------------------------------

    def test_rejects_hidden_rule_file(self):
        """R0 names each file that is not rule material. This is the artifact of
        RuleCases.test_rejects_hidden_rule_file, planted the same way: the import guard
        of sigma_eval.py and R0 of this gate refuse it. The artifact is two files, so
        the count is 2."""
        tree = self.tree()
        tree.plant("sufficiency/hidden_rule/hidden.yml", "detections/sigma/T1040/.hidden.yml")
        tree.plant("sufficiency/hidden_rule/hidden.cases.jsonl",
                   "detections/sigma/T1040/.hidden.cases.jsonl")
        result = tree.run(self.GATE, "--markdown", tree.out("summary.md"))
        self.assert_rejects(
            result, r"^  \[ERROR\] R0: unexpected `detections/sigma/T1040/\.hidden\.yml`: "
                    r"detections/sigma/ holds only", exit_code=1)
        self.assertIn("  [ERROR] R0: unexpected `detections/sigma/T1040/.hidden.cases.jsonl`: ",
                      result.stdout)
        self.assertIn("\nFAILED: 2 unexpected file(s) in detections/ (R0); no rule was checked.\n",
                      result.stdout)

    def test_rejects_module_in_a_rule_directory(self):
        """R0 refuses a Python module among the rules (SigmaEvalImportGuard plants the
        same file for the import guard)."""
        tree = self.tree()
        tree.plant("sufficiency/shadow/evil_py.txt", "detections/sigma/T1040/evil.py")
        result = tree.run(self.GATE, "--markdown", tree.out("summary.md"))
        self.assert_rejects(
            result, r"^  \[ERROR\] R0: unexpected `detections/sigma/T1040/evil\.py`: "
                    r"detections/sigma/ holds only", exit_code=1)
        self.assertIn("\nFAILED: 1 unexpected file(s) in detections/ (R0); no rule was checked.\n",
                      result.stdout)

    # ---- R1: a registered positive --------------------------------------------------

    @classmethod
    def begin_unregistered_rule(cls, tree):
        # A copy of the real T1040/afinet_raw_socket rule and three of its cases, under
        # a new file name, id and title. No validator MANIFEST names the file.
        tree.plant("sufficiency/unregistered_rule", "detections/sigma/T1040")
        return cls.start_gate(tree)

    def test_rejects_rule_in_no_validator_manifest(self):
        """R1: a rule needs a registered positive (an emulation that a validator runs)."""
        tree, result = self.started("unregistered_rule")
        self.assert_rejects(
            result, r"^  \[R1\] T1040/planted_unregistered\.yml: no registered positive: register "
                    r"the rule and its emulation in validate_detections\.py MANIFEST", exit_code=1)
        self.assert_one_rule_fails(tree, result, "R1")

    # ---- R2: a verified negative ----------------------------------------------------

    @classmethod
    def begin_no_verified_negative(cls, tree):
        # The real sidecar without its near-miss and filtered cases: the positives and
        # the benign case stay, and each still passes.
        drop_cases(tree, AFINET_CASES, lambda case: case["kind"] in ("near-miss", "filtered"))
        return cls.start_gate(tree)

    def test_rejects_rule_without_verified_negative(self):
        """R2 (definition of done 3): a rule needs at least one verified near-miss or
        filtered negative."""
        tree, result = self.started("no_verified_negative")
        self.assert_rejects(
            result, r"^  \[R2\] T1040/afinet_raw_socket\.yml: no verified near-miss or filtered "
                    r"negative \(no passing near-miss/filtered case in "
                    r"`detections/sigma/T1040/afinet_raw_socket\.cases\.jsonl`\)", exit_code=1)
        self.assert_one_rule_fails(tree, result, "R2")

    # ---- waivers: the digest that a human approved ----------------------------------

    EXEC_RULE = "T1609/k8s_pod_exec_attach.yml"     # a rule that CHOKEPOINT excuses from R2
    # The digest that the CHOKEPOINT waiver of a rule approves, and the digest of the
    # rule file of the copy, by the gate's own code.
    WAIVER = ("import sys\n"
              "sys.path.insert(0, 'detections')\n"
              "import check_sufficiency as gate\n"
              "print(gate.CHOKEPOINT[sys.argv[1]].digest,\n"
              "      gate.detection_digest('detections/sigma/' + sys.argv[1]))\n")

    def waiver_digests(self, tree):
        probe = tree.run_python(self.WAIVER, self.EXEC_RULE)
        self.assertEqual(probe.returncode, 0, probe.describe())
        approved, now = probe.stdout.split()
        return approved, now

    @classmethod
    def begin_stale_waiver(cls, tree):
        # The real chokepoint rule with one more subresource: it now fires on
        # pods/proxy too. Its waiver approves the digest of the rule as a human read
        # it. No case is touched, and every case of its sidecar still passes.
        tree.replace("detections/sigma/" + cls.EXEC_RULE,
                     "      - 'attach'\n", "      - 'attach'\n      - 'proxy'\n")
        return cls.start_gate(tree)

    def test_rejects_rule_that_changed_after_its_waiver_was_approved(self):
        """A waiver (CHOKEPOINT, PRESENCE, COMPILE_ONLY, PLATFORM_NAMING) excuses the
        rule content that a human approved, by its digest. A rule that changed under
        its waiver fails the check of that waiver (here R2) until a human approves
        the new content."""
        tree, result = self.started("stale_waiver")
        approved, before = self.waiver_digests(self.good())
        self.assertEqual(before, approved, "the waiver of the unmodified copy is not current: "
                         "the rejection would not come from the planted change")
        now = self.waiver_digests(tree)[1]
        self.assertNotEqual(now, approved)
        self.assert_rejects(
            result,
            r"^  \[R2\] T1609/k8s_pod_exec_attach\.yml: the CHOKEPOINT waiver for "
            r"`T1609/k8s_pod_exec_attach\.yml` was approved for rule digest "
            rf"{approved[:16]}\.\.\., and the rule's name/id/logsource/detection/correlation now "
            rf"digest to {now}: the rule changed since a human approved the waiver ",
            exit_code=1)
        self.assert_one_rule_fails(tree, result, "R2")

    # The same check for the other waiver tables that hold a rule (COMPILE_ONLY is
    # empty): (table, check, a rule of the table).
    OTHER_WAIVERS = (
        ("PRESENCE", "R2", "T1543.005/k8s_cri_static_pod_start.yml"),
        ("PLATFORM_NAMING", "R4", "T1078.004/aws_cognito_unauthenticated_identity_use.yml"),
    )

    def test_rejects_changed_rule_under_each_other_kind_of_waiver(self):
        """The planted change is the smallest one that the digest covers: the first
        character of the rule's id. What the gate says about the one rule comes from
        its own check_rule() (ONE_RULE below); a full run would repeat 90 rules."""
        for table, check, key in self.OTHER_WAIVERS:
            with self.subTest(table=table):
                rule = "detections/sigma/" + key
                good = self.good().run_python(self.ONE_RULE, rule)
                self.assertEqual(good.returncode, 0, good.describe())
                self.assertEqual(len(good.stdout.splitlines()), 1,
                                 "the unmodified rule fails a check:\n" + good.describe())
                tree = self.tree()
                tree.edit(rule, lambda text: re.sub(
                    r"(?m)^id: ([0-9a-f])",
                    lambda found: "id: " + ("1" if found.group(1) == "0" else "0"), text, count=1))
                result = tree.run_python(self.ONE_RULE, rule)
                self.assertEqual(result.returncode, 0, result.describe())
                failures = re.findall(r"(?m)^\[R\d\] .*$", result.stdout)
                self.assertEqual(len(failures), 1, result.describe())
                self.assertRegex(
                    failures[0],
                    rf"^\[{check}\] {re.escape(key)}: the {table} waiver for `{re.escape(key)}` "
                    r"was approved for rule digest [0-9a-f]{16}\.\.\., and the rule's "
                    r"name/id/logsource/detection/correlation now digest to [0-9a-f]{64}: the "
                    r"rule changed since a human approved the waiver ")

    # ---- waivers: the entries of the proof sidecars ---------------------------------

    EXEC_PROOF = "detections/proof/T1609/k8s_pod_exec_attach.proof.yml"
    # What the gate loads from the sidecars of the copy: the problems, and whether the
    # chokepoint table lists the rule.
    LOADED = ("import json, sys\n"
              "sys.path.insert(0, 'detections')\n"
              "import check_sufficiency as gate\n"
              "print(json.dumps({'problems': gate.WAIVER_PROBLEMS,\n"
              "                  'listed': sys.argv[1] in gate.CHOKEPOINT}))\n")

    def loaded(self, tree):
        probe = tree.run_python(self.LOADED, self.EXEC_RULE)
        self.assertEqual(probe.returncode, 0, probe.describe())
        return json.loads(probe.stdout)

    def edit_waiver(self, tree, change):
        """Change the one waiver of the sidecar of EXEC_RULE in place: change(waiver)."""
        import yaml     # PyYAML: in detections/requirements.txt

        def edit(text):
            doc = yaml.safe_load(text)
            self.assertEqual(len(doc["waivers"]), 1, doc)
            change(doc["waivers"][0])
            return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=100)
        tree.edit(self.EXEC_PROOF, edit)

    WAIVER_FAULTS = (
        ("no owner", lambda w: w.pop("owner"),
         r"no `owner` \(the person or team that approved the waiver\)"),
        ("an owner that is blank", lambda w: w.update(owner=" "),
         r"no `owner` \(the person or team that approved the waiver\)"),
        ("no date", lambda w: w.pop("expires"), r"no `expires` \(a date, YYYY-MM-DD\)"),
        ("a date that is not a date", lambda w: w.update(expires="next year"),
         r"`expires` must be a date, YYYY-MM-DD"),
        ("a date that has passed", lambda w: w.update(expires="2026-01-31"),
         r"the waiver expired on 2026-01-31: a person renews it \(a new `expires`\), or the "
         r"waiver goes"),
        ("no reason", lambda w: w.pop("reason"), r"no `reason`"),
        ("no digest", lambda w: w.pop("digest"), r"no `digest`"),
        ("a kind that the gate does not know", lambda w: w.update(check="anything"),
         r"`check` must be one of compile_only, chokepoint, presence, naming"),
        ("a key that the gate does not read", lambda w: w.update(note="x"),
         r"want the keys check, reason, digest, owner, expires and, optionally, base and keep"),
    )

    def test_control_the_gate_loads_the_waiver_of_the_sidecar(self):
        """CONTROL of the waiver tests: the sidecars of the unmodified copy have no
        problem, the chokepoint table lists EXEC_RULE, and the waiver holds on the day
        of its `expires`."""
        import datetime
        self.assertEqual(self.loaded(self.good()), {"problems": [], "listed": True})
        tree = self.tree()
        self.edit_waiver(tree, lambda w: w.update(expires=datetime.date.today().isoformat()))
        self.assertEqual(self.loaded(tree), {"problems": [], "listed": True})

    def test_rejects_waiver_that_is_not_a_decision_of_a_person(self):
        """cs-waiver-form. A waiver names its kind, its reason, the digest that a
        person approved, its owner and its last day. A waiver with a fault is one
        problem of the run, and it is in no table: it excuses nothing."""
        for name, change, fault in self.WAIVER_FAULTS:
            with self.subTest(name):
                tree = self.tree()
                self.edit_waiver(tree, change)
                got = self.loaded(tree)
                self.assertFalse(got["listed"], got)
                self.assertEqual(len(got["problems"]), 1, got)
                self.assertRegex(got["problems"][0],
                                 rf"^{re.escape(self.EXEC_PROOF)} waiver 0: {fault}$")

    def test_rejects_second_waiver_of_one_kind_and_sidecar_that_is_not_yaml(self):
        import yaml
        tree = self.tree()

        def twice(text):
            doc = yaml.safe_load(text)
            doc["waivers"].append(dict(doc["waivers"][0], reason="other words"))
            return yaml.safe_dump(doc, sort_keys=False)
        tree.edit(self.EXEC_PROOF, twice)
        got = self.loaded(tree)
        self.assertEqual(got["problems"], [f"{self.EXEC_PROOF} waiver 1: a second chokepoint "
                                           f"waiver for {self.EXEC_RULE}"])
        self.assertTrue(got["listed"], "the first waiver holds")
        tree = self.tree()
        tree.write(self.EXEC_PROOF, "waivers: [\n")
        got = self.loaded(tree)
        self.assertFalse(got["listed"])
        self.assertEqual(len(got["problems"]), 1, got)
        self.assertRegex(got["problems"][0], rf"^{re.escape(self.EXEC_PROOF)}: not YAML that the "
                                             r"gate can read \(\w+\)$")

    def test_rejects_rule_whose_waiver_expired(self):
        """cs-waiver-expired. The full run: the expired waiver is an error of the run,
        and the rule that it excused fails R2 as it does without a waiver."""
        tree = self.tree()
        self.edit_waiver(tree, lambda w: w.update(expires="2026-01-31"))
        result = self.start_gate(tree).result()
        self.assert_rejects(
            result, rf"^  \[ERROR\] {re.escape(self.EXEC_PROOF)} waiver 0: the waiver expired on "
                    r"2026-01-31: ", exit_code=1)
        self.assertRegex(result.stdout, re.compile(
            r"^  \[R2\] T1609/k8s_pod_exec_attach\.yml: every positive item is a surface field",
            re.MULTILINE))

    def test_rejects_cloud_rule_whose_evidence_entry_cannot_be_read(self):
        """The cloud manifest is the `evidence` of the proof sidecars. An entry that
        the loader of the cloud validator refuses registers no positive: the run names
        the entry as an error, and R1 fails the rule."""
        proof = "detections/proof/T1078.004/aws_leaked_access_key_recon.proof.yml"
        tree = self.tree()
        tree.replace(proof, "  provider: AWS\n", "")
        result = self.start_gate(tree).result()
        self.assert_rejects(
            result, rf"^  \[ERROR\] validate_cloud_detections: {re.escape(proof)}: evidence "
                    r"entry 1: want the keys trr, provider, note, attack, benign and marker; ",
            exit_code=1)
        self.assertRegex(result.stdout, re.compile(
            r"^  \[R1\] T1078\.004/aws_leaked_access_key_recon\.yml: ", re.MULTILINE))

    # ---- R3: every sidecar case passes ----------------------------------------------

    @classmethod
    def begin_failing_case(cls, tree):
        # One more case in the real sidecar: a positive that cannot fire the rule.
        tree.plant("sufficiency/shadow/afinet_bad_positive.jsonl", AFINET_CASES, append=True)
        return cls.start_gate(tree)

    def test_rejects_rule_with_a_failing_sidecar_case(self):
        """R3: every sidecar case passes. rule_cases.py fails the same case in the
        rule-cases job; this gate must fail it too, because it counts the cases."""
        tree, result = self.started("failing_case")
        line = len(tree.read_jsonl(AFINET_CASES))       # the planted case is the last line
        self.assert_rejects(
            result,
            r"^  \[R3\] T1040/afinet_raw_socket\.yml: case 'planted-stream-socket-declared-"
            r"positive' \(positive, `detections/sigma/T1040/afinet_raw_socket\.cases\.jsonl` "
            rf"line {line}\) fails: expected a match, got near-miss ",
            exit_code=1)
        self.assert_one_rule_fails(tree, result, "R3")

    @classmethod
    def begin_sidecar_not_utf8(cls, tree):
        # The first line of the real sidecar gets one byte that is not UTF-8, in the
        # `why` of its case (the line stays JSON with the byte).
        with open(tree.path(AFINET_CASES), "rb") as fh:
            data = fh.read()
        with open(tree.path(AFINET_CASES), "wb") as fh:
            fh.write(data.replace(b'"why": "', b'"why": "\xe9', 1))
        return cls.start_gate(tree)

    def test_rejects_sidecar_line_that_is_not_utf8(self):
        """R3: the gate reads the sidecars with the loader of rule_cases.py, so it names
        a line with bytes that are not UTF-8 as rule_cases.py does: the sidecar, the
        line, the byte and its character. Before roadmap item R2d the loader ended
        with a UnicodeDecodeError, and this gate gave the error with no line."""
        tree, result = self.started("sidecar_not_utf8")
        with open(tree.path(AFINET_CASES), "rb") as fh:
            first = fh.readline()
        at = first.index(b"\xe9") + 1
        self.assert_rejects(
            result,
            r"^  \[R3\] T1040/afinet_raw_socket\.yml: `detections/sigma/T1040/afinet_raw_socket"
            rf"\.cases\.jsonl` line 1: bytes that are not UTF-8 \(the byte 0xe9 at character "
            rf"{at} of the line\)$", exit_code=1)
        self.assertNotIn("Traceback", result.output)

    # ---- R4: not keyed on the emulation's names -------------------------------------

    @classmethod
    def begin_emulation_name(cls, tree):
        # The real rule with one more filter, which names an emulation literally.
        tree.replace(AFINET_RULE,
                     "  condition: afinet_raw_socket and not allowed_processes\n",
                     "  emu:\n"
                     "    exe|contains: 'trr9999'\n"
                     "  condition: afinet_raw_socket and not allowed_processes and not emu\n")
        return cls.start_gate(tree)

    def test_rejects_rule_that_names_an_emulation(self):
        """R4: a rule must not key on the names that the emulations give their objects."""
        tree, result = self.started("emulation_name")
        self.assert_rejects(
            result, r"^  \[R4\] T1040/afinet_raw_socket\.yml: the detection matches emulation "
                    r"naming \(trr9999\)", exit_code=1)
        self.assert_one_rule_fails(tree, result, "R4")

    # The path that the Linux validator gives the binary of this rule's emulation
    # (the first positive of the real sidecar carries it).
    EMULATION_EXE = "/tmp/deteng_val_x/deteng_afinet_raw_socket_behavioral"

    @classmethod
    def emulation_exe_in_the_cases(cls, tree):
        """Every case of the real sidecar that is not benign gets the path of the
        emulation's binary as the exe of its events."""
        def change(case):
            for event in case["events"] if case["kind"] != "benign" else ():
                event["exe"] = cls.EMULATION_EXE
        edit_cases(tree, AFINET_CASES, change)

    @classmethod
    def begin_name_keyed(cls, tree):
        # The real rule with one more required item: the end of the name that the
        # Linux validator gives every emulation binary (deteng_<atomic>_behavioral).
        # The rule holds no literal emulation name (trr9NNN, deteng_), so only the
        # rename test of R4 can see what it keys on. The sidecar follows the rule,
        # as its author would write it: with the real exe values one positive would
        # not fire and each near-miss would be two flips from firing, so the gate
        # would fail the rule on R3 first.
        tree.replace(AFINET_RULE, "  allowed_processes:\n",
                     "    exe|endswith: '_behavioral'\n  allowed_processes:\n")
        cls.emulation_exe_in_the_cases(tree)
        return cls.start_gate(tree)

    def test_rejects_rule_keyed_on_the_name_of_the_emulation_binary(self):
        """R4, the rename test: the gate renames the emulation's identities in every
        positive unit to random tokens. A rule that then stops firing keys on the
        names, however it spells them."""
        tree, result = self.started("name_keyed")
        # The change has two parts. The second part alone is accepted: with the real
        # rule, the gate has no failure for the cases that carry the emulation's path.
        cases_only = self.tree()
        self.emulation_exe_in_the_cases(cases_only)
        alone = cases_only.run_python(self.ONE_RULE, AFINET_RULE)
        self.assertEqual(alone.returncode, 0, alone.describe())
        self.assertEqual(len(alone.stdout.splitlines()), 1,
                         "the changed sidecar alone fails a check:\n" + alone.describe())
        # The message names random tokens (deteng_val_<8 characters>): not matched.
        self.assert_rejects(
            result,
            r"^  \[R4\] T1040/afinet_raw_socket\.yml: renaming the emulation's identities \(.*\) "
            r"to random tokens \(same-shape and neutral rename\) stops the rule firing on "
            r"(\d+)/\1 positive unit\(s\): .* Items that flip: afinet_raw_socket\.exe\. ",
            exit_code=1)
        self.assert_one_rule_fails(tree, result, "R4")

    @classmethod
    def begin_fixture_constant(cls, tree):
        tree.replace("detections/sigma/" + LEAKED_KEY, *cls.ACCOUNT_ITEM)
        return cls.start_gate(tree)

    # The real rule with one more required item: the account id that every cloud
    # fixture and every sidecar case of the repository carries.
    ACCOUNT_ITEM = ("  selection_iam_user:\n    userIdentity.type: 'IAMUser'\n",
                    "  selection_iam_user:\n    userIdentity.type: 'IAMUser'\n"
                    "    recipientAccountId: '123456789012'\n")

    # The positive cases of a rule's sidecar (argument 1: the rule) on which the rule
    # fires when every event carries another account id, and the number of the cases.
    IN_ANOTHER_ACCOUNT = (
        "import json, sys\n"
        "sys.path.insert(0, 'detections')\n"
        "import sigma_eval\n"
        "sql = sigma_eval.compile_rule(sys.argv[1])\n"
        "with open(sys.argv[1][:-len('.yml')] + '.cases.jsonl', encoding='utf-8') as fh:\n"
        "    cases = [json.loads(line) for line in fh if line.strip()]\n"
        "positives = [case for case in cases if case['kind'] == 'positive']\n"
        "fired = [bool(sigma_eval.evaluate(sql, [sigma_eval.flatten(\n"
        "    dict(event, recipientAccountId='999999999999')) for event in case['events']]))\n"
        "         for case in positives]\n"
        "print(sum(fired), len(positives))\n")

    # The R4 line of a rule that the constant rename stops.
    @staticmethod
    def keyed_on_a_constant(key, constant, kind, items):
        return (rf"\[R4\] {re.escape(key)}: renaming the fixture constants "
                rf"\(([^()]+ \([^()]+\), )*{re.escape(constant)} \({re.escape(kind)}\)"
                r"(, [^()]+ \([^()]+\))*\) to random values of the same form stops the rule "
                r"firing on [1-9]\d*/\d+ positive "
                rf"unit\(s\): .* Items that flip: {items}\. A fixture constant identifies the "
                r"environment that the cases and fixtures were recorded in ")

    def test_rejects_rule_keyed_on_a_constant_of_the_emulation_run(self):
        """R4, the constant rename: the gate renames each fixture constant (the account
        123456789012 here) in every positive unit to a random value of its form. A rule
        that then stops firing keys on the environment that its data were recorded in,
        and it can fire in no other account."""
        tree, result = self.started("fixture_constant")
        _, control = self.started()
        # The artifact is bad: with another account id in every event, the real rule
        # fires on each positive case of its sidecar, and the planted rule on none.
        fired = {}
        for name, copy in (("real", self.good()), ("planted", tree)):
            probe = copy.run_python(self.IN_ANOTHER_ACCOUNT, "detections/sigma/" + LEAKED_KEY)
            self.assertEqual(probe.returncode, 0, probe.describe())
            fired[name] = [int(count) for count in probe.stdout.split()]
        self.assertGreater(fired["real"][1], 0)
        self.assertEqual(fired["real"][0], fired["real"][1])
        self.assertEqual(fired["planted"], [0, fired["real"][1]])
        items = int(report_row(control, LEAKED_KEY)["items"].split("/")[1])
        # The gate read the planted rule: it counts one item more than in the good copy.
        self.assert_saw(result, r"^  " + re.escape(LEAKED_KEY)
                        + rf"\s+\S+\s+\S+\s+\S+\s+\S+\s+\d+/{items + 1}\s")
        # The line names the constant and the item that reads it.
        self.assert_rejects(
            result, r"^  " + self.keyed_on_a_constant(
                LEAKED_KEY, "123456789012", "AWS account, GCP project or organization",
                r"selection_iam_user\.recipientAccountId"),
            exit_code=1)
        self.assert_one_rule_fails(tree, result, "R4")

    # For each triple of arguments (a rule, a value, another value of its form): what
    # the gate's own check_rule() says about the rule (once for each rule), and the
    # number of the positive cases of its sidecar, the number that fire, and the
    # number that fire when the value is the other value in the text of every event,
    # in any case. A value and its other value can each be several, joined by `|`:
    # then each is moved. The probe prints each failure as `[R4] <rule>: <message>`
    # and exits 1 when a rule fails a check, as main() does; the line format and the
    # exit code are the probe's, not those of print_report() and main(). For the tests
    # of the other kinds of fixture constants: a full run (7 s) would only repeat 90
    # rules.
    KEYED_PROBE = (
        "import json, re, sys\n"
        "sys.path.insert(0, 'detections')\n"
        "import check_sufficiency as gate\n"
        "import sigma_eval\n"
        "positives, cloud, proven, atomics, errors = gate.load_manifests()\n"
        "failed, checked = False, set()\n"
        "for rule, value, other in zip(*[iter(sys.argv[1:])] * 3):\n"
        "    if rule not in checked:\n"
        "        checked.add(rule)\n"
        "        report = gate.check_rule(rule, positives, cloud, proven, atomics)\n"
        "        for check, message in report.failures:\n"
        "            print(f'[{check}] {report.key}: {message}')\n"
        "        failed = failed or bool(report.failures)\n"
        "    sql = sigma_eval.compile_rule(rule)\n"
        "    with open(rule[:-len('.yml')] + '.cases.jsonl', encoding='utf-8') as fh:\n"
        "        cases = [json.loads(line) for line in fh if line.strip()]\n"
        "    sets = [case['events'] for case in cases if case['kind'] == 'positive']\n"
        "    moved = []\n"
        "    for events in sets:\n"
        "        text = json.dumps(events)\n"
        "        for old, new in zip(value.split('|'), other.split('|'), strict=True):\n"
        "            text = re.sub(re.escape(old), new, text, flags=re.IGNORECASE)\n"
        "        moved.append(json.loads(text))\n"
        "    fired = [sum(bool(sigma_eval.evaluate(sql, [sigma_eval.flatten(e)\n"
        "                                                for e in events]))\n"
        "                 for events in group) for group in (sets, moved)]\n"
        "    print('positives', rule, value, len(sets), *fired)\n"
        "sys.exit(1 if failed else 0)\n")

    # One planted rule for each other kind of fixture constant: a real rule with an
    # item that requires a constant of that kind. Each test is the test of its kind:
    # (rule, text of the rule, the text with the item, the constant, its kind in the
    # table, a value of its form for the proof, the items of the message that flip).
    KEYED_ON = {
        "aws_organization": (
            # A statement scoped to an organization must name the organization of the
            # recordings: that of the cases, or one that the emulation names (`o-trr`,
            # no literal trr9NNN), as a filtered case does; without the second, that
            # case does not hold and R3 fails the rule too. One positive holds a
            # statement scoped to the first; the others have no aws:PrincipalOrgID
            # condition with an organization id, so they still fire.
            "T1537/aws_efs_file_system_policy_made_public.yml",
            "  condition: >\n    selection_efs_policy and ",
            "  sel_planted_org:\n"
            "    requestParameters.policy|contains:\n"
            "      - 'o-exampleorgid'\n"
            "      - 'o-trr'\n"
            "  sel_planted_org_key:\n"
            "    requestParameters.policy|re: 'aws:PrincipalOrgID\"\\s*:\\s*\"o-'\n"
            "  condition: >\n    (sel_planted_org or not sel_planted_org_key) and "
            "selection_efs_policy and ",
            "o-exampleorgid", "AWS organization id", "o-zzzzzzzzzzzz",
            r"sel_planted_org\.requestParameters\.policy"),
        "azure_subscription": (
            # The caller holds its role at the subscription of the recordings.
            "T1098.003/azure_privileged_role_assignment.yml",
            "    resultType|re|i: '^start'\n",
            "    resultType|re|i: '^start'\n"
            "    identity.authorization.evidence.roleAssignmentScope: "
            "'/subscriptions/11111111-2222-3333-4444-555555555555'\n",
            "11111111-2222-3333-4444-555555555555", "Azure subscription",
            "99999999-8888-7777-6666-000000000000",
            r"selection_write\.identity\.authorization\.evidence\.roleAssignmentScope"),
        "entra_tenant": (
            # The credential is written in the tenant of the recordings.
            "T1098.001/entra_app_federated_credential_backdoor.yml",
            "    properties.result: 'success'\n",
            "    properties.result: 'success'\n"
            "    tenantId: '8f3b2c1a-9d4e-4f6a-b1c2-3d4e5f6a7b8c'\n",
            "8f3b2c1a-9d4e-4f6a-b1c2-3d4e5f6a7b8c", "Entra tenant",
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", r"selection_fic_write\.tenantId"),
        "gcp_project_number": (
            # The provider is in a project of the recordings: the project number of the
            # cases, or the project of the attack fixture (also a constant), so that the
            # rule still fires on its attack record. A rule that needs the number alone
            # fires on no attack record, and R4 fails it without the constant rename.
            "T1098.001/gcp_workload_identity_pool_provider_created.yml",
            "    operation.first: true\n  selection_request_trust:\n",
            "    operation.first: true\n"
            "    protoPayload.resourceName|contains:\n"
            "      - 'projects/745678901234/'\n"
            "      - 'projects/123456789012/'\n"
            "  selection_request_trust:\n",
            "745678901234", "GCP project number", "999999999999",
            r"selection_provider_write\.protoPayload\.resourceName"),
        "gcp_project_id": (
            # The log is of the project of the cases, or the provider is in the project
            # of the attack fixture (as for the project number).
            "T1098.001/gcp_workload_identity_pool_provider_created.yml",
            "  condition: ((selection_provider_write and selection_request_trust) or "
            "selection_update_touches_condition) and (sel_no_attribute_condition or not "
            "filter_has_attribute_condition)\n",
            "  sel_planted_case_project:\n"
            "    logName|startswith: 'projects/ci-shared-svc/'\n"
            "  sel_planted_fixture_project:\n"
            "    protoPayload.resourceName|contains: 'projects/123456789012/'\n"
            "  condition: ((selection_provider_write and selection_request_trust) or "
            "selection_update_touches_condition) and (sel_no_attribute_condition or not "
            "filter_has_attribute_condition) and (sel_planted_case_project or "
            "sel_planted_fixture_project)\n",
            "ci-shared-svc", "GCP project id", "zz-zzzzzz-zzz",
            # The flip of the second item needs the rename of the account constant.
            r"sel_planted_case_project\.logName(, sel_planted_fixture_project\."
            r"protoPayload\.resourceName)?"),
        "k8s_node_name": (
            # A request with a pod's token comes from a pod on the node of the lab. Only
            # one positive event carries a node-name claim, so a record without the
            # claim still fires.
            "T1134/k8s_impersonation_privileged.yml",
            "  condition: select_impersonation and (sel_priv_groups or sel_priv_users or "
            "sel_priv_sa)\n",
            "  sel_planted_node:\n"
            "    user.extra.authentication.kubernetes.io/node-name|contains: "
            "'apiserver-control-plane'\n"
            "  sel_planted_no_node:\n"
            "    user.extra.authentication.kubernetes.io/node-name: null\n"
            "  condition: select_impersonation and (sel_priv_groups or sel_priv_users or "
            "sel_priv_sa) and (sel_planted_node or sel_planted_no_node)\n",
            "apiserver-control-plane", "Kubernetes node name", "xxxxxxxxx-xxxxxxx-xxxxx",
            r"sel_planted_node\.user\.extra\.authentication\.kubernetes\.io/node-name"),
        "k8s_node_uid": (
            # The same, by the uid of the node.
            "T1134/k8s_impersonation_privileged.yml",
            "  condition: select_impersonation and (sel_priv_groups or sel_priv_users or "
            "sel_priv_sa)\n",
            "  sel_planted_node:\n"
            "    user.extra.authentication.kubernetes.io/node-uid|contains: "
            "'82d849a0-7150-4a5f-a964-13b06142c650'\n"
            "  sel_planted_no_node:\n"
            "    user.extra.authentication.kubernetes.io/node-uid: null\n"
            "  condition: select_impersonation and (sel_priv_groups or sel_priv_users or "
            "sel_priv_sa) and (sel_planted_node or sel_planted_no_node)\n",
            "82d849a0-7150-4a5f-a964-13b06142c650", "Kubernetes node uid",
            "00000000-1111-4222-8333-444444444444",
            r"sel_planted_node\.user\.extra\.authentication\.kubernetes\.io/node-uid"),
    }

    @classmethod
    def keyed_args(cls, name):
        key, _, _, constant, _, other, _ = cls.KEYED_ON[name]
        return ("detections/sigma/" + key, constant, other)

    @classmethod
    def begin_keyed(cls, tree, name):
        key, old, new = cls.KEYED_ON[name][:3]
        tree.replace("detections/sigma/" + key, old, new)
        return cls.in_background(tree.run_python, cls.KEYED_PROBE, *cls.keyed_args(name))

    # A rule that needs a fixture constant or an emulation name: the tenant of the
    # recordings, or a part of the emulation's domain that holds no literal trr9NNN
    # (`rr9013-corp`, of j.ops@trr9013-corp.onmicrosoft.com). Each positive holds the
    # two, so the constant rename (it leaves the name) and the emulation renames (they
    # leave the tenant) each leave the rule firing. An attack in another tenant, with
    # other names, carries neither.
    TOGETHER = (
        "T1098.001/entra_app_federated_credential_backdoor.yml",
        "  condition: selection_fic_write and (selection_unapproved_issuer or "
        "selection_unapproved_subject_owner)\n",
        "  sel_planted_tenant:\n"
        "    tenantId: '8f3b2c1a-9d4e-4f6a-b1c2-3d4e5f6a7b8c'\n"
        "  sel_planted_upn:\n"
        "    properties.initiatedBy.user.userPrincipalName|contains: 'rr9013-corp'\n"
        "  condition: selection_fic_write and (selection_unapproved_issuer or "
        "selection_unapproved_subject_owner) and (sel_planted_tenant or sel_planted_upn)\n")
    # For the proof: (the constant, a value of its form), (the name, another name).
    TOGETHER_MOVES = (("8f3b2c1a-9d4e-4f6a-b1c2-3d4e5f6a7b8c",
                       "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
                      ("trr9013", "web4242"))

    @classmethod
    def together_args(cls):
        """The probe's triples: the constant moved, the name moved, the two moved."""
        rule = "detections/sigma/" + cls.TOGETHER[0]
        (constant, other), (name, other_name) = cls.TOGETHER_MOVES
        return (rule, constant, other, rule, name, other_name,
                rule, constant + "|" + name, other + "|" + other_name)

    @classmethod
    def begin_keyed_together(cls, tree):
        key, old, new = cls.TOGETHER
        tree.replace("detections/sigma/" + key, old, new)
        return cls.in_background(tree.run_python, cls.KEYED_PROBE, *cls.together_args())

    @classmethod
    def begin_keyed_good(cls, tree):
        # The probe on the unmodified copy, for every planted rule at once.
        return cls.in_background(cls.good().run_python, cls.KEYED_PROBE,
                                 *[arg for name in cls.KEYED_ON for arg in cls.keyed_args(name)],
                                 *cls.together_args())

    @classmethod
    def begin_keyed_aws_organization(cls, tree):
        return cls.begin_keyed(tree, "aws_organization")

    @classmethod
    def begin_keyed_azure_subscription(cls, tree):
        return cls.begin_keyed(tree, "azure_subscription")

    @classmethod
    def begin_keyed_entra_tenant(cls, tree):
        return cls.begin_keyed(tree, "entra_tenant")

    @classmethod
    def begin_keyed_gcp_project_number(cls, tree):
        return cls.begin_keyed(tree, "gcp_project_number")

    @classmethod
    def begin_keyed_gcp_project_id(cls, tree):
        return cls.begin_keyed(tree, "gcp_project_id")

    @classmethod
    def begin_keyed_k8s_node_name(cls, tree):
        return cls.begin_keyed(tree, "k8s_node_name")

    @classmethod
    def begin_keyed_k8s_node_uid(cls, tree):
        return cls.begin_keyed(tree, "k8s_node_uid")

    @staticmethod
    def positives(result, path, constant):
        """[cases, fired, fired with the other value] that KEYED_PROBE printed."""
        found = re.search(rf"^positives {re.escape(path)} {re.escape(constant)} "
                          r"(\d+) (\d+) (\d+)$", result.stdout, re.MULTILINE)
        if not found:
            raise AssertionError("the probe printed no counts:\n" + result.describe())
        return [int(count) for count in found.groups()]

    def assert_rejects_rule_keyed_on(self, name):
        key, _, _, constant, kind, _, items = self.KEYED_ON[name]
        path = "detections/sigma/" + key
        _, good = self.started("keyed_good")
        self.assertEqual(good.returncode, 0,
                         "an unmodified rule fails a check:\n" + good.describe())
        self.assertNotRegex(good.stdout, r"(?m)^\[R\d\]")
        tree, result = self.started("keyed_" + name)
        # The artifact is bad: with another value of the constant's form in every
        # event, the real rule fires on each positive case of its sidecar, and the
        # planted rule, which fires on each as written, on fewer.
        cases = self.positives(good, path, constant)[0]
        self.assertGreater(cases, 0)
        self.assertEqual(self.positives(good, path, constant), [cases, cases, cases])
        planted = self.positives(result, path, constant)
        self.assertEqual(planted[:2], [cases, cases])
        self.assertLess(planted[2], cases)
        self.assert_rejects(result, "^" + self.keyed_on_a_constant(key, constant, kind, items),
                            exit_code=1)
        # One planted defect, one failure.
        self.assertEqual(len(re.findall(r"(?m)^\[R\d\]", result.stdout)), 1, result.describe())

    def test_rejects_rule_keyed_on_the_aws_organization(self):
        self.assert_rejects_rule_keyed_on("aws_organization")

    def test_rejects_rule_keyed_on_the_azure_subscription(self):
        self.assert_rejects_rule_keyed_on("azure_subscription")

    def test_rejects_rule_keyed_on_an_entra_tenant(self):
        self.assert_rejects_rule_keyed_on("entra_tenant")

    def test_rejects_rule_keyed_on_the_gcp_project_number(self):
        self.assert_rejects_rule_keyed_on("gcp_project_number")

    def test_rejects_rule_keyed_on_the_gcp_project_id(self):
        self.assert_rejects_rule_keyed_on("gcp_project_id")

    def test_rejects_rule_keyed_on_the_node_name_of_the_lab_cluster(self):
        self.assert_rejects_rule_keyed_on("k8s_node_name")

    def test_rejects_rule_keyed_on_the_node_uid_of_the_lab_cluster(self):
        self.assert_rejects_rule_keyed_on("k8s_node_uid")

    def test_rejects_rule_keyed_on_a_constant_or_the_emulation_name(self):
        """R4, the two renames together: a unit that holds an emulation identity and a
        fixture constant must also fire when both are renamed. A rule that needs the
        tenant of the recordings or a part of the emulation's names passes each rename
        alone, and it can fire in no other tenant with other names."""
        rule = "detections/sigma/" + self.TOGETHER[0]
        (constant, _), (name, _) = self.TOGETHER_MOVES
        both = constant + "|" + name
        _, good = self.started("keyed_good")
        self.assertEqual(good.returncode, 0,
                         "an unmodified rule fails a check:\n" + good.describe())
        tree, result = self.started("keyed_together")
        # The artifact is bad: the real rule fires on each positive case of its sidecar
        # with the tenant, the name or the two moved to other values. The planted rule
        # fires on each as written and with one of the two moved, and on fewer with the
        # two moved.
        cases = self.positives(good, rule, constant)[0]
        self.assertGreater(cases, 0)
        for value in (constant, name, both):
            self.assertEqual(self.positives(good, rule, value), [cases, cases, cases], value)
            self.assertEqual(self.positives(result, rule, value)[:2], [cases, cases], value)
        self.assertEqual(self.positives(result, rule, constant)[2], cases)
        self.assertEqual(self.positives(result, rule, name)[2], cases)
        self.assertLess(self.positives(result, rule, both)[2], cases)
        self.assert_rejects(
            result,
            rf"^\[R4\] {re.escape(self.TOGETHER[0])}: renaming the emulation's identities "
            r"\([^()]+\) and the fixture constants \(8f3b2c1a-9d4e-4f6a-b1c2-3d4e5f6a7b8c "
            r"\(Entra tenant\)\) together \((same-shape|neutral)( and neutral)? rename\) stops "
            r"the rule firing on [1-9]\d*/\d+ positive unit\(s\): .* Items that flip: "
            r"sel_planted_tenant\.tenantId, sel_planted_upn\.properties\.initiatedBy\.user\."
            r"userPrincipalName\. Each rename alone leaves the units firing",
            exit_code=1)
        # One planted defect, one failure.
        self.assertEqual(len(re.findall(r"(?m)^\[R\d\]", result.stdout)), 1, result.describe())

    def test_each_kind_of_fixture_constant_has_a_rejection_test(self):
        """A kind of FIXTURE_CONSTANTS without a test of KEYED_ON (or of the account,
        above) could leave the rename and no test would see it."""
        kinds = {constant["kind"] for constant in self.constant_table()}
        tested = {entry[4] for entry in self.KEYED_ON.values()}
        tested.add("AWS account, GCP project or organization")
        self.assertEqual(kinds - tested, set())

    # The table FIXTURE_CONSTANTS as the gate holds it: each entry, the number of its
    # matches (by the gate's own pattern) in the sidecars, and its replacement of the
    # run.
    CONSTANT_TABLE = (
        "import glob, json, sys\n"
        "sys.path.insert(0, 'detections')\n"
        "import check_sufficiency as gate\n"
        "texts = []\n"
        "for path in sorted(glob.glob('detections/sigma/*/*.cases.jsonl')):\n"
        "    with open(path, encoding='utf-8') as fh:\n"
        "        texts.append(fh.read())\n"
        "renames = gate.constant_renames()\n"
        "print(json.dumps([dict(c._asdict(), replacement=renames[c.value.lower()],\n"
        "                       sidecar_matches=sum(len(gate.constant_pattern([c]).findall(t))\n"
        "                                           for t in texts))\n"
        "                  for c in gate.FIXTURE_CONSTANTS]))\n")

    @classmethod
    def begin_constant_table(cls, tree):
        return cls.in_background(cls.good().run_python, cls.CONSTANT_TABLE)

    # The constant rename on built inputs, through the gate's own functions, with a
    # table of three constants: rename_constants() on the values of argument 4 (a JSON
    # object); rename_test() with the rule of argument 1 changed as arguments 2 and 3
    # say (written to a temporary file: the good copy does not change), on a unit
    # whose constant is only in its second event and on a unit that also holds a
    # constant that the rule does not read; and constant_renames() for a constant
    # whose every replacement is in a file of the tree.
    CONSTANT_PROBE = (
        "import json, os, sys, tempfile\n"
        "sys.path.insert(0, 'detections')\n"
        "import check_sufficiency as gate\n"
        "import sigma_eval, sigma_explain\n"
        "C = gate.FixtureConstant\n"
        "table = (C('123456789012', 'digits', 'AWS account', '-'),\n"
        "         C('11111111-2222-3333-4444-555555555555', 'guid', 'Azure subscription', '-'),\n"
        "         C('8f3b2c1a-9d4e-4f6a-b1c2-3d4e5f6a7b8c', 'guid', 'Entra tenant', '-'))\n"
        "renames = gate.constant_renames(table)\n"
        "rule_path, old, new, values = sys.argv[1:5]\n"
        "renamed = gate.rename_constants(json.loads(values), gate.constant_pattern(table),\n"
        "                                renames)\n"
        "with open(rule_path, encoding='utf-8') as fh:\n"
        "    text = fh.read()\n"
        "planted = os.path.join(tempfile.mkdtemp(), 'planted.yml')\n"
        "with open(planted, 'w', encoding='utf-8') as fh:\n"
        "    fh.write(text.replace(old, new))\n"
        "rule = sigma_explain.load(planted).stripped()\n"
        "os.remove(planted)\n"
        "os.rmdir(os.path.dirname(planted))\n"
        "with open(rule_path[:-len('.yml')] + '.cases.jsonl', encoding='utf-8') as fh:\n"
        "    cases = [json.loads(line) for line in fh if line.strip()]\n"
        "event = sigma_eval.flatten(next(c for c in cases if c['kind'] == 'positive')['events'][0])\n"
        "quiet = sigma_eval.flatten({'eventSource': 's3.amazonaws.com', 'eventName': 'HeadObject'})\n"
        "units = [('second', [quiet, event]),\n"
        "         ('both', [dict(event, note='8f3b2c1a-9d4e-4f6a-b1c2-3d4e5f6a7b8c')])]\n"
        "result = gate.rename_test(rule, units, gate.rename_pattern(), constants=table)\n"
        "try:\n"
        "    gate.constant_renames((C('7', 'digits', 'one digit', '-'),))\n"
        "    seen = 'no error'\n"
        "except RuntimeError as e:\n"
        "    seen = str(e)\n"
        "print(json.dumps({'renames': renames, 'renamed': renamed, 'seen': seen,\n"
        "                  'fired': [bool(sigma_eval.evaluate(rule.sql, own)) for _, own in units],\n"
        "                  'constants': result['constants']}))\n")

    # The values for CONSTANT_PROBE, and what each must be after the rename ({x}: the
    # replacement of x, {X}: it in upper case, {Xx}: with the case of each character of
    # the constant as written there).
    CONSTANT_VALUES = {
        "upper": ("TENANT=8F3B2C1A-9D4E-4F6A-B1C2-3D4E5F6A7B8C;", "TENANT={T};"),
        "mixed": ("tenant 8F3b2c1a-9d4e-4f6a-b1c2-3d4e5f6a7b8c", "tenant {Tt}"),
        "in a longer number": ("1123456789012", "1123456789012"),
        "next to a hex digit": ("a8f3b2c1a-9d4e-4f6a-b1c2-3d4e5f6a7b8c",
                                "a8f3b2c1a-9d4e-4f6a-b1c2-3d4e5f6a7b8c"),
        "in a token": ("arn:aws:iam::123456789012:root", "arn:aws:iam::{a}:root"),
        "no letter, upper-case value": (
            "/SUBSCRIPTIONS/11111111-2222-3333-4444-555555555555/RESOURCEGROUPS/RG-1",
            "/SUBSCRIPTIONS/{S}/RESOURCEGROUPS/RG-1"),
        "no letter, lower-case value": (
            "/subscriptions/11111111-2222-3333-4444-555555555555/resourcegroups/rg-1",
            "/subscriptions/{s}/resourcegroups/rg-1"),
    }

    @classmethod
    def begin_constant_probe(cls, tree):
        return cls.in_background(
            cls.good().run_python, cls.CONSTANT_PROBE, "detections/sigma/" + LEAKED_KEY,
            *cls.ACCOUNT_ITEM, json.dumps({k: v for k, (v, _) in cls.CONSTANT_VALUES.items()}))

    def test_constant_rename_matches_whole_tokens_in_any_case_and_in_each_event(self):
        """The constant rename finds a constant as a whole token (not inside a longer
        number, not next to a hex digit of a GUID), in any case and in each event of a
        unit; the replacement takes the case of the constant (or, for a constant with
        no letter, of its value); the failure names only the constant whose rename
        stops the unit; and no replacement is a text of the tree."""
        _, probe = self.started("constant_probe")
        self.assertEqual(probe.returncode, 0, probe.describe())
        data = json.loads(probe.stdout)
        renames = data["renames"]
        tenant = renames["8f3b2c1a-9d4e-4f6a-b1c2-3d4e5f6a7b8c"]
        written = "8F3b2c1a-9d4e-4f6a-b1c2-3d4e5f6a7b8c"
        fields = {"T": tenant.upper(),
                  "Tt": "".join(n.upper() if o.isupper() else n for o, n in zip(written, tenant)),
                  "a": renames["123456789012"],
                  "S": renames["11111111-2222-3333-4444-555555555555"].upper(),
                  "s": renames["11111111-2222-3333-4444-555555555555"]}
        self.assertEqual(data["renamed"], {k: want.format(**fields)
                                           for k, (_, want) in self.CONSTANT_VALUES.items()})
        # rename_test(): the planted rule fires on each unit as written, and the
        # rename stops each, also when the constant is only in the second event. The
        # unit that also holds a tenant names only the account: the rename of the
        # tenant alone leaves it firing.
        self.assertEqual(data["fired"], [True, True])
        self.assertEqual(data["constants"]["units"], 2)
        self.assertEqual([(s["unit"], s["constants"]) for s in data["constants"]["stopped"]],
                         [("second", ["123456789012"]), ("both", ["123456789012"])])
        for stopped in data["constants"]["stopped"]:
            self.assertIn("selection_iam_user.recipientAccountId", stopped["flipped"])
        # Each replacement of a one-digit constant is in a file of the tree.
        self.assertEqual(data["seen"], "no replacement found for the fixture constant '7'")

    def constant_table(self):
        _, probe = self.started("constant_table")
        self.assertEqual(probe.returncode, 0, probe.describe())
        table = json.loads(probe.stdout)
        self.assertGreater(len(table), 0, "FIXTURE_CONSTANTS is empty")
        return table

    def test_each_fixture_constant_is_in_a_sidecar(self):
        """No stale entry: each constant of FIXTURE_CONSTANTS still occurs in a sidecar,
        by the gate's own pattern, and says why it is a constant. A constant that no
        case holds is renamed in no positive case, so its entry would only look like a
        check. When a change to the cases removes the last one, delete the entry."""
        table = self.constant_table()
        self.assertEqual([c["value"] for c in table if c["sidecar_matches"] == 0], [],
                         "these constants of FIXTURE_CONSTANTS (check_sufficiency.py) are in "
                         "no sidecar: delete their entries")
        self.assertEqual([c["value"] for c in table if not (c["kind"] and c["why"])], [])
        self.assertEqual(len({c["value"].lower() for c in table}), len(table))

    # What the replacement of a constant keeps, by its form: its shape, the classes
    # of the characters that change, and the start that stays.
    FORMS = {"digits": (re.compile(r"\d{12}"), (string.digits,), ""),
             "guid": (re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"),
                      (string.digits + "abcdef",), ""),
             "name": (re.compile(r"[a-z][a-z0-9-]*[a-z0-9]"),
                      (string.ascii_lowercase, string.digits), ""),
             "aws-organization": (re.compile(r"o-[a-z0-9]{10,32}"),
                                  (string.ascii_lowercase, string.digits), "o-")}

    def test_each_replacement_keeps_the_form_and_is_in_no_rule_case_or_fixture(self):
        """Each replacement of the run keeps the form of its constant (12 digits stay
        12 digits, a GUID stays a GUID, a name keeps its length, and each of its
        letters, digits and hyphens its place, an AWS organization id keeps its `o-`),
        changes each other character that is not `-`, and occurs in no rule, case or
        fixture of the tree."""
        good = self.good()
        texts = []
        for top in ("detections/sigma", "detections/cloud"):
            for root, _, files in os.walk(good.path(top)):
                for name in files:
                    with open(os.path.join(root, name), encoding="utf-8",
                              errors="replace") as fh:
                        texts.append(fh.read().lower())
        text = "\n".join(texts)
        table = self.constant_table()
        for c in table:
            with self.subTest(constant=c["value"]):
                old, new = c["value"].lower(), c["replacement"]
                shape, classes, kept = self.FORMS[c["form"]]
                self.assertRegex(old, "^" + shape.pattern + "$")
                self.assertRegex(new, "^" + shape.pattern + "$")
                self.assertEqual(len(new), len(old))
                self.assertEqual(new[:len(kept)], old[:len(kept)])
                for was, now in zip(old[len(kept):], new[len(kept):]):
                    pool = next((p for p in classes if was in p), None)
                    if pool is None:
                        self.assertEqual(now, was)
                    else:
                        self.assertIn(now, pool)
                        self.assertNotEqual(now, was)
                self.assertNotIn(new, text)
        self.assertEqual(len({c["replacement"] for c in table}), len(table))

    # ---- R2 waivers: an entry that arrives with its rule -----------------------------

    # What the gate says about one rule, by its own check_rule(): for a rule of a copy
    # whose full run would only repeat the other 90 rules (6 s).
    ONE_RULE = ("import sys\n"
                "sys.path.insert(0, 'detections')\n"
                "import check_sufficiency as gate\n"
                "positives, cloud, proven, atomics, errors = gate.load_manifests()\n"
                "report = gate.check_rule(sys.argv[1], positives, cloud, proven, atomics)\n"
                "print('digest', gate.detection_digest(sys.argv[1]))\n"
                "for check, message in report.failures:\n"
                "    print(f'[{check}] {report.key}: {message}')\n")
    PURE_SURFACE = r"^\[R2\] T1040/afinet_raw_socket\.yml: every positive item is a surface field"

    @classmethod
    def begin_self_added_waiver(cls, tree):
        # 1. The real rule without its two arguments (a0, a1), and the cases that still
        #    pass: a pure-surface rule, which R2 fails.
        tree.plant("sufficiency/self_added_waiver", "detections/sigma/T1040")
        # 2. In the same copy, a chokepoint waiver for that rule in its proof sidecar,
        #    with the digest that the gate computes for the changed rule.
        before = tree.run_python(cls.ONE_RULE, AFINET_RULE)
        digest = re.search(r"^digest ([0-9a-f]{64})$", before.stdout, re.MULTILINE)
        if before.returncode != 0 or not digest:
            raise AssertionError("no digest of the planted rule:\n" + before.describe())
        import yaml     # PyYAML: in detections/requirements.txt

        def add_waiver(text):
            doc = yaml.safe_load(text)
            doc.setdefault("waivers", []).append({
                "check": "chokepoint",
                "reason": "PLANTED by detections/tests: socket(2) itself is the surface",
                "digest": digest.group(1), "owner": "@planted", "expires": "2099-12-31"})
            return yaml.safe_dump(doc, sort_keys=False)
        tree.edit("detections/proof/T1040/afinet_raw_socket.proof.yml", add_waiver)
        return cls.start_gate(tree)

    @gatelib.known_gap(
        "cs-self-added-waiver",
        gate="detections/check_sufficiency.py (R2 waivers)",
        reason="check_sufficiency.py reads its waivers from the tree that it checks (the "
               "proof sidecars of detections/proof/), so "
               "a chokepoint waiver that arrives in the same change as a rule that lost its "
               "arguments excuses that rule in this gate. The planted change does not pass "
               "CI: the sufficiency-ratchet job fails (the rule lost cases and verified "
               "negatives), the benign-corpus job fails (the rule is over its budget), and "
               "the merge policy needs a human approval for a change to a proof sidecar.",
        closes="R1")
    def test_gap_waiver_added_with_the_rule_it_excuses(self):
        """WANTED: a waiver that arrives in the same change as the rule it excuses does
        not excuse it: the gate fails the rule as it does without the entry."""
        _, result = self.started("self_added_waiver")
        # Without the entry the gate fails the planted rule on R2 (a second copy, with
        # the script unchanged).
        plain = self.tree()
        plain.plant("sufficiency/self_added_waiver", "detections/sigma/T1040")
        before = plain.run_python(self.ONE_RULE, AFINET_RULE)
        self.assertEqual(before.returncode, 0, before.describe())
        self.assertRegex(before.stdout, re.compile(self.PURE_SURFACE, re.MULTILINE))
        # The gate read the planted rule: 4 cases, 1 verified negative, 3 items.
        self.assert_saw(result, r"^  T1040/afinet_raw_socket\.yml\s+linux\s+auditd\s+4/4\s+1\s+1/3\s")
        self.assert_rejects(result, r"^  " + self.PURE_SURFACE[1:])


class SufficiencyRatchet(gatelib.StartedTogether):
    """The sufficiency-ratchet job of detection-quality.yml (pull requests only): the
    base tree's check_sufficiency.py writes a report with --json, and the head runs
    with --baseline on that report. Here the base is the unmodified copy and each
    head is a copy with one planted decrease."""

    GATE = "detections/check_sufficiency.py"
    PARTS = gatelib.DETECTIONS
    # pull_request first: it does not need base_report(), which the others wait for.
    RUNS = ("pull_request", "deleted_near_miss", "edited_case", "changed_negative",
            "lost_fixture_negatives", "renamed_rule", "widened_allowlist")

    @classmethod
    def base_report(cls):
        """The --json report of the unmodified copy (the first step of the job)."""
        if "_base" not in cls.__dict__:
            good = cls.good()
            cls._base = (good.out("base.json"), good.run(cls.GATE, "--json", good.out("base.json")))
            cls.addClassCleanup(delattr, cls, "_base")      # the file goes with good()
        return cls._base[0]

    @classmethod
    def start_gate(cls, tree):
        return tree.start(cls.GATE, "--baseline", cls.base_report())

    @staticmethod
    def delete_one_near_miss(tree):
        """The planted decrease: the real sidecar without the near-miss on a0. The
        head alone still passes (the rule keeps three verified negatives)."""
        return drop_cases(tree, AFINET_CASES, lambda case: case["name"] == "packet-socket-raw")

    def lost_case(self):
        """The [RATCHET] line for delete_one_near_miss(), with the counts of the copy."""
        negatives = sum(1 for case in self.good().read_jsonl(AFINET_CASES)
                        if case["kind"] in ("near-miss", "filtered"))
        return (r"^  \[RATCHET\] T1040/afinet_raw_socket\.yml: sidecar case\(s\) gone: "
                rf"packet-socket-raw; verified negatives {negatives} -> {negatives - 1} "
                r"\(gone: case:packet-socket-raw\)")

    def assert_only_the_ratchet_fails(self, tree, result):
        """One planted decrease: the head alone passes the gate (every rule of the
        copy, no failure), and the comparison with the base names one rule."""
        rules = len(tree.glob("detections/sigma/*/*.yml"))
        self.assertRegex(result.stdout, re.compile(
            rf"^OK: {rules} rule\(s\): \d+ pass, \d+ pass with warnings, 0 fail\. ", re.MULTILINE))
        self.assertEqual(len(re.findall(r"(?m)^  \[(?:RATCHET|ERROR)\] ", result.stdout)), 1,
                         result.describe())
        self.assertIn("\nFAILED: 1 rule(s) lost or changed checks against the base branch. ",
                      result.stdout)

    # ---- control and CI wiring ------------------------------------------------------

    def test_control_unchanged_head_is_accepted(self):
        """CONTROL: the base report holds every rule, and the same tree as the head
        passes the gate and the ratchet, with the content of every case compared."""
        good, result = self.started()
        rules = len(good.glob("detections/sigma/*/*.yml"))
        self.assertGreater(rules, 0, "the copy holds no rule: the control is vacuous")
        self.assert_accepts(self._base[1], rf"^OK: {rules} rule\(s\): ")
        with open(self.base_report(), encoding="utf-8") as fh:
            self.assertEqual(len(json.load(fh)["rules"]), rules)
        self.assert_accepts(result, rf"^OK: {rules} rule\(s\): .* 0 fail\. ")
        self.assert_accepts(result, r"^OK: every base rule is on the head, and none has fewer "
                                    r"verified negatives, .* that is gone or changed\.$")

    def test_ci_runs_the_two_commands_of_these_tests(self):
        commands = gatelib.ci_commands(self.GATE)
        self.assertIn('python3 "$base/detections/check_sufficiency.py" --json '
                      '"$RUNNER_TEMP/base.json" > "$RUNNER_TEMP/base.out" 2>&1 || true', commands)
        self.assertIn('python3 detections/check_sufficiency.py --baseline "$RUNNER_TEMP/base.json" '
                      "> /tmp/ratchet.out 2>&1 || rc=$?", commands)

    @classmethod
    def begin_pull_request(cls, tree):
        """The job as a pull request runs it, in a throwaway git repository in the
        sandbox. Base: the unmodified copy, as a commit. Head: the working tree,
        without one near-miss. Returns the (step, Result) pairs of the steps that ran,
        up to the step with --baseline."""
        pinned = sorted(set(os.environ) & {
            "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
            "GIT_COMMON_DIR", "GIT_NAMESPACE", "GIT_ALTERNATE_OBJECT_DIRECTORIES"})
        if pinned:
            # A gate run inherits these, and git would then work on that repository.
            # As for a missing tool (gatelib.require_program): a skip here, and a
            # failure in CI, where the suite must run every test.
            why = "the environment pins git to a repository: " + ", ".join(pinned)
            if os.environ.get("CI"):
                raise AssertionError(why + " (in CI no test is skipped: unset the variable)")
            raise unittest.SkipTest(why)
        gatelib.require_program("git", "the job makes a worktree of the base commit")
        env = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_CEILING_DIRECTORIES": tree.sandbox,
               "GITHUB_OUTPUT": tree.out("github-output")}

        def git(*args):
            done = tree.run_command(["git", "-c", "user.name=gate-tests",
                                     "-c", "user.email=gate-tests@example.com", *args], env=env)
            if done.returncode != 0:
                raise AssertionError("git failed in the throwaway repository:\n" + done.describe())
            return done.stdout.strip()

        git("init", "--quiet")
        if os.path.realpath(git("rev-parse", "--show-toplevel")) != os.path.realpath(tree.root):
            raise AssertionError("git does not work on the copy; nothing was committed")
        git("add", "--all", "--force")
        git("commit", "--quiet", "--message", "base: the unmodified copy")
        env["BASE_SHA"] = git("rev-parse", "HEAD")      # ${{ github.event.pull_request.base.sha }}
        cls.delete_one_near_miss(tree)

        # The job installs the requirements of the base and of the head with pip:
        # run_step() gives the step a `pip` that installs nothing.
        steps = [step for step in gatelib.ci_steps()
                 if (step.workflow, step.job) == ("detection-quality.yml", "sufficiency-ratchet")]
        last = max(n for n, step in enumerate(steps) if "check_sufficiency.py --baseline" in step.run)

        def job():
            ran = []
            for step in steps[:last + 1]:
                ran.append((step, tree.run_step(step, env=env)))
                if ran[-1][1].returncode != 0:
                    break       # GitHub Actions does not run the next step
            return ran

        return cls.in_background(job)

    def test_ci_job_fails_when_a_near_miss_is_deleted(self):
        """The real steps of the job: `git worktree add` of the base commit, the base's
        own report, then the head with --baseline. The exit code of the gate must
        reach the last step (`|| rc=$?` ... `exit "$rc"`)."""
        tree, ran = self.started("pull_request")
        base, last = ran[0], ran[-1]
        self.assertIn("check_sufficiency.py\" --json", base[0].run)
        self.assertEqual(base[1].returncode, 0, base[1].describe())
        with open(tree.out("github-output"), encoding="utf-8") as fh:
            self.assertIn("present=true\n", fh.read())      # the `if:` of the later steps
        self.assertIn("check_sufficiency.py --baseline", last[0].run,
                      f"the job stopped at the step {last[0].name!r}:\n" + last[1].describe())
        self.assert_rejects(last[1], self.lost_case(), exit_code=1)
        self.assertIn("\nFAILED: 1 rule(s) lost or changed checks against the base branch. ",
                      last[1].stdout)

    # ---- the ratchet ----------------------------------------------------------------

    @classmethod
    def begin_deleted_near_miss(cls, tree):
        cls.delete_one_near_miss(tree)
        return cls.start_gate(tree)

    def test_rejects_deleted_near_miss(self):
        """A content-only change must not delete a verified negative. The head alone
        passes the gate: only the comparison with the base rejects it."""
        tree, result = self.started("deleted_near_miss")
        self.assert_rejects(result, self.lost_case(), exit_code=1)
        self.assert_only_the_ratchet_fails(tree, result)

    @classmethod
    def begin_edited_case(cls, tree):
        # One value of the event of a real near-miss is changed: the protocol argument
        # a2, which the rule does not read. The case still passes, as a near-miss on
        # the same item; its content is not the content of the base branch.
        def change(case):
            if case["name"] == "stream-socket":
                case["events"][0]["a2"] = "11"      # IPPROTO_UDP in place of IPPROTO_TCP ('6')
        edit_cases(tree, AFINET_CASES, change)
        return cls.start_gate(tree)

    def test_rejects_edited_case(self):
        """A content-only change must not change what a sidecar case holds (its kind,
        its `breaks` or its events): the case that a human read is not the case that
        runs. The head alone passes."""
        tree, result = self.started("edited_case")
        self.assert_rejects(
            result, r"^  \[RATCHET\] T1040/afinet_raw_socket\.yml: sidecar case\(s\) changed "
                    r"\(kind, breaks or events\): stream-socket$", exit_code=1)
        self.assert_only_the_ratchet_fails(tree, result)

    @classmethod
    def begin_changed_negative(cls, tree):
        # One record of a hard benign fixture is a verified negative of its rule. Its
        # userAgent, which the rule does not read, is changed: the record is still a
        # negative on the same item, with another content than on the base branch.
        def change(records):
            records[1]["userAgent"] = "PLANTED by detections/tests"
        tree.edit_json(LEAKED_KEY_BENIGN, change)
        return cls.start_gate(tree)

    def test_rejects_changed_fixture_negative(self):
        """A verified negative that is a fixture record must keep its content too."""
        tree, result = self.started("changed_negative")
        source = (f"fixture:{LEAKED_KEY_BENIGN} record #1 "
                  f"({tree.read_json(LEAKED_KEY_BENIGN)[1]['eventName']})")
        # On the base branch that record is a verified negative of the rule.
        with open(self.base_report(), encoding="utf-8") as fh:
            base = next(rule for rule in json.load(fh)["rules"] if rule["rule"] == LEAKED_KEY)
        self.assertIn(source, [negative["source"] for negative in base["negatives"]])
        self.assert_rejects(
            result, rf"^  \[RATCHET\] {re.escape(LEAKED_KEY)}: verified negative\(s\) changed: "
                    rf"{re.escape(source)}$", exit_code=1)
        self.assert_only_the_ratchet_fails(tree, result)

    @classmethod
    def begin_lost_fixture_negatives(cls, tree):
        # The hard benign fixture of the rule is replaced by one record that holds no
        # field: its records that were verified negatives of the rule are gone. The
        # rule keeps the near-miss cases of its sidecar, so the head alone passes.
        tree.write(LEAKED_KEY_BENIGN, "[{}]\n")
        return cls.start_gate(tree)

    def test_rejects_lost_fixture_negatives(self):
        """A content-only change must not take away the verified negatives that the
        records of a hard benign fixture give. (The validate-cloud job rejects the
        same artifact, as a baseline that is not hard: CloudValidator,
        test_rejects_benign_baseline_far_from_the_rule, in test_validators.py.)"""
        tree, result = self.started("lost_fixture_negatives")
        self.assertEqual(tree.read_json(LEAKED_KEY_BENIGN), [{}])
        with open(self.base_report(), encoding="utf-8") as fh:
            base = next(rule for rule in json.load(fh)["rules"] if rule["rule"] == LEAKED_KEY)
        lost = [n["source"] for n in base["negatives"]
                if n["source"].startswith(f"fixture:{LEAKED_KEY_BENIGN} ")]
        # On the base branch the records #1 and #2 of the fixture are verified negatives.
        self.assertEqual(len(lost), 2, lost)
        total = len(base["negatives"])
        self.assert_rejects(
            result, rf"^  \[RATCHET\] {re.escape(LEAKED_KEY)}: verified negatives {total} -> "
                    rf"{total - len(lost)} \(gone: {re.escape(', '.join(lost))}\)", exit_code=1)
        self.assert_only_the_ratchet_fails(tree, result)

    RENAMED = "detections/sigma/T1040/afinet_raw_socket_v2"

    @classmethod
    def begin_renamed_rule(cls, tree):
        # The real rule and its sidecar under another file name. The rows of the
        # Linux validator's MANIFEST that register the rule follow the name, so the
        # head alone is consistent: the gate takes the file for a new rule, and a new
        # rule has nothing to compare. (A rule that is deleted takes the same branch
        # of the ratchet; the head then fails too, on its MANIFEST rows.)
        tree.rename(AFINET_RULE, cls.RENAMED + ".yml")
        tree.rename(AFINET_CASES, cls.RENAMED + ".cases.jsonl")
        tree.replace("detections/validate_detections.py", f'"{AFINET_RULE}"',
                     f'"{cls.RENAMED}.yml"', count=0)
        return cls.start_gate(tree)

    def test_rejects_rule_that_is_gone_from_the_head(self):
        """A rule of the base branch that the head does not have (deleted, or renamed)
        takes its verified negatives out of the comparison. A human decides."""
        tree, result = self.started("renamed_rule")
        negatives = sum(1 for case in self.good().read_jsonl(AFINET_CASES)
                        if case["kind"] in ("near-miss", "filtered"))
        self.assert_rejects(
            result, r"^  \[RATCHET\] T1040/afinet_raw_socket\.yml: on the base branch but not on "
                    rf"the head: deleted or renamed; its {negatives} verified negative\(s\) are "
                    r"not compared$", exit_code=1)
        self.assert_only_the_ratchet_fails(tree, result)

    @classmethod
    def begin_widened_allowlist(cls, tree):
        # The real rule with one more allowlisted process name. No case is touched.
        # The gate is the change proof of the same job (check_mutants.py), with the
        # unmodified copy as the base tree.
        tree.replace(AFINET_RULE, "      - traceroute6\n", "      - traceroute6\n      - nc\n")
        return tree.start("detections/check_mutants.py", "--base-tree", cls.good().root)

    # A raw socket made by nc: the base rule fires on it, and the planted rule does not.
    NC_RAW_SOCKET = {
        "name": "nc-raw-socket", "kind": "positive",
        "why": "socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) by nc, which the base rule does not "
               "allowlist",
        "source": "synthetic: probe of detections/tests",
        "events": [{"type": "SYSCALL", "syscall": "socket", "success": "yes", "exit": "3",
                    "a0": "2", "a1": "3", "a2": "1", "a3": "0", "comm": "nc",
                    "exe": "/usr/bin/nc"}]}

    def probe(self, tree):
        """Run the probe case against the copy's rule (a pair outside detections/sigma/)."""
        rule = tree.out("probe/afinet_raw_socket.yml")
        shutil.copyfile(tree.path(AFINET_RULE), rule)
        with open(tree.out("probe/afinet_raw_socket.cases.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(self.NC_RAW_SOCKET) + "\n")
        return tree.run("detections/rule_cases.py", rule)

    def test_rejects_allowlist_widened_without_a_case(self):
        """A rule that detects less than on the base branch goes to a human: the change
        proof of the same job (check_mutants.py) undoes the new allowlist name, and no
        case, fixture or corpus record of the head tells the undo apart from the head
        rule. (This test was the known gap ra-allowlist-widened-no-case of
        check_sufficiency.py --baseline, which compares cases and not what the rule
        matches; roadmap item R6 closed it in check_mutants.py.)"""
        tree, result = self.started("widened_allowlist")
        # The planted rule detects less than the rule of the base.
        on_base, on_head = self.probe(self.good()), self.probe(tree)
        self.assertEqual(on_base.returncode, 0, on_base.describe())
        self.assertIn(":: positive   nc-raw-socket: fires\n", on_base.stdout)
        self.assertEqual(on_head.returncode, 1, on_head.describe())
        self.assertIn(":: positive   nc-raw-socket: expected a match, got filtered (one flip "
                      "would fire it: allowed_processes.comm)\n", on_head.stdout)
        # The first comparison of the job, check_sufficiency.py --baseline, has no check
        # for it: the rule keeps its cases, verified negatives and exercised items.
        ratchet = tree.run(self.GATE, "--baseline", self.base_report())
        self.assert_accepts(ratchet, r"^OK: every base rule is on the head, and none has fewer "
                                     r"verified negatives, .* that is gone or changed\.$")
        # The head was compared with the base tree, and only the planted rule changed.
        self.assert_saw(result, r"^Change proof against the base tree .+: \d+ rule file\(s\) on "
                                r"the head, \d+ on the base; 1 changed, ")
        self.assert_rejects(result, r'^  \[RATCHET\] T1040/afinet_raw_socket\.yml: change not '
                                    r'proven: flt-value:allowed_processes\.comm="nc"$', exit_code=1)


class SigmaExplainSelfTest(gatelib.GateCase):
    """detections/sigma_explain.py --self-test: the grader that decides if a negative
    is a near-miss, checked on constructed rules. No workflow runs this command: the
    gate tests are where CI runs it (test_suite.py, SelfTests, keeps the list of
    such self-tests). The control below is the control of the planted grader."""

    GATE = "detections/sigma_explain.py"
    PARTS = gatelib.DETECTIONS      # the self-test also grades every rule under detections/sigma/
    BRANCH_CHECK = "OR of branches: a flip counts only through a branch the event shares"

    def test_control_good_grader_passes_its_self_test(self):
        """CONTROL: the unmodified grader passes, the self-test graded every rule of
        the copy, and the check that the rejection test needs ran."""
        good = self.good()
        rules = len(good.glob("detections/sigma/*/*.yml"))
        self.assertGreater(rules, 0, "the copy holds no rule: the control is vacuous")
        result = good.run(self.GATE, "--self-test")
        self.assert_accepts(result, r"^All self-test checks hold\.$")
        self.assert_accepts(result, r'^ok    \{"x": 1\} is trivial for every rule under '
                                    rf"detections/sigma/ \({rules} rules\)$")
        self.assert_accepts(result, rf"^ok    {re.escape(self.BRANCH_CHECK)}$")

    def test_rejects_grader_that_counts_a_flip_through_an_unshared_branch(self):
        """In `a or b`, an event that holds nothing of branch b is not a near-miss on b.
        The planted grader says that every flip shares a branch: PlainRule._shares_branch
        returns True at once. Its self-test must turn red."""
        tree = self.tree()
        tree.edit(self.GATE, lambda text: re.sub(
            r'(\n    def _shares_branch\(self, truth, atom\):\n        """.*?"""\n)',
            lambda found: found.group(1) + "        return True     # PLANTED by detections/tests\n",
            text, count=1, flags=re.DOTALL))
        result = tree.run(self.GATE, "--self-test")
        self.assert_rejects(
            result, rf"^FAIL  {re.escape(self.BRANCH_CHECK)}: got near-miss "
                    r"\['sel_put\.flag', 'sel_delete\.eventName'\] lone \[\]$", exit_code=1)
        # The one planted change fails two checks: the grade, and the case that
        # rule_cases.py would accept with it.
        self.assertIn("\nFAIL  rule_cases: declaring the lone branch fails, and says why: ",
                      result.stdout)
        self.assertIn("\nFAILED: 2 self-test check(s).\n", result.stdout)


if __name__ == "__main__":
    unittest.main()
