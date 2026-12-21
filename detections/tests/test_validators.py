"""
Gate tests, group `validators`: the validators that prove a detection on telemetry
(validate-*.yml) and the lints (lint-trr.yml, validate-detections.yml,
detection-quality.yml job schedule-freshness).

    CloudValidator         detections/validate_cloud_detections.py (and --dry-run):
                           the fixtures of a rule must exist, and its benign
                           baseline must hold a record and be hard (a near-miss or
                           a filtered record that differs from the attack in a
                           discriminating field)
    LinuxValidatorDryRun   detections/validate_detections.py --dry-run (needs gcc)
    LinuxValidatorOffline  detections/validate_detections.py, real mode, with the
                           host replaced by canned events (no root, no auditd)
    K8sValidator           detections/validate_k8s_detections.py: --dry-run, and
                           the negative-control step (--expect-miss), which must
                           get each pre-emulation log and read a record; a log
                           line that is not a record, a log that is a directory
                           and a ledger window whose start is after its end fail
                           each run
    StaticPodValidator     detections/validate_staticpod_detections.py: the same
    ApiserverValidator     detections/validate_apiserver_detections.py: the same
    LogReaderText          the log reader of the three Kubernetes validators is one
                           text (it reads the files; it runs no gate)
    FileEventConverter     detections/k8s/auditd_file_events.py: the summary line of
                           the converter of the file sensor (stderr), and the file
                           log (stdout)
    TrrLint                .github/scripts/trr_lint.py, and its step in lint-trr.yml
    MarkdownLinks          .github/scripts/check_md_links.py
    SigmaRegexLint         .github/scripts/check_sigma_regex.py
    ScheduleFreshness      .github/scripts/check_schedule_freshness.py, on recorded
                           API answers only (never the live API)

Planted artifacts: detections/tests/known_bad/validators/. A small change to a real
file of the copy is made in the test, with a comment that says what is bad.
How the harness works: gatelib.py and README.md in this directory.

    python3 -B -m unittest discover -s detections/tests -p 'test_validators.py' -v
"""

import importlib.util
import ipaddress
import json
import os
import re
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gatelib  # noqa: E402  (the line above makes it importable with `-t .` too)

# A @gatelib.known_gap test states the wanted behaviour in its LAST assertion, one
# assert_rejects(). Every assertion before it is a plain one (assertEqual, assert_saw):
# it proves that the planted artifact is bad, or that the gate read it, and when it
# fails the test fails, whatever the gate does.


def in_source(tree, script, pattern):
    """Every match of `pattern` (re.MULTILINE) in a script of the copy, as a list.

    For the size of a validator's MANIFEST: a control takes its count from the
    tree, not from the output of the gate that it checks."""
    found = re.findall(pattern, tree.read(script), re.MULTILINE)
    if not found:
        raise AssertionError(f"{script} of the copy holds no match of /{pattern}/: the "
                             "count for the control cannot be taken from the tree")
    return found


def without_the_manifest_entry(test, tree, gate):
    """Remove the MANIFEST entry of afxdp_socket.yml from the Linux validator of a
    copy. Its CONTROLS row stays: a row for a rule that no atomic proves."""
    def change(text):
        # BAD: MANIFEST holds no atomic for afxdp_socket.yml; CONTROLS has its row.
        text, found = re.subn(
            r'    \("detections/sigma/T1040/afxdp_socket\.yml",\n'
            r'     "atomics/T1040/src/afxdp_socket_behavioral\.c", \[\],\n'
            r'     \[socket_family\(AF_XDP, socket\.SOCK_RAW, 0, "AF_XDP"\)\]\),\n', "", text)
        test.assertEqual(found, 1, "the MANIFEST entry of afxdp_socket.yml was not found")
        test.assertIn('"detections/controls/afxdp_netlink_socket.c"', text)
        return text

    tree.edit(gate, change)


def write_log(tree, name, sidecar=None, *cases):
    """Write a sensor log for a workflow step that reads /tmp/<name>.

    Tree.run_step() gives the step the sandbox's tmp directory as /tmp/
    (Tree.tmp_path()). The log holds the events of the named cases of a rule
    sidecar of the copy, one JSON object per line, as the capture steps write them.
    Without a sidecar the log is an empty file. Returns the number of records."""
    events = []
    if sidecar:
        by_name = {case["name"]: case for case in tree.read_jsonl(sidecar)}
        for case in cases:
            if case not in by_name:
                raise AssertionError(f"{sidecar} holds no case {case!r}: choose another "
                                     "case for the log of this test")
            events += by_name[case]["events"]
        if not events:
            raise AssertionError(f"write_log({name}): name at least one case")
    with open(tree.tmp_path(name), "w", encoding="utf-8") as fh:
        fh.write("".join(json.dumps(event) + "\n" for event in events))
    return len(events)


def write_text_log(tree, name, text):
    """Write `text` as the sensor log /tmp/<name> of a workflow step (see write_log):
    for a log whose lines are not the events of a sidecar case."""
    with open(tree.tmp_path(name), "w", encoding="utf-8") as fh:
        fh.write(text)


def without_option(test, step, option):
    """A workflow step whose command does not hold `option`, an option with its value
    (`--cri-log /tmp/pre-emulation-cri.jsonl`). CI gives a validator every log, so no
    workflow runs this command: it is a variant of the step of CI, with the same
    shell and the same pipe into `tee`."""
    run, found = re.subn(re.escape(option) + r"[ \t]*(?:\\\n[ \t]*)?", "", step.run)
    test.assertEqual(found, 1, f"the step {step.name!r} does not hold `{option}` one time")
    test.assertNotIn(option.split()[0], run)
    test.assertIn("--expect-miss", run)
    return step._replace(run=run)


def with_empty_value(test, step, option):
    """A workflow step whose command gives the option of `option` (an option with its
    value, as for without_option()) an empty value: `--audit-log ''`. No workflow
    runs this command: it is a variant of the step of CI, with the same shell and
    the same pipe into `tee`."""
    name = option.split()[0]
    test.assertEqual(step.run.count(option), 1,
                     f"the step {step.name!r} does not hold `{option}` one time")
    test.assertIn("--expect-miss", step.run)
    return step._replace(run=step.run.replace(option, f"{name} ''"))


def with_options(test, step, options):
    """A negative-control step whose command also holds `options`, after
    `--expect-miss` (`--report`, `--json /tmp/report.json`). No workflow runs this
    command: it is a variant of the step of CI, with the same shell, the same logs
    and the same pipe into `tee`."""
    test.assertEqual(step.run.count("--expect-miss "), 1,
                     f"the step {step.name!r} does not hold `--expect-miss` one time")
    for option in options.split():
        if option.startswith("--"):
            test.assertNotIn(option, step.run)
    return step._replace(run=step.run.replace("--expect-miss ", f"--expect-miss {options} "))


def with_report(test, step):
    """A negative-control step whose command holds `--report` (see with_options()).
    When a command of the step of CI holds the option already, the result is that step
    (a comment that holds the word does not count: with_options() then fails). The tests
    that use this say that `--report` does not waive the negative control. They do
    not say whether the step of CI can hold the option."""
    if any(re.search(r"(?<![\w-])--report(?![\w-])", line)
           for line in gatelib._command_lines(step.run)):
        return step
    return with_options(test, step, "--report")


# The default audit log of a strict run of a Kubernetes validator that names none.
# It is a path of the machine, not of the sandbox of a test.
DEFAULT_AUDIT_LOG = "/tmp/kube-apiserver-audit.log"


def strict_runs_without_a_log(test, skip):
    """CONTROL of a strict run (no --expect-miss) of a Kubernetes validator that finds
    no log: it prints its SKIP line and exits 0. That is for a local run without a
    cluster, and it is the same as before the negative control got its checks.

    Three runs of test.GATE. The first names an audit log that does not exist. The
    second gives --audit-log an empty value. That is a log that does not exist too,
    and not a run without the option: its line `Audit log not found:` names no
    path, and the run does not read the default log. The third names no log, so
    it reads the default log of a strict run, which is a path of the machine. The
    test asks what the validator asks (os.path.exists): a path that does not
    exist, or a symbolic link to nothing, is a log that the run does not find. A
    machine that ran the lab can hold that log; then the third run must load it,
    and its verdict is not asserted. When the path is a directory, the third run
    must name it in an ERROR line and exit 1: a directory is not a log that the run
    did not find. (strict_run_on_a_directory() makes the same run on a directory of
    the sandbox, so each machine runs that check.) `skip` is the SKIP line of the
    validator, as a regular expression."""
    good = test.good()
    missing = good.tmp_path("no-such-audit.log")
    test.assertFalse(os.path.lexists(missing))
    named, empty, default = (good.start(test.GATE, "--audit-log", missing),
                             good.start(test.GATE, "--audit-log", ""), good.start(test.GATE))
    for result, log in ((named.result(), missing), (empty.result(), ""),
                        (default.result(), DEFAULT_AUDIT_LOG)):
        if log == DEFAULT_AUDIT_LOG and os.path.exists(log):
            if os.path.isfile(log):
                test.assert_saw(result,
                                rf"^Loaded \d+ audit event\(s\) from {re.escape(log)}$")
            elif os.path.isdir(log):
                test.assert_rejects(result, rf"^ERROR: the audit log {re.escape(log)} is a "
                                            r"directory, not a file\.$", exit_code=1)
            continue
        test.assert_accepts(result, skip)
        test.assert_saw(result, rf"^Audit log not found: {re.escape(log)}$")
        test.assertNotRegex(result.stdout, r"(?m)^Loaded |CONTROL FAILED|^ERROR")


def case_events(tree, sidecar, name):
    """The events of the case `name` of a rule sidecar of the copy."""
    for case in tree.read_jsonl(sidecar):
        if case["name"] == name:
            return case["events"]
    raise AssertionError(f"{sidecar} holds no case {name!r}: choose another case for the "
                         "log of this test")


def strict_run_on_a_directory(test):
    """A strict run of a Kubernetes validator whose audit log is a directory of the
    sandbox. The path exists, so it is not a log that the run did not find (that is
    a SKIP); and it is no file to read. The validator names it, exits 1 and judges
    no rule."""
    good = test.good()
    log = good.tmp_path("audit-log-directory")
    os.makedirs(log, exist_ok=True)
    result = good.run(test.GATE, "--audit-log", log)
    test.assertNotRegex(result.stdout, r"(?m)^(Loaded |PASS  |MISS  |SKIP)|not found")
    test.assert_rejects(result, rf"^ERROR: the audit log {re.escape(log)} is a directory, not "
                                r"a file\.$", exit_code=1)


# What a line of `[]` and a line of `{}` are in each log of a Kubernetes validator: the
# problem that the ERROR line of the line names (R2d), as a regular expression.
NOT_A_RECORD = {
    "[]": {source: r"JSON that is not an object \(a list\)" for source in ("audit", "cri", "file")},
    "{}": {"audit": r'a JSON object that is not an audit event \(an audit event has "kind": '
                    r'"Event" and an apiVersion of the group audit\.k8s\.io\)',
           "cri": r'a JSON object that is not a pod sandbox \(a sandbox has an "id" and a '
                  r'"metadata" object with a "name"\)',
           "file": r'a JSON object that is not a file event \(a file event has a '
                   r'"TargetFilename" and an "Image"\)'}}
# The start of the problem of a record that one event table cannot hold (two keys of
# the record that differ only in the letter case of their ASCII letters, ...).
ONE_EVENT_TABLE = {source: f"{a} that one event table cannot hold: " for source, a in (
    ("audit", "an audit event"), ("cri", "a pod sandbox"), ("file", "a file event"))}
# The FAILED line of a run whose logs hold lines that are not records ({}: their number).
LINES_NOT_RECORDS = (r"^FAILED: {} line\(s\) of the logs are not records of their log \(see "
                     r"the ERROR lines above\)\. No rule is judged on a log that holds such a "
                     r"line\.$")


def rejects_a_line_that_is_not_a_record_in_each_log(test):
    """Seven runs of the static pod or the API server validator, each in a private copy
    (the step reads fixed names in /tmp/), started together. Six runs of the
    negative-control step: the healthy logs of test.write_logs(), and one more line
    after the records of one log (audit, CRI or file): `[]`, or `{}`. The seventh is a
    strict run with --report (the run on the logs of the emulation) on the same logs
    and a `[]` line after the records of the file log: --report makes a rule miss
    non-fatal, not a log that the validator cannot read. In each run the validator
    names that log and that line in its one ERROR line, counts the records of each
    log (the bad line is not one), and judges no rule."""
    logs = (("audit", test.AUDIT, "audit log", "audit event(s)"),
            ("cri", test.CRI, "CRI log", "pod sandbox(es)"),
            ("file", test.FILE, "file log", "file event(s)"))
    runs = []
    for source, name, log, _ in logs:
        for line in ("[]", "{}"):
            tree = test.tree()
            counts = dict(zip(("audit", "cri", "file"), test.write_logs(tree)))
            with open(tree.tmp_path(name), "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            runs.append(("--expect-miss", source, name, log, line, counts,
                         tree.start_step(test.negative_control_step())))
    tree = test.tree()
    counts = dict(zip(("audit", "cri", "file"), test.write_logs(tree)))
    with open(tree.tmp_path(test.FILE), "a", encoding="utf-8") as fh:
        fh.write("[]\n")
    runs.append(("strict, --report", "file", test.FILE, "file log", "[]", counts,
                 tree.start(test.GATE, "--audit-log", tree.tmp_path(test.AUDIT),
                            "--cri-log", tree.tmp_path(test.CRI),
                            "--file-log", tree.tmp_path(test.FILE), "--report")))
    for run, source, name, log, line, counts, pending in runs:
        with test.subTest(run=run, log=log, line=line):
            result = pending.result()
            for other, _, _, what in logs:
                test.assert_saw(result, rf"^Loaded {counts[other]} {re.escape(what)} from ")
            test.assertEqual(len(re.findall(r"^ERROR: ", result.stdout, re.MULTILINE)), 1,
                             result.describe())
            test.assertNotRegex(result.stdout,
                                r"(?m)^(PASS|MISS)  \[|CONTROL FAILED|not gated \(--report\)")
            test.assert_saw(result, LINES_NOT_RECORDS.format(1))
            test.assert_rejects(result, rf"^ERROR: the {log} \S+/{re.escape(name)}, line "
                                        rf"{counts[source] + 1}: {NOT_A_RECORD[line][source]}$",
                                exit_code=1)


# CRI snapshots that hold no sandbox of the R2d reader, and the end of the ERROR line
# of each, after `line N` (a regular expression). A sandbox needs an id and a metadata
# object with a name: the last two items have one of the two only.
BAD_SNAPSHOTS = {
    json.dumps({"items": [{}]}): ", item 1 of the snapshot: " + NOT_A_RECORD["{}"]["cri"],
    json.dumps({"items": None}): r': a snapshot whose "items" is not a list \(null\)',
    json.dumps({"items": {}}): r': a snapshot whose "items" is not a list \(an object\)',
    json.dumps({"items": [{"id": "x", "metadata": {}}]}):
        ", item 1 of the snapshot: " + NOT_A_RECORD["{}"]["cri"],
    json.dumps({"items": [{"metadata": {"name": "x"}}]}):
        ", item 1 of the snapshot: " + NOT_A_RECORD["{}"]["cri"]}
# Lines of the file log that have one of the two fields of a file event only (a
# TargetFilename and an Image), and the end of the ERROR line of each, after `line N`.
BAD_FILE_EVENTS = {
    json.dumps({"TargetFilename": "/etc/kubernetes/manifests/etcd.yaml"}):
        ": " + NOT_A_RECORD["{}"]["file"],
    json.dumps({"Image": "/usr/bin/kubeadm"}): ": " + NOT_A_RECORD["{}"]["file"]}


def rejects_lines_that_are_not_records(test, source, lines):
    """Runs of the negative-control step of the static pod or the API server validator,
    one for each of `lines` (keys of BAD_SNAPSHOTS for the source "cri", of
    BAD_FILE_EVENTS for "file"), each in a private copy, started together: the healthy
    logs of test.write_logs(), and one more line of the log of `source`. In each run the
    validator names the line (and the item) in its one ERROR line, counts the records
    of the healthy lines, and judges no rule."""
    name, log, what, ends = {
        "cri": (test.CRI, "CRI log", r"pod sandbox\(es\)", BAD_SNAPSHOTS),
        "file": (test.FILE, "file log", r"file event\(s\)", BAD_FILE_EVENTS)}[source]
    runs = []
    for line in lines:
        tree = test.tree()
        count = dict(zip(("audit", "cri", "file"), test.write_logs(tree)))[source]
        with open(tree.tmp_path(name), "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        runs.append((line, count, tree.start_step(test.negative_control_step())))
    for line, count, pending in runs:
        with test.subTest(line=line):
            result = pending.result()
            test.assert_saw(result, rf"^Loaded {count} {what} from ")
            test.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
            test.assertEqual(len(re.findall(r"^ERROR: ", result.stdout, re.MULTILINE)), 1,
                             result.describe())
            test.assert_saw(result, LINES_NOT_RECORDS.format(1))
            test.assert_rejects(result, rf"^ERROR: the {log} \S+/{re.escape(name)}, "
                                        rf"line {count + 1}{ends[line]}$", exit_code=1)


# The text of the ledger problem of a row with the times LATE_START and EARLY_END below.
LEDGER_REVERSED = (r"the window of the procedure starts after it ends \(start "
                   r"'2026-11-13T20:08:08\.317584Z', end '2026-11-13T20:08:08\.186748Z'\), so "
                   r"no record can be in it: the clock that wrote the ledger is wrong$")
# A ledger row of 2026-11-13 (the run of commit 9ce292f): the `date` of the runner image
# dropped the leading zeros of the fraction, and the start of the row is after its end.
LATE_START, EARLY_END = "2026-11-13T20:08:08.317584Z", "2026-11-13T20:08:08.186748Z"


def ledger_rows(trr, procedures, reversed_window, instant):
    """The rows of an emulation ledger: one for each procedure, each with a window of
    2 s and exit 0, in order of time. The row of the procedure `reversed_window` has
    the start LATE_START and the end EARLY_END, so its start is after its end. The row
    of `instant` has a start equal to its end, which is a window."""
    rows = []
    for second, procedure in enumerate(procedures):
        start = f"2026-11-13T20:09:{2 * second:02d}.250000Z"
        end = f"2026-11-13T20:09:{2 * second + 2:02d}.250000Z"
        if procedure == reversed_window:
            start, end = LATE_START, EARLY_END
        elif procedure == instant:
            end = start
        rows.append({"trr": trr, "procedure": procedure, "start": start, "end": end,
                     "exit": 0, "expect": 0})
    return rows


def ledger_window_runs(test, step, rows):
    """Two runs of `step`, the step of CI that validates on the logs of the emulation
    with --ledger "${DETENG_LEDGER}", in good() (the test writes the logs of the step
    first): one with the ledger `rows`, and the control, with the same rows and the
    start and the end of each row in order. Returns (the path of the ledger `rows`,
    its result, the result of the control)."""
    good = test.good()
    runs = []
    for name, ledger in (("ledger-reversed.jsonl", rows),
                         ("ledger-in-order.jsonl",
                          [dict(row, start=min(row["start"], row["end"]),
                                end=max(row["start"], row["end"])) for row in rows])):
        write_text_log(good, name, "".join(json.dumps(row) + "\n" for row in ledger))
        runs.append((good.tmp_path(name),
                     good.start_step(step, env={"DETENG_LEDGER": good.tmp_path(name)})))
    return runs[0][0], runs[0][1].result(), runs[1][1].result()


def rejects_paths_that_the_run_cannot_use(test, *log):
    """Three runs of a Kubernetes validator, started together, each with one path that
    it cannot use: --ledger names a directory; --ledger names a ledger whose one row
    holds a byte that is not UTF-8 (in the name of its procedure: with the byte
    replaced, the row would be the row of no procedure, and the run would go on);
    and --json names a directory, in a dry run (which exits 0 without it). `log` is
    the option and the path of a log of the strict runs. Asserts the third run, and
    returns (the directory, the ledger, the character of the byte in its line (from
    1), the results of the first two runs): the caller asserts the line of each."""
    good = test.good()
    folder = good.tmp_path("path-that-is-a-directory")
    os.makedirs(folder, exist_ok=True)
    ledger = good.tmp_path("ledger-not-utf8.jsonl")
    row = (b'{"trr": "TRR9002", "procedure": "A\xe9", "start": "2026-11-13T20:09:00.250000Z", '
           b'"end": "2026-11-13T20:09:02.250000Z", "exit": 0, "expect": 0}')
    with open(ledger, "wb") as fh:
        fh.write(row + b"\n")
    runs = [good.start(test.GATE, *log, "--ledger", folder),
            good.start(test.GATE, *log, "--ledger", ledger),
            good.start(test.GATE, "--dry-run", "--json", folder)]
    results = [run.result() for run in runs]
    for result in results[:2]:
        test.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
    test.assert_saw(results[2], r"^Dry run OK: ")
    test.assert_rejects(results[2], rf"^ERROR: the --json report cannot be written to "
                                    rf"{re.escape(folder)} \(Is a directory\)\.$", exit_code=1)
    return folder, ledger, row.index(b"\xe9") + 1, results[:2]


class CloudValidator(gatelib.GateCase):
    """detections/validate_cloud_detections.py, as the validate-cloud job runs it:
    every rule of MANIFEST on its recorded attack fixture and its benign baseline.

    The planted defects are in the fixtures of TRR9012 (the leaked access key)."""

    GATE = "detections/validate_cloud_detections.py"
    PARTS = gatelib.DETECTIONS      # the gate reads nothing outside detections/
    ATTACK = "detections/cloud/fixtures/trr9012/attack.json"
    BENIGN = "detections/cloud/fixtures/trr9012/benign.json"
    MARKER = "trr9012-leaked-key-user"

    RULE = "detections/sigma/T1078.004/aws_leaked_access_key_recon.yml"
    ROW = r"\[TRR9012 AWS\] aws_leaked_access_key_recon\.yml: "    # of each verdict of RULE
    # The verdicts for a rule that the run cannot prove: a baseline without a record,
    # and a fixture that is missing ({}: `attack` or `benign`, two times).
    VACUOUS = (r"^FAIL  " + ROW + r"NEGATIVE CONTROL VACUOUS: the benign baseline "
               r"detections/cloud/fixtures/trr9012/benign\.json holds no record \(0 records\), "
               r"so the negative control cannot fail\b")
    MISSING = (r"^ERROR " + ROW + r"MANIFEST names the {} fixture "
               r"detections/cloud/fixtures/trr9012/{}\.json, and no such file exists: nothing "
               r"proves the rule ")
    NO_PROOF = r"^FAILED: 1 rule\(s\) of MANIFEST have no proof: "
    # The verdict for a baseline that holds records and is not hard, before its counts.
    NOT_HARD = (r"^FAIL  " + ROW + r"NEGATIVE CONTROL NOT HARD: the benign baseline "
                r"detections/cloud/fixtures/trr9012/benign\.json holds no near-miss or "
                r"filtered record of the rule that differs from the attack in a "
                r"discriminating field \(")
    NOT_GRADED = (r"^FAIL  " + ROW + r"NEGATIVE CONTROL NOT GRADED: the benign baseline "
                  r"detections/cloud/fixtures/trr9012/benign\.json could not be graded \(")
    # TRR9036: the Azure rule whose baseline the surface test plants.
    AZURE_ROW = r"\[TRR9036 Azure\] azure_privileged_role_assignment\.yml: "
    AZURE_ATTACK = "detections/cloud/fixtures/trr9036/attack.json"
    AZURE_BENIGN = "detections/cloud/fixtures/trr9036/benign.json"

    # The proof sidecar of RULE, which holds its evidence entry.
    PROOF = "detections/proof/T1078.004/aws_leaked_access_key_recon.proof.yml"

    def manifest_rules(self, tree):
        """The (folder, rule file) pairs of the gate's MANIFEST, read from its source:
        the proof sidecars of the copy that hold `evidence`."""
        rules = set()
        for rel in tree.glob("detections/proof/*/*.proof.yml"):
            if re.search(r"^evidence:$", tree.read(rel), re.MULTILINE):
                folder, name = rel.split("/")[-2:]
                rules.add((folder, name[:-len(".proof.yml")] + ".yml"))
        if not rules:
            raise AssertionError("no proof sidecar of the copy holds `evidence`: the count "
                                 "for the control cannot be taken from the tree")
        return rules

    @staticmethod
    def not_hard(row, fixture):
        """The NOT HARD verdict of the rule of `row` on the baseline `fixture`."""
        return (r"^FAIL  " + row + r"NEGATIVE CONTROL NOT HARD: the benign baseline "
                + re.escape(fixture) + r" holds no near-miss or filtered record of the rule "
                r"that differs from the attack in a discriminating field \(")

    def test_ci_runs_the_dry_run_and_the_validation(self):
        """The commands of these tests are the two commands of the validate-cloud job."""
        self.assertEqual(gatelib.ci_commands(self.GATE), [
            "python3 detections/validate_cloud_detections.py --dry-run | tee /tmp/clouddry.out",
            "python3 detections/validate_cloud_detections.py | tee /tmp/cloudval.out"])

    def rejected_as_unproven(self, tree, reason):
        """Two runs of a copy in which the validator cannot prove one rule of MANIFEST:
        the command of CI, and the same with --report. Each must name `reason`, count
        one rule without proof and exit 1: --report does not waive it. Returns the
        result of the command of CI."""
        plain, report = tree.start(self.GATE), tree.start(self.GATE, "--report")
        for result in (plain.result(), report.result()):
            self.assert_rejects(result, reason, exit_code=1)
            self.assert_saw(result, self.NO_PROOF)
            self.assertNotIn("not gated (--report)", result.stdout)
            self.assertNotRegex(result.stdout, r"(?m)^All \d+ external-cloud detection")
        return plain.result()

    def test_control_good_tree_is_accepted(self):
        """CONTROL: every MANIFEST rule fires on its attack fixture and on no benign
        record. A MANIFEST entry whose rule file is missing is PENDING: the run does
        not count it and does not fail on it. So the proof is the count of rules and
        the PASS line of the rule that the other tests break."""
        good = self.good()
        rules = self.manifest_rules(good)
        attack, benign = good.read_json(self.ATTACK), good.read_json(self.BENIGN)
        self.assertGreater(len(benign), 0, "the good baseline is empty: the control is vacuous")
        result = good.run(self.GATE)
        self.assert_accepts(
            result,
            rf"^All {len(rules)} external-cloud detection\(s\) fired on their recorded attack "
            r"fixtures, and every negative control held\.$")
        self.assert_saw(
            result,
            rf"^PASS  \[TRR9012 AWS\] aws_leaked_access_key_recon\.yml: {len(attack)}/"
            rf"{len(attack)} attack record\(s\) match; benign baseline clean "
            rf"\({len(benign)} record\(s\)\) ")
        self.assertNotIn("PENDING", result.stdout)

    def test_control_dry_run_compiles_every_rule(self):
        """CONTROL of the first step of the job: every MANIFEST rule compiles."""
        good = self.good()
        self.assert_accepts(
            good.run(self.GATE, "--dry-run"),
            rf"^Dry run OK: {len(self.manifest_rules(good))} cloud rule\(s\) compile with "
            r"pySigma\.$")

    def test_control_report_makes_a_miss_non_fatal(self):
        """CONTROL of --report, which rejected_as_unproven() also runs (no workflow
        runs it): with --report a miss is reported and the run exits 0. The miss is
        the one of test_rejects_rule_that_fires_on_a_benign_record."""
        tree = self.tree()
        attack = tree.read_json(self.ATTACK)
        tree.edit_json(self.BENIGN, lambda rows: rows + [attack[0]])
        result = tree.run(self.GATE, "--report")
        self.assert_accepts(result, r"^Reported 1 failure\(s\); not gated \(--report\)\.$")
        self.assert_saw(result, r"^FAIL  " + self.ROW + r"NEGATIVE CONTROL FAILED: rule fired "
                                r"on 1 benign record\(s\) ")

    def test_rejects_rule_that_fires_on_a_benign_record(self):
        """Definition of done 2 (stays quiet). The first attack record is appended to
        the benign baseline: the rule now fires on a record of its negative control."""
        tree = self.tree()
        attack = tree.read_json(self.ATTACK)
        tree.edit_json(self.BENIGN, lambda rows: rows + [attack[0]])
        result = tree.run(self.GATE)
        self.assert_rejects(
            result,
            r"^FAIL  \[TRR9012 AWS\] aws_leaked_access_key_recon\.yml: NEGATIVE CONTROL FAILED: "
            r"rule fired on 1 benign record\(s\) ",
            exit_code=1)
        self.assertIn("\nFAILED: 1 technique(s) did not satisfy attack-fires + control-holds.",
                      result.stdout)

    def test_rejects_attack_that_does_not_carry_the_emulation_marker(self):
        """Definition of done 1 (fires on its own emulation). The user name of the
        emulation is replaced in every attack record: the rule still fires, but on
        no record that the emulation marked, so nothing ties the hit to the attack."""
        tree = self.tree()
        tree.replace(self.ATTACK, self.MARKER, "ordinary-user", count=0)
        attack = tree.read_json(self.ATTACK)
        result = tree.run(self.GATE)
        self.assert_rejects(
            result,
            rf"^FAIL  \[TRR9012 AWS\] aws_leaked_access_key_recon\.yml: rule fired "
            rf"\({len(attack)}\) but no match carried the emulation marker ",
            exit_code=1)
        self.assertIn("\nFAILED: 1 technique(s) did not satisfy attack-fires + control-holds.",
                      result.stdout)
        self.assertIn(f"must contain '{self.MARKER}'", result.stdout)

    def test_ci_step_fails_when_the_gate_fails(self):
        """The validate step pipes the gate into `tee`. Run that step as GitHub
        Actions does: the gate's exit code must reach the step."""
        step = gatelib.ci_step("validate-cloud-detections.yml", "validate",
                               "validate_cloud_detections.py | tee /tmp/cloudval.out")
        tree = self.tree()
        attack = tree.read_json(self.ATTACK)
        tree.edit_json(self.BENIGN, lambda rows: rows + [attack[0]])
        self.assert_rejects(
            tree.run_step(step),
            r"aws_leaked_access_key_recon\.yml: NEGATIVE CONTROL FAILED: rule fired on 1 benign",
            exit_code=1)

    def test_rejects_empty_benign_baseline(self):
        """Definition of done 2 needs a hard baseline. A baseline that holds no record
        gives the negative control nothing to read, so the control cannot fail: the
        rule fails as vacuous, also with --report. (This was the known gap
        cloud-benign-empty.)"""
        tree = self.tree()
        tree.write(self.BENIGN, "[]\n")
        # The artifact is bad: the negative control of the rule has no record.
        self.assertEqual(tree.read_json(self.BENIGN), [])
        result = self.rejected_as_unproven(tree, self.VACUOUS)
        # The gate judged the rule: it prints this row for a PASS, a FAIL and an ERROR.
        self.assert_saw(result, r"^(?:PASS|FAIL|ERROR)\s+\[TRR9012 AWS\] aws_leaked_access_key_recon"
                                r"\.yml: ")
        self.assert_rejects(
            result,
            r"^(FAIL|ERROR)\s+\[TRR9012 AWS\] aws_leaked_access_key_recon\.yml: .*benign.*"
            r"(empty|no record|0 record|vacuous|proves nothing)",
            exit_code=1)

    def rejects_baseline_text(self, text):
        """A copy whose benign baseline of TRR9012 is `text`, a text in which the
        loader finds no record: the rule fails as vacuous, also with --report."""
        tree = self.tree()
        tree.write(self.BENIGN, text)
        self.assertEqual(tree.read(self.BENIGN), text)
        self.rejected_as_unproven(tree, self.VACUOUS)

    def test_rejects_benign_baseline_of_zero_bytes(self):
        """What a recording step that wrote nothing leaves: the file, with no byte."""
        self.rejects_baseline_text("")

    def test_rejects_benign_baseline_of_blank_lines(self):
        self.rejects_baseline_text("\n  \n\n")

    def test_rejects_benign_baseline_that_is_an_empty_envelope(self):
        """The loader takes the records from a log envelope too: an envelope with an
        empty list holds no record."""
        self.rejects_baseline_text('{"Records": []}\n')

    def test_ci_step_fails_on_an_empty_benign_baseline(self):
        """The same defect through the validate step of the job, which pipes the gate
        into `tee`: the exit code of the gate must reach the step."""
        step = gatelib.ci_step("validate-cloud-detections.yml", "validate",
                               "validate_cloud_detections.py | tee /tmp/cloudval.out")
        tree = self.tree()
        tree.write(self.BENIGN, "[]\n")
        result = tree.run_step(step)
        self.assert_rejects(result, self.VACUOUS, exit_code=1)
        self.assert_saw(result, self.NO_PROOF)

    def test_rejects_missing_benign_fixture(self):
        """A rule of MANIFEST that exists, and whose benign fixture does not, is an
        ERROR, also with --report: nothing proves the rule. PENDING is only for a
        MANIFEST entry whose rule file is not built yet. (This was the known gap
        cloud-fixture-missing-is-pending.)"""
        tree = self.tree()
        rules = self.manifest_rules(tree)
        self.assertIn(tuple(self.RULE.split("/")[-2:]), rules)
        tree.remove(self.BENIGN)
        # The artifact is bad: the rule and its attack fixture are in the tree, and the
        # baseline that MANIFEST names for its negative control is not.
        self.assertTrue(tree.exists(self.RULE) and tree.exists(self.ATTACK))
        self.assertFalse(tree.exists(self.BENIGN))
        self.assertIn(f'  benign: ../../cloud/fixtures/{self.BENIGN.split("fixtures/")[1]}\n',
                      tree.read(self.PROOF))
        result = self.rejected_as_unproven(tree, self.MISSING.format("benign", "benign"))
        # The gate reached the rule (it compiled it) and gave it no PASS: nothing in
        # this run proved the rule. It judged every other rule of MANIFEST.
        self.assert_saw(result, r"^OK \(compile\)  T1078\.004/aws_leaked_access_key_recon\.yml  "
                                r"\[TRR9012\]$")
        self.assertNotRegex(result.stdout, r"(?m)^PASS +\[TRR9012\b")
        self.assertNotIn("PENDING", result.stdout)
        self.assertEqual(len(re.findall(r"^PASS  \[", result.stdout, re.MULTILINE)),
                         len(rules) - 1)
        self.assert_rejects(
            result,
            r"^(FAIL|ERROR)\s+\[TRR9012[^\]]*\] aws_leaked_access_key_recon\.yml: .*"
            r"(fixture|benign\.json)",
            exit_code=1)

    # One planted fault of the evidence entry of RULE in its proof sidecar: (name, the
    # text to replace, the new text, the problem that the loader gives).
    EVIDENCE_FAULTS = (
        ("no provider", "  provider: AWS\n", "",
         r"want the keys trr, provider, note, attack, benign and marker; got "
         r"attack, benign, marker, note, trr"),
        ("a provider that is none of the three", "  provider: AWS\n", "  provider: Oracle\n",
         r"`provider` is 'Oracle', not one of AWS, Azure, GCP"),
        ("a report id of another form", "- trr: TRR9012\n", "- trr: TRR12\n",
         r"`trr` is 'TRR12', not TRR9NNN"),
        ("a key that the loader does not know", "  provider: AWS\n",
         "  provider: AWS\n  gate: none\n",
         r"want the keys trr, provider, note, attack, benign and marker; got .*\bgate\b.*"),
        ("a fixture outside the fixtures folder",
         "  benign: ../../cloud/fixtures/trr9012/benign.json\n",
         "  benign: ../../cloud/fixtures/../../sigma/T1078.004/x.json\n",
         r"`benign` is '[^']+': the path leaves detections/cloud/fixtures/"),
        ("a fixture path of another root",
         "  attack: ../../cloud/fixtures/trr9012/attack.json\n",
         "  attack: detections/cloud/fixtures/trr9012/attack.json\n",
         r"`attack` is '[^']+': want a path that starts with \.\./\.\./cloud/fixtures/"),
        ("a marker without fields", "    fields:\n    - userIdentity.userName\n"
                                    "    - userIdentity.arn\n", "    fields: []\n",
         r"`marker\.fields` is not a list of one field name or more"),
    )

    def test_rejects_evidence_entry_that_the_loader_cannot_read(self):
        """The MANIFEST is the `evidence` of the proof sidecars. An entry that is not
        complete is in no row of the run, so the run fails and names it: with
        --dry-run, without it, and with --report."""
        for name, old, new, problem in self.EVIDENCE_FAULTS:
            with self.subTest(name):
                tree = self.tree()
                tree.replace(self.PROOF, old, new)
                line = rf"^ERROR manifest {re.escape(self.PROOF)}: evidence entry 1: {problem}$"
                self.assert_rejects(tree.run(self.GATE, "--dry-run"), line, exit_code=1)
                result = tree.run(self.GATE)
                self.assert_rejects(result, line, exit_code=1)
                self.assert_saw(result, r"^FAILED: 1 evidence entr\(ies\) of a proof sidecar "
                                        r"cannot be read")
                self.assertNotRegex(result.stdout, r"(?m)^PASS +\[TRR9012\b")
                self.assert_rejects(tree.run(self.GATE, "--report"), line, exit_code=1)

    def test_rejects_proof_sidecar_that_is_not_yaml_and_evidence_that_is_no_list(self):
        tree = self.tree()
        tree.write(self.PROOF, "evidence: [\n")
        self.assert_rejects(tree.run(self.GATE),
                            rf"^ERROR manifest {re.escape(self.PROOF)}: cannot read it as YAML "
                            r"\(\w+\)$", exit_code=1)
        tree = self.tree()
        tree.write(self.PROOF, "evidence: {}\n")
        self.assert_rejects(tree.run(self.GATE),
                            rf"^ERROR manifest {re.escape(self.PROOF)}: `evidence` is not a list "
                            r"of one entry or more$", exit_code=1)

    def test_control_the_run_reads_the_evidence_of_the_sidecar(self):
        """CONTROL: the note of the entry is in the row of the rule, so the run read
        the sidecar: another note gives another row, and the run passes."""
        tree = self.tree()
        text = tree.read(self.PROOF)
        line = next(x for x in text.splitlines() if x.startswith("  note: "))
        tree.replace(self.PROOF, line + "\n", "  note: PLANTED by detections/tests\n")
        self.assert_accepts(tree.run(self.GATE),
                            r"^PASS  " + self.ROW + r".* -- PLANTED by detections/tests$")

    def test_rejects_missing_attack_fixture(self):
        """The same defect in the other fixture: the baseline is there, and the attack
        fixture that MANIFEST names is not."""
        tree = self.tree()
        tree.remove(self.ATTACK)
        self.assertTrue(tree.exists(self.RULE) and tree.exists(self.BENIGN))
        self.assertIn(f'  attack: ../../cloud/fixtures/{self.ATTACK.split("fixtures/")[1]}\n',
                      tree.read(self.PROOF))
        result = self.rejected_as_unproven(tree, self.MISSING.format("attack", "attack"))
        self.assertNotRegex(result.stdout, r"(?m)^PASS +\[TRR9012\b")
        self.assertNotIn("PENDING", result.stdout)

    def test_rejects_missing_fixture_directory(self):
        """The directory of the two fixtures is not in the tree: one ERROR row names
        both files."""
        tree = self.tree()
        tree.remove(os.path.dirname(self.ATTACK))
        self.assertEqual(os.path.dirname(self.ATTACK), os.path.dirname(self.BENIGN))
        result = self.rejected_as_unproven(
            tree,
            r"^ERROR " + self.ROW + r"MANIFEST names the attack fixture "
            r"detections/cloud/fixtures/trr9012/attack\.json and the benign fixture "
            r"detections/cloud/fixtures/trr9012/benign\.json, and no such file exists: ")
        self.assertEqual(len(re.findall(r"^ERROR \[", result.stdout, re.MULTILINE)), 1)

    def rejects_directory_in_the_place_of(self, kind):
        """A copy in which a directory has the name of one fixture of TRR9012 (`kind`:
        attack or benign). A fixture is a file: the rule is an ERROR, also with
        --report, and the run does not stop with a traceback when it opens the
        directory."""
        fixture, other = ((self.ATTACK, self.BENIGN) if kind == "attack"
                          else (self.BENIGN, self.ATTACK))
        tree = self.tree()
        tree.remove(fixture)
        os.mkdir(tree.path(fixture))
        # The artifact is bad in one way: the name of the fixture is a directory.
        self.assertTrue(os.path.isdir(tree.path(fixture)))
        self.assertTrue(tree.exists(self.RULE) and os.path.isfile(tree.path(other)))
        result = self.rejected_as_unproven(tree, self.MISSING.format(kind, kind))
        self.assertNotRegex(result.stdout, r"(?m)^PASS +\[TRR9012\b")
        self.assertEqual(len(re.findall(r"^ERROR \[", result.stdout, re.MULTILINE)), 1)

    def test_rejects_directory_in_the_place_of_the_benign_fixture(self):
        self.rejects_directory_in_the_place_of("benign")

    def test_rejects_directory_in_the_place_of_the_attack_fixture(self):
        self.rejects_directory_in_the_place_of("attack")

    def test_rejects_benign_baseline_far_from_the_rule(self):
        """Definition of done 2: a hard benign baseline differs from the attack only in
        the discriminating field. A baseline whose only record is far from the rule
        (`[{}]`: a record without a field) shares nothing with the attack, so it cannot
        show that the rule keys on that field: the rule fails as not hard, also with
        --report. (This was the known gap cloud-benign-far-from-the-rule. The
        sufficiency ratchet rejects the same artifact on a pull request:
        SufficiencyRatchet.test_rejects_lost_fixture_negatives, in test_sufficiency.py.)"""
        tree = self.tree()
        tree.write(self.BENIGN, "[{}]\n")
        # The artifact is bad: the one record of the baseline holds no field, so it
        # has no item of the rule and shares nothing with the attack.
        self.assertEqual(tree.read_json(self.BENIGN), [{}])
        result = self.rejected_as_unproven(tree, self.NOT_HARD + r"1 trivial\)")
        # The gate judged the rule: it prints this row for a PASS, a FAIL and an ERROR.
        self.assert_saw(result, r"^(?:PASS|FAIL|ERROR)\s+\[TRR9012 AWS\] aws_leaked_access_key_recon"
                                r"\.yml: ")
        self.assert_rejects(
            result,
            r"^(FAIL|ERROR)\s+\[TRR9012 AWS\] aws_leaked_access_key_recon\.yml: .*benign.*"
            r"(near-miss|filtered)",
            exit_code=1)

    def test_rejects_near_miss_that_breaks_only_a_surface_field(self):
        """A near-miss counts only through an item that is a filter, reads a field
        outside check_sufficiency.SURFACE_FIELDS, or belongs to a rule in CHOKEPOINT.
        The planted baseline of TRR9036 is one record: the attack's Start record with
        the operation roleAssignments/delete. It is a near-miss on operationName, a
        surface field, and it keeps the Owner role at subscription scope, so it does
        not show that the rule keys on the role or the scope."""
        tree = self.tree()
        attack = tree.read_json(self.AZURE_ATTACK)
        record = json.loads(json.dumps(attack[0]))
        record["operationName"] = "Microsoft.Authorization/roleAssignments/delete"
        tree.write(self.AZURE_BENIGN, json.dumps([record], indent=2) + "\n")
        # The artifact is bad: it differs from the attack record in operationName
        # alone, a surface field, and CHOKEPOINT does not list the rule.
        self.assertEqual([k for k in attack[0] if attack[0][k] != record[k]], ["operationName"])
        sufficiency = tree.read("detections/check_sufficiency.py")
        self.assertIn('"category", "operationName",', sufficiency)
        self.assertNotIn('"T1098.003/azure_privileged_role_assignment.yml"', sufficiency)
        result = self.rejected_as_unproven(
            tree, self.not_hard(self.AZURE_ROW, self.AZURE_BENIGN) + r"1 near-miss\)")
        self.assert_saw(result, r"^        benign record #0 is near-miss on "
                                r"`selection_write\.operationName`, which does not count: it "
                                r"reads operationName, a surface field ")

    # The Reader record of the TRR9036 baseline (#2): the attack's Start record with the
    # Reader role in the place of Owner, and the only near-miss of that baseline.
    READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7"

    def test_rejects_baseline_whose_only_near_miss_sigma_explain_misjudges(self):
        """sigma_explain grades a record on which it disagrees with the compiled rule as
        distant, so that record cannot count. When it was the only near-miss, the row
        is NOT HARD and says that the cause is the grader, not the baseline. The copy
        plants a defect in the grader only: in sigma_explain.PlainRule.verdict, the
        verdict that the items compose is the opposite of the compiled rule's for the
        Reader record of TRR9036. The baseline and the rule are those of the good tree."""
        tree = self.tree()
        benign = tree.read_json(self.AZURE_BENIGN)
        reader = benign[2]
        tree.replace("detections/sigma_explain.py",
                     "        composed = self.evaluate(truth)\n        flips = ",
                     "        composed = self.evaluate(truth)\n"
                     f"        if event.get('correlationId') == {reader['correlationId']!r}:\n"
                     "            composed = not fired  # the planted grader defect\n"
                     "        flips = ")
        # The planted defect reads one record: the Reader record, whose correlationId no
        # other record of the baseline has.
        self.assertIn(f"/roleDefinitions/{self.READER}", reader["properties"]["requestbody"])
        self.assertEqual([r.get("correlationId") for r in benign].count(reader["correlationId"]),
                         1)
        result = self.rejected_as_unproven(
            tree, self.not_hard(self.AZURE_ROW, self.AZURE_BENIGN)
            + r"3 distant; sigma_explain disagrees with the compiled rule on benign "
              r"record\(s\) #2, so they cannot count \(report it\)\)")
        self.assert_saw(result, r"^        benign baseline graded: 3 distant; atoms exercised "
                                r"\d+/\d+; !! sigma_explain disagrees with the compiled rule on "
                                r"benign record\(s\) \[2\] \(report it\)$")

    def test_rejects_benign_hit_on_the_only_hard_record_also_with_report(self):
        """--report makes a benign hit non-fatal. A hit on the only hard record of a
        baseline also leaves the baseline without a hard record, so the row is also NOT
        HARD, and --report does not waive that. The planted rule of TRR9036 also lists
        the Reader role, so it fires on the Reader record, the only near-miss of its
        baseline."""
        tree = self.tree()
        rule = "detections/sigma/T1098.003/azure_privileged_role_assignment.yml"
        tree.replace(rule, "'roledefinitions/(8e3af657-",
                     f"'roledefinitions/({self.READER}|8e3af657-")
        reader = tree.read_json(self.AZURE_BENIGN)[2]
        # The artifact is bad: the rule now keys on a role that is not privileged, and
        # the Reader record holds that role.
        self.assertIn(f"/roleDefinitions/{self.READER}", reader["properties"]["requestbody"])
        self.rejected_as_unproven(
            tree, self.not_hard(self.AZURE_ROW + r"NEGATIVE CONTROL FAILED: rule fired on 1 "
                                                 r"benign record\(s\); ", self.AZURE_BENIGN)
            + r"1 match, 2 distant\)")

    SNAPSHOT_ROW = r"\[TRR9019 AWS\] aws_snapshot_or_ami_made_public\.yml: "
    # The evidence entry of the rule, in its proof sidecar.
    SNAPSHOT_PROOF = "detections/proof/T1537/aws_snapshot_or_ami_made_public.proof.yml"
    SNAPSHOT_ENTRY = ("  attack: ../../cloud/fixtures/trr9019/attack.json\n"
                      "  benign: ../../cloud/fixtures/trr9019/benign.json\n")
    SNAPSHOT_BENIGN = "detections/cloud/fixtures/trr9019/benign_snapshot.json"
    # The flip of the planted snapshot share to one account, which does not count.
    SNAPSHOT_FLIP = (r"^        benign record #0 is near-miss on "
                     r"`selection_ec2_snapshot\.requestParameters\.createVolumePermission"
                     r"\.add\.items`, which does not count: the item fails on it and on every "
                     r"marked attack hit")

    @staticmethod
    def snapshot_share(image, snapshot, grantee):
        """The AMI share `image` of the TRR9019 attack, made a share of the snapshot
        `snapshot` with `grantee` (one item of createVolumePermission)."""
        record = json.loads(json.dumps(image))
        record["eventName"] = "ModifySnapshotAttribute"
        record["requestParameters"] = {
            "snapshotId": snapshot, "attributeType": "CREATE_VOLUME_PERMISSION",
            "createVolumePermission": {"add": {"items": [grantee]}}}
        return record

    def snapshot_tree(self, unmarked_public_share=False):
        """A copy in which the snapshot rule of TRR9019 reads a baseline of its own: one
        ModifySnapshotAttribute record that shares a snapshot with one account, a
        near-miss of the snapshot branch. The two other rules of TRR9019 keep their
        fixtures. With `unmarked_public_share`, the rule also reads an attack fixture
        of its own: the TRR9019 attack and a public share of a snapshot whose id does
        not carry the marker. Returns (the copy, the attack fixture of the rule, the
        AMI share of the attack)."""
        tree = self.tree()
        attack = tree.read_json("detections/cloud/fixtures/trr9019/attack.json")
        image = next(r for r in attack if r["eventName"] == "ModifyImageAttribute")
        tree.write(self.SNAPSHOT_BENIGN, json.dumps(
            [self.snapshot_share(image, "snap-trr9019example", {"userId": "123456789013"})],
            indent=2) + "\n")
        entry = self.SNAPSHOT_ENTRY.replace("trr9019/benign.json", "trr9019/benign_snapshot.json")
        if unmarked_public_share:
            attack = attack + [self.snapshot_share(image, "snap-0a1b2c3d4e5f60789",
                                                   {"group": "all"})]
            tree.write("detections/cloud/fixtures/trr9019/attack_snapshot.json",
                       json.dumps(attack, indent=2) + "\n")
            entry = entry.replace("trr9019/attack.json", "trr9019/attack_snapshot.json")
        tree.replace(self.SNAPSHOT_PROOF, self.SNAPSHOT_ENTRY, entry)
        return tree, attack, image

    def test_rejects_near_miss_of_a_branch_that_the_attack_does_not_use(self):
        """A flip counts only when some marked attack hit differs from the record on the
        field that the item reads: the item holds on the one and fails on the other.
        The rule of TRR9019 fires on a public AMI (ModifyImageAttribute) or a public
        snapshot (ModifySnapshotAttribute), and its attack fixture shares an AMI. The
        planted baseline is one ModifySnapshotAttribute record that shares a snapshot
        with one account: a near-miss of the snapshot branch, which no attack record
        uses, so it tests nothing that the attack depends on. The baseline is a file of
        its own, so the two other rules of TRR9019 keep their baseline."""
        tree, attack, image = self.snapshot_tree()
        # The artifact is bad: no attack record is a snapshot share, so the snapshot
        # branch is one that the attack does not use.
        self.assertNotIn("ModifySnapshotAttribute", [r["eventName"] for r in attack])
        self.assertEqual(image["requestParameters"]["launchPermission"]["add"]["items"],
                         [{"group": "all"}])
        result = self.rejected_as_unproven(
            tree, self.not_hard(self.SNAPSHOT_ROW, self.SNAPSHOT_BENIGN) + r"1 near-miss\)")
        self.assert_saw(result, self.SNAPSHOT_FLIP)

    def test_rejects_near_miss_of_a_branch_that_only_an_unmarked_attack_hit_uses(self):
        """Condition (a) compares the record with the MARKED attack hits only. An attack
        record that fires the rule and does not carry the marker is not shown to be the
        emulation's, so it cannot make a near-miss count. The copy gives the snapshot
        rule an attack fixture of its own: the TRR9019 attack and one public share of a
        snapshot whose id does not carry `trr9019`. The baseline is the snapshot share
        to one account of the test above: the unmarked hit differs from it on the item
        of the snapshot branch, and no marked hit does."""
        tree, attack, _ = self.snapshot_tree(unmarked_public_share=True)
        unmarked = len(attack) - 1
        # The artifact is bad: the one snapshot share of the attack fixture carries no
        # marker, so each marked hit of the rule is of another branch.
        self.assertEqual([i for i, r in enumerate(attack)
                          if r["eventName"] == "ModifySnapshotAttribute"], [unmarked])
        self.assertNotIn("trr9019", json.dumps(attack[unmarked]["requestParameters"]))
        result = self.rejected_as_unproven(
            tree, self.not_hard(self.SNAPSHOT_ROW, self.SNAPSHOT_BENIGN) + r"1 near-miss\)")
        self.assert_saw(result, self.SNAPSHOT_FLIP)
        # The rule fired on the unmarked record: the run judged the case of this test.
        _, _, row = self.json_row(tree, "T1537/aws_snapshot_or_ami_made_public.yml")
        self.assertIn(unmarked, row["attack_hits"])

    # The flip of a TRR9012 record that only a placeholder entry of the allowlist holds.
    PLACEHOLDER_FLIP = (r"^        benign record #0 is filtered on "
                        r"`filter_known_egress\.sourceIPAddress`, which does not count: the "
                        r"filter holds on it only through documentation addresses "
                        r"\(203\.0\.113\.0/24, 2001:db8::/32\)")

    def placeholder_tree(self, address=None):
        """A copy whose TRR9012 baseline is its record #1 alone (a GetCallerIdentity
        call that the allowlist filter holds), from `address` when one is given.
        Returns (the copy, the record)."""
        tree = self.tree()
        record = tree.read_json(self.BENIGN)[1]
        if address is not None:
            record["sourceIPAddress"] = address
        tree.write(self.BENIGN, json.dumps([record], indent=2) + "\n")
        return tree, record

    def test_rejects_record_that_only_a_placeholder_allowlist_entry_filters(self):
        """An allowlist entry in a documentation range (RFC 5737, RFC 3849) is a
        placeholder for the operator's own ranges, so a record that only such an entry
        filters proves nothing about a real environment. The planted baseline of
        TRR9012 is its record #1 alone: a GetCallerIdentity call from 203.0.113.10,
        which the allowlist filter holds only through its 203.0.113.0/24 entry."""
        tree, record = self.placeholder_tree()
        # The artifact is bad: the source is in the documentation range that the rule
        # lists as a placeholder, and in no other range of the filter.
        self.assertIn(ipaddress.ip_address(record["sourceIPAddress"]),
                      ipaddress.ip_network("203.0.113.0/24"))
        self.assertIn("      - '203.0.113.0/24'\n", tree.read(self.RULE))
        result = self.rejected_as_unproven(tree, self.NOT_HARD + r"1 filtered\)")
        self.assert_saw(result, self.PLACEHOLDER_FLIP)

    def test_rejects_record_that_only_an_ipv6_placeholder_allowlist_entry_filters(self):
        """The same for the RFC 3849 range: the record comes from 2001:db8::5, which the
        filter holds only through its 2001:db8::/32 entry (the other entries of the
        item are IPv4 networks)."""
        tree, record = self.placeholder_tree("2001:db8::5")
        self.assertIn(ipaddress.ip_address(record["sourceIPAddress"]),
                      ipaddress.ip_network("2001:db8::/32"))
        self.assertIn("      - '2001:db8::/32'\n", tree.read(self.RULE))
        result = self.rejected_as_unproven(tree, self.NOT_HARD + r"1 filtered\)")
        self.assert_saw(result, self.PLACEHOLDER_FLIP)

    def test_control_record_that_a_real_allowlist_entry_filters_is_hard(self):
        """CONTROL of the placeholder rule: the same record from 10.20.30.40, which the
        10.0.0.0/8 entry of the same filter item holds. The item also lists the two
        documentation ranges, and the record still counts: the item holds on it through
        an entry that is not a placeholder."""
        tree, _ = self.placeholder_tree("10.20.30.40")
        self.assertIn("      - '10.0.0.0/8'\n", tree.read(self.RULE))
        result = tree.run(self.GATE)
        self.assert_accepts(result, r"^All \d+ external-cloud detection\(s\) fired on their "
                                    r"recorded attack fixtures, and every negative control held\.$")
        self.assert_saw(result, r"^PASS  " + self.ROW + r".*benign baseline clean \(1 record\(s\)\) "
                                r".*\n        benign baseline graded: 1 filtered; ")

    def test_rejects_baseline_that_cannot_be_graded(self):
        """The grade decides the check, so a baseline that sigma_explain cannot grade
        fails closed, also with --report. The planted rule holds one more detection
        block, which the condition does not use: pySigma compiles the rule (and the
        rule fires on the attack and on no benign record), and sigma_explain, which
        compiles each item of every block, cannot load it."""
        tree = self.tree()
        tree.replace(self.RULE, "  condition: selection_iam_user",
                     "  planted_unused: []\n  condition: selection_iam_user")
        # The artifact is bad: a block of no item, which no condition reads.
        self.assertIn("\n  planted_unused: []\n", tree.read(self.RULE))
        self.assertNotIn("planted_unused", tree.read(self.RULE).split("  condition: ")[1])
        result = self.rejected_as_unproven(
            tree, self.NOT_GRADED + r"sigma_explain could not load the rule: ")
        self.assert_saw(result, r"^OK \(compile\)  T1078\.004/aws_leaked_access_key_recon\.yml  "
                                r"\[TRR9012\]$")
        self.assertNotIn("NEGATIVE CONTROL FAILED", result.stdout)
        self.assertNotRegex(result.stdout, r"(?m)^FAIL  " + self.ROW + r"rule did NOT fire")

    def json_row(self, tree, rule=None):
        """The --json report of a --report run of the copy, and the result of `rule`
        (<folder>/<file>; default RULE)."""
        report = tree.out("cloud.json")
        result = tree.run(self.GATE, "--report", "--json", report)
        with open(report, encoding="utf-8") as fh:
            data = json.load(fh)
        rule = rule or "/".join(self.RULE.split("/")[-2:])
        row = next(r for r in data["results"] if r["rule"] == rule)
        return result, data, row

    def test_json_report_says_that_a_baseline_is_not_hard_or_cannot_be_graded(self):
        """The --json report of the two verdicts, with --report: the result of the rule
        is a FAIL, `benign_grading.hard` is false for a baseline that is not hard (and
        no record counts), `benign_grading` is null for one that cannot be graded, and
        the report exits 1."""
        tree = self.tree()
        tree.write(self.BENIGN, "[{}]\n")
        result, data, row = self.json_row(tree)
        self.assertEqual((result.returncode, data["exit"], row["status"]), (1, 1, "FAIL"),
                         result.describe())
        self.assertRegex(row["detail"], r"^NEGATIVE CONTROL NOT HARD: ")
        self.assertIs(row["benign_grading"]["hard"], False)
        self.assertEqual(row["benign_grading"]["hard_records"], [])
        ungraded = self.tree()
        ungraded.replace(self.RULE, "  condition: selection_iam_user",
                         "  planted_unused: []\n  condition: selection_iam_user")
        result, data, row = self.json_row(ungraded)
        self.assertEqual((result.returncode, data["exit"], row["status"]), (1, 1, "FAIL"),
                         result.describe())
        self.assertRegex(row["detail"], r"^NEGATIVE CONTROL NOT GRADED: ")
        self.assertIsNone(row["benign_grading"])
        # The control: on the good tree the rule is a PASS, and its baseline is hard.
        result, data, row = self.json_row(self.good())
        self.assertEqual((result.returncode, data["exit"], row["status"]), (0, 0, "PASS"),
                         result.describe())
        self.assertIs(row["benign_grading"]["hard"], True)

    CORRELATION_RULE = "detections/sigma/T1078.004/planted_correlation.yml"
    CORRELATION_ROW = r"\[TRR9999 AWS\] planted_correlation\.yml: "

    def correlation_tree(self, benign):
        """A copy with the planted cloud correlation rule, in MANIFEST as TRR9999, and
        its two fixtures: the attack (a key, then AdministratorAccess, for one user in
        five minutes) and the baseline `benign`. Each event carries `timestamp`, the
        field that the correlation reads."""
        tree = self.tree()
        tree.plant("validators/cloud_correlation/planted_correlation.yml", self.CORRELATION_RULE)
        attack = [self.iam_event("CreateAccessKey", "10:00:00", "trr9999-planted"),
                  self.iam_event("AttachUserPolicy", "10:05:00", "trr9999-planted",
                                 "AdministratorAccess")]
        tree.write("detections/cloud/fixtures/trr9999/attack.json",
                   json.dumps(attack, indent=2) + "\n")
        tree.write("detections/cloud/fixtures/trr9999/benign.json",
                   json.dumps(benign, indent=2) + "\n")
        tree.write("detections/proof/T1078.004/planted_correlation.proof.yml",
                   "evidence:\n"
                   "- trr: TRR9999\n"
                   "  provider: AWS\n"
                   "  note: planted correlation\n"
                   "  attack: ../../cloud/fixtures/trr9999/attack.json\n"
                   "  benign: ../../cloud/fixtures/trr9999/benign.json\n"
                   "  marker:\n"
                   "    value: trr9999\n"
                   "    fields:\n"
                   "    - userIdentity.arn\n")
        return tree

    @staticmethod
    def iam_event(name, clock, user, policy=None):
        event = {"eventSource": "iam.amazonaws.com", "eventName": name,
                 "timestamp": f"2026-11-01T{clock}Z",
                 "userIdentity": {"arn": f"arn:aws:iam::123456789012:user/{user}"}}
        if policy:
            event["requestParameters"] = {"policyArn": f"arn:aws:iam::aws:policy/{policy}"}
        return event

    def test_control_correlation_baseline_that_misses_a_base_is_hard(self):
        """CONTROL for a correlation rule: the unit is the event set. The baseline is
        the attack of another user with ReadOnlyAccess in place of AdministratorAccess:
        a near-miss on base:planted_attach_admin, so it is hard."""
        tree = self.correlation_tree([
            self.iam_event("CreateAccessKey", "10:00:00", "ops"),
            self.iam_event("AttachUserPolicy", "10:05:00", "ops", "ReadOnlyAccess")])
        result = tree.run(self.GATE)
        self.assert_accepts(result, rf"^All {len(self.manifest_rules(tree))} external-cloud "
                                    r"detection\(s\) fired on their recorded attack fixtures, "
                                    r"and every negative control held\.$")
        self.assert_saw(result, r"^PASS  " + self.CORRELATION_ROW + r"1/2 attack record\(s\) match"
                                r".*\n        benign baseline graded: 1 near-miss; ")

    def test_rejects_correlation_baseline_that_is_a_near_miss_only_on_the_timespan(self):
        """A correlation set counts only as a near-miss on a base atom (base:<ref>). The
        planted baseline is the attack of another user with the two events two hours
        apart: a near-miss on the timespan, which moves the same events and shows
        nothing of an item of a base."""
        benign = [self.iam_event("CreateAccessKey", "10:00:00", "ops"),
                  self.iam_event("AttachUserPolicy", "12:05:00", "ops", "AdministratorAccess")]
        tree = self.correlation_tree(benign)
        # The artifact is bad: each event matches its base, and the set is outside the
        # window of one hour.
        self.assertIn("  timespan: 1h\n", tree.read(self.CORRELATION_RULE))
        fixture = "detections/cloud/fixtures/trr9999/benign.json"
        result = self.rejected_as_unproven(
            tree, self.not_hard(self.CORRELATION_ROW, fixture) + r"1 near-miss\)")
        self.assert_saw(result, r"^        the benign event set is near-miss on `timespan`, which "
                                r"does not count: a correlation counts a near-miss set only on a "
                                r"base atom")

    # The end of the text of an envelope that holds a key other than its list and the
    # page keys, or a page key that is not a string or null.
    EXTRA = (r": the loader reads only the list of an envelope, and beside the list an "
             r"envelope holds only the page keys nextLink, @odata\.context, @odata\.nextLink, "
             r"@odata\.deltaLink and nextPageToken \(each a string or null\) and @odata\.count "
             r"\(an integer of 64 bits\)\. Write the records in a JSON array")

    # The ERROR row of RULE for a fixture that the loader cannot read ({}: the end of
    # the row, after the name of the fixture: where, and what).
    UNREAD = (r"^ERROR " + ROW + r"the {} fixture detections/cloud/fixtures/trr9012/{}\.json{}"
              r"\. The loader cannot read it, so nothing proves the rule -- ")

    def test_rejects_fixture_record_that_is_not_an_object(self):
        """A benign fixture whose last record is `null`, after its good records: the
        validator names the rule, the fixture and the element in an ERROR row, also
        with --report, and judges the other rules. A loader that drops the record and
        says nothing would give a PASS: the records before it are the good baseline.
        (This was the known gap cloud-fixture-record-not-an-object: the validator
        ended with an AttributeError of sigma_eval.flatten and judged no rule after
        it.)"""
        tree = self.tree()
        good = tree.read_json(self.BENIGN)
        tree.edit_json(self.BENIGN, lambda rows: rows + [None])
        # The artifact is bad in one way: the last record of the baseline is `null`.
        # The records before it are the good baseline, which the control accepts.
        self.assertGreater(len(good), 0)
        self.assertTrue(all(isinstance(row, dict) for row in good))
        self.assertEqual(tree.read_json(self.BENIGN), good + [None])
        result = self.rejected_as_unproven(tree, self.UNREAD.format(
            "benign", "benign", rf", element {len(good) + 1} of the array: a record that is "
                                r"not a JSON object \(null\)"))
        # The gate reached the rule (it compiled it), and it read the planted record.
        self.assert_saw(result, r"^OK \(compile\)  T1078\.004/aws_leaked_access_key_recon\.yml  "
                                r"\[TRR9012\]$")
        self.assert_saw(result, r"^(PASS|FAIL|ERROR)\s+\[TRR9012[^\]]*\] "
                                r"aws_leaked_access_key_recon\.yml: ")
        # It judged every other rule of MANIFEST.
        self.assertEqual(len(re.findall(r"^PASS  \[", result.stdout, re.MULTILINE)),
                         len(self.manifest_rules(tree)) - 1, result.describe())
        self.assertNotIn("Traceback", result.output)
        self.assert_rejects(
            result,
            r"^(FAIL|ERROR)\s+\[TRR9012[^\]]*\] aws_leaked_access_key_recon\.yml: "
            r"(?=.*trr9012/benign\.json)(?=.*\bnot an? (JSON )?object\b)", exit_code=1)

    def unreadable_fixtures(self, good):
        """[(label, kind, the bytes of the fixture, the end of its ERROR row after the
        name of the fixture)] of test_rejects_fixtures_that_the_loader_cannot_read.
        `good`: the records of the good benign fixture."""
        n = len(good)
        text = json.dumps(good, indent=2)
        first = text.index('"eventName": "') + len('"eventName": "')
        line, at = text.count("\n", 0, first) + 1, first - text.rfind("\n", 0, first)
        nested = {}
        for _ in range(1500):
            nested = {"a": nested}
        record = r"a record that is not a JSON object \({}\)"
        table = r"a record that one event table cannot hold: "
        envelope = (r"not a list of records: the loader reads an object with the key Records, "
                    r"value, items or entries as an envelope of records\. Write one record "
                    r"that holds such a key in a JSON array \(\[\{\.\.\.\}\]\)")
        extra = self.EXTRA
        long = b"9" + b"9" * 4999     # a number of 5000 digits
        attack = self.good().read_json(self.ATTACK)
        twice = r"an object holds the key '{}' two times \(json keeps only the last value\)"
        # An attack record whose type of identity is under a dotted key with the attack
        # value, and in the nested object with a benign value: flatten() keeps the last.
        identity = dict(attack[0]["userIdentity"], type="AssumedRole")
        hidden = {"userIdentity.type": attack[0]["userIdentity"]["type"],
                  **dict(attack[0], userIdentity=identity)}
        keys = sorted(attack[0])
        names = ", ".join(repr(key) for key in keys[:3]) + f" and {len(keys) - 3} more"
        return [
            ("null", "benign", b"null\n",
             r": JSON that is not an array or an object \(null\)"),
            ("a number", "benign", b"7\n",
             r": JSON that is not an array or an object \(a number\)"),
            ("a string", "attack", b'"trr9012"\n',
             r": JSON that is not an array or an object \(a string\)"),
            ("a list in the list", "benign", json.dumps(good + [[]]).encode(),
             rf", element {n + 1} of the array: " + record.format("a list")),
            ("a number in the list", "attack", json.dumps([1]).encode(),
             r", element 1 of the array: " + record.format("a number")),
            ("null in an envelope", "benign", json.dumps({"Records": good + [None]}).encode(),
             rf", element {n + 1} of the list 'Records': " + record.format("null")),
            ("a string in JSON lines", "benign",
             "".join(json.dumps(row) + "\n" for row in good + ["x"]).encode(),
             rf", line {n + 1}: " + record.format("a string")),
            ("a JSON line that is not JSON", "benign",
             "".join(json.dumps(row) + "\n" for row in good).encode() + b'{"eventName": \n',
             rf", line {n + 1}: not JSON \(Expecting value, at character 14\); a fixture is a "
             r"JSON array, a JSON object or JSON lines"),
            ("a document with an error", "benign", text.replace('"eventName":', '"eventName"', 1)
             .encode(), rf", line {line}: not JSON \(Expecting ':' delimiter, at character "
                        rf"{at - 2}\); a fixture is a JSON array, a JSON object or JSON lines"),
            ("bytes that are not UTF-8", "benign",
             text[:first].encode() + b"\xe9" + text[first:].encode(),
             rf", line {line}: bytes that are not UTF-8 \(the byte 0xe9 at character {at} of "
             r"the line\)"),
            ("a byte order mark", "benign", b"\xef\xbb\xbf" + text.encode(),
             r", line 1: the line starts with the byte order mark of UTF-8 \(EF BB BF\)"),
            # Lists 100000 deep: Python 3.13 and older stop json.loads() at the limit of
            # the recursion. From Python 3.14 the limit is the C stack of the thread, so
            # with a large stack (the gate-tests job) json.loads() reads all the levels,
            # and the one record is a list. The loader names the fixture either way.
            # json stops in line 1, so the loader names the line.
            ("JSON too deep to read", "benign", b"[" * 100000 + b"]" * 100000,
             r"(?:, line 1: JSON that the validator cannot read " + gatelib.RECURSION_ERROR
             + r"|, element 1 of the array: " + record.format("a list") + ")"),
            # JSON lines whose first line is too deep: json stops in the first line of
            # the document, and the loader names it (with a large stack, Python 3.14
            # reads the line, a list).
            ("JSON lines whose first line is too deep", "benign",
             b"[" * 100000 + b"]" * 100000 + b"\n"
             + "".join(json.dumps(row) + "\n" for row in good).encode(),
             r", line 1: (?:JSON that the validator cannot read " + gatelib.RECURSION_ERROR
             + "|" + record.format("a list") + ")"),
            ("a record too deep to flatten", "benign", json.dumps(good + [nested]).encode(),
             rf", element {n + 1} of the array: JSON that the validator cannot read "
             + gatelib.RECURSION_ERROR),
            ("a JSON line with a number with too many digits", "benign",
             "".join(json.dumps(row) + "\n" for row in good).encode() + b'{"n": 1'
             + b"0" * 5000 + b"}\n",
             rf", line {n + 1}: JSON that the validator cannot read \(ValueError: Exceeds the "
             r"limit \(4300 digits\) for integer string conversion[^)]*\)"),
            # A number with too many digits is named by its record, in each form of a
            # fixture: an element of a document of many lines, line 1 of JSON lines, an
            # element of an envelope.
            ("a number with too many digits", "benign",
             text[:-2].encode() + b',\n  {"n": 1' + b"0" * 5000 + b"}\n]",
             rf", element {n + 1} of the array: JSON that the validator cannot read "
             r"\(ValueError: Exceeds the limit \(4300 digits\) for integer string "
             r"conversion[^)]*\)"),
            ("JSON lines whose first line holds a number with too many digits", "benign",
             b'{"n": 1' + b"0" * 5000 + b"}\n"
             + "".join(json.dumps(row) + "\n" for row in good).encode(),
             r", line 1: JSON that the validator cannot read \(ValueError: Exceeds the limit "
             r"\(4300 digits\) for integer string conversion[^)]*\)"),
            ("an envelope whose record holds a number with too many digits", "benign",
             json.dumps({"Records": good})[:-2].encode() + b', {"n": {"m": [1' + b"0" * 5000
             + b"]}}]}",
             rf", element {n + 1} of the list 'Records': JSON that the validator cannot read "
             r"\(ValueError: Exceeds the limit \(4300 digits\) for integer string "
             r"conversion[^)]*\)"),
            ("an integer outside 64 bits", "benign",
             json.dumps(good + [dict(good[0], n=2 ** 64)]).encode(),
             rf", element {n + 1} of the array: {table}the value of n is an integer outside "
             r"the 64 bits of an INTEGER of SQLite"),
            ("one record with keys that differ only in letter case", "benign",
             json.dumps(good + [dict(good[0], EventName=good[0]["eventName"])]).encode(),
             rf", element {n + 1} of the array: {table}keys that differ only by case: "
             r"EventName / eventName, which SQLite reads as one column name"),
            ("a key rowid", "attack", json.dumps([{"rowid": 1}]).encode(),
             rf", element 1 of the array: {table}the key rowid is the name by which the "
             r"correlation queries read the row id \(rowid, in any letter case of the ASCII "
             r"letters\)"),
            # The column of a byte that is not UTF-8 counts characters, not bytes: `é`
            # before it is one character of two bytes.
            ("a character of two bytes before a byte that is not UTF-8", "benign",
             text[:first].encode() + "\u00e9".encode() + b"\xe9" + text[first:].encode(),
             rf", line {line}: bytes that are not UTF-8 \(the byte 0xe9 at character {at + 1} "
             r"of the line\)"),
            ("one object of the file with keys that differ only in letter case", "benign",
             json.dumps(dict(good[0], EventName=good[0]["eventName"])).encode(),
             rf", the object of the file: {table}keys that differ only by case: EventName / "
             r"eventName, which SQLite reads as one column name"),
            # A line of JSON lines is a line of the file: a blank line counts.
            ("JSON lines with a blank line before a record that is not an object", "benign",
             "".join(json.dumps(row) + "\n" for row in good).encode() + b'\n"x"\n',
             rf", line {n + 2}: " + record.format("a string")),
            ("an envelope whose list is null", "benign", b'{"Records": null}\n',
             r": an object whose key 'Records' is null, " + envelope),
            ("an envelope whose list is a number", "benign", b'{"value": 5}\n',
             r": an object whose key 'value' is a number, " + envelope),
            # One record that holds an envelope key: the loader reads the object as an
            # envelope, and the text says how to give the record.
            ("the one object of the file with a key value that is a string", "benign",
             json.dumps(dict(good[0], value="abc")).encode(),
             r": an object whose key 'value' is a string, " + envelope),
            # A line of JSON lines is read as the one object of a file is: an envelope
            # whose list is null holds no record on a line too, and the records of the
            # list of an envelope on a line are named by the line and the element.
            ("JSON lines of envelopes whose list is null", "benign",
             b'{"Records": null}\n{"Records": null}\n',
             r", line 1: an object whose key 'Records' is null, " + envelope),
            ("an envelope on a line of JSON lines with a record that is not an object", "benign",
             "".join(json.dumps(row) + "\n" for row in good).encode()
             + b'{"Records": [{"eventName": "x"}, null]}\n',
             rf", line {n + 1}, element 2 of the list 'Records': " + record.format("null")),
            # Beside its list an envelope holds only page keys (a string or null): the
            # loader reads only the list, and would drop each other key without a word.
            ("an envelope with an extra key", "benign",
             json.dumps({"Records": good, "source": "x"}).encode(),
             r": an envelope \(the list 'Records'\) that also holds the key 'source'" + extra),
            ("two envelope keys that both hold lists", "benign",
             json.dumps({"Records": good, "items": good[:1]}).encode(),
             r": an envelope \(the list 'Records'\) that also holds the key 'items'" + extra),
            ("a page key that holds an object", "benign",
             json.dumps({"value": good, "nextLink": {"href": "x"}}).encode(),
             r": an envelope \(the list 'value'\) whose page key 'nextLink' is an object, not "
             r"a string or null" + extra),
            ("a page key that holds a number with too many digits", "benign",
             json.dumps({"value": good, "nextPageToken": 0})[:-2].encode() + long + b"}",
             r": an envelope \(the list 'value'\) whose page key 'nextPageToken' is a number, "
             r"not a string or null" + extra),
            # A page key holds a value of its type, so it holds no record: a list of
            # attack records, a small number, true; an @odata key with an object; a
            # count that is true, a string, or a number outside 64 bits.
            ("a page key that holds a list of attack records", "benign",
             json.dumps({"Records": good, "nextPageToken": attack[:1]}).encode(),
             r": an envelope \(the list 'Records'\) whose page key 'nextPageToken' is a list, "
             r"not a string or null" + extra),
            ("a page key that holds a small number", "benign",
             json.dumps({"value": good, "nextLink": 7}).encode(),
             r": an envelope \(the list 'value'\) whose page key 'nextLink' is a number, not a "
             r"string or null" + extra),
            ("a page key that holds true", "benign",
             json.dumps({"value": good, "nextLink": True}).encode(),
             r": an envelope \(the list 'value'\) whose page key 'nextLink' is true, not a "
             r"string or null" + extra),
            ("an @odata page key that holds an object", "benign",
             json.dumps({"value": good, "@odata.context": {"x": 1}}).encode(),
             r": an envelope \(the list 'value'\) whose page key '@odata\.context' is an object, "
             r"not a string or null" + extra),
            ("a count that is true", "benign",
             json.dumps({"value": good, "@odata.count": True}).encode(),
             r": an envelope \(the list 'value'\) whose page key '@odata\.count' is true, not an "
             r"integer of 64 bits" + extra),
            ("a count that is a string", "benign",
             json.dumps({"value": good, "@odata.count": "3"}).encode(),
             r": an envelope \(the list 'value'\) whose page key '@odata\.count' is a string, "
             r"not an integer of 64 bits" + extra),
            ("a count outside 64 bits", "benign",
             json.dumps({"value": good, "@odata.count": 2 ** 63}).encode(),
             r": an envelope \(the list 'value'\) whose page key '@odata\.count' is a number, "
             r"not an integer of 64 bits" + extra),
            ("a count below 64 bits", "benign",
             json.dumps({"value": good, "@odata.count": -2 ** 63 - 1}).encode(),
             r": an envelope \(the list 'value'\) whose page key '@odata\.count' is a number, "
             r"not an integer of 64 bits" + extra),
            # Each link of Microsoft Graph is a string or null: a list of attack records
            # under it is refused.
            ("an @odata.deltaLink that holds a list of attack records", "benign",
             json.dumps({"value": good, "@odata.deltaLink": attack[:1]}).encode(),
             r": an envelope \(the list 'value'\) whose page key '@odata\.deltaLink' is a "
             r"list, not a string or null" + extra),
            ("an @odata.nextLink that holds a list of attack records", "benign",
             json.dumps({"value": good, "@odata.nextLink": attack[:1]}).encode(),
             r": an envelope \(the list 'value'\) whose page key '@odata\.nextLink' is a "
             r"list, not a string or null" + extra),
            # A page key in another letter case is another key.
            ("a page key in another letter case", "benign",
             json.dumps({"value": good, "NextLink": "x"}).encode(),
             r": an envelope \(the list 'value'\) that also holds the key 'NextLink'" + extra),
            # An envelope whose list is empty holds no other key either: the JSON line
            # of an attack record with `"items": []` lost the attack record.
            ("a JSON line of an attack record with an empty list", "benign",
             "".join(json.dumps(row) + "\n" for row in good).encode()
             + json.dumps(dict(attack[0], items=[])).encode() + b"\n",
             rf", line {n + 1}: an envelope \(the list 'items'\) that also holds the keys "
             + re.escape(names) + extra),
            # The text names the other keys, each cut at 40 characters, and names the
            # other keys before a page key of a wrong type.
            ("an envelope with a key of 60 characters", "benign",
             json.dumps({"Records": good, "k" * 60: 1}).encode(),
             r": an envelope \(the list 'Records'\) that also holds the key 'k{40}'\.\.\."
             + extra),
            ("an envelope with another key and a page key of a wrong type", "benign",
             json.dumps({"Records": good, "nextLink": {}, "meta": 1}).encode(),
             r": an envelope \(the list 'Records'\) that also holds the key 'meta'" + extra),
            # A number with too many digits beside the list of an envelope is in no
            # record: the envelope is refused for its other key, in each form.
            ("an envelope that holds a number with too many digits beside its list", "benign",
             json.dumps({"Records": good, "meta": 0})[:-2].encode() + long + b"}",
             r": an envelope \(the list 'Records'\) that also holds the key 'meta'" + extra),
            ("a JSON line of an envelope that holds a number with too many digits beside its "
             "list", "benign",
             "".join(json.dumps(row) + "\n" for row in good).encode()
             + json.dumps({"Records": good[:1], "meta": 0})[:-2].encode() + long + b"}\n",
             rf", line {n + 1}: an envelope \(the list 'Records'\) that also holds the key "
             r"'meta'" + extra),
            # An object that holds one key two times: json keeps only the last value, so
            # the attack records (or an attack value) before it are lost without a word.
            # The object of the file and of a line is named by the fixture and the line,
            # an object in a record by its record.
            ("an envelope that holds its list two times", "benign",
             ('{"Records": ' + json.dumps(attack) + ', "Records": ' + json.dumps(good) + "}")
             .encode(), r": " + twice.format("Records")),
            ("a JSON line of an envelope that holds its list two times", "benign",
             "".join(json.dumps(row) + "\n" for row in good).encode()
             + ('{"Records": ' + json.dumps(attack) + ', "Records": []}\n').encode(),
             rf", line {n + 1}: " + twice.format("Records")),
            ("a record that holds a key two times", "benign",
             (json.dumps(good)[:-1] + ", " + json.dumps(attack[0])[:-1] + ', "eventName": '
              + json.dumps(good[0]["eventName"]) + "}]").encode(),
             rf", element {n + 1} of the array: " + twice.format("eventName")),
            # The page key two times, first with a number with too many digits: json
            # drops the number with its key, so no record holds it.
            ("a page key two times, first with a number with too many digits", "benign",
             json.dumps({"Records": good})[:-1].encode() + b', "nextLink": ' + long
             + b', "nextLink": null}',
             r": " + twice.format("nextLink")),
            # Values and keys that SQLite does not hold as they are. Python's json reads
            # NaN and Infinity, which JSON does not have; SQLite stores NaN as NULL, so a
            # `field: null` item would match a record that holds a value. The JSON escape
            # of a lone surrogate gives a str that UTF-8 cannot encode, and no column name
            # can hold a NUL.
            ("NaN", "benign", json.dumps(good + [dict(good[0], n=float("nan"))]).encode(),
             rf", element {n + 1} of the array: {table}the value of n is NaN, a number that "
             r"JSON does not have \(SQLite stores it as NULL\)"),
            ("-Infinity", "benign", json.dumps(good + [dict(good[0], n=float("-inf"))]).encode(),
             rf", element {n + 1} of the array: {table}the value of n is -Infinity, a number "
             r"that JSON does not have"),
            ("a lone surrogate in a value", "benign",
             json.dumps(good + [dict(good[0], s="x\ud800")]).encode(),
             rf", element {n + 1} of the array: {table}the value of s holds the lone surrogate "
             r"U\+D800, which is not text of UTF-8, so SQLite cannot hold it"),
            ("a lone surrogate in a key", "benign",
             json.dumps(good + [dict(good[0], **{"k\udc80": 1})]).encode(),
             rf", element {n + 1} of the array: {table}the key 'k\\udc80' holds the lone "
             r"surrogate U\+DC80, which is not text of UTF-8, so SQLite cannot hold it"),
            ("a NUL in a key", "benign", json.dumps(good + [dict(good[0], **{"a\u0000b": 1})])
             .encode(),
             rf", element {n + 1} of the array: {table}the key 'a\\x00b' holds U\+0000 \(NUL\), "
             r"which no column name of SQLite can hold"),
            # Two keys of a record that give one field: the file shows the attack value
            # under the dotted key, and the flat record holds only the benign value of
            # the nested object. A store that merges a dotted key with an object (Elastic)
            # sees both values, and the rule fires there.
            ("a record that hides an attack value under a dotted key", "benign",
             json.dumps(good + [hidden]).encode(),
             rf", element {n + 1} of the array: {table}two keys of the record give the one "
             r"field 'userIdentity\.type' \(sigma_eval\.flatten keeps only one value\)")]

    def test_rejects_fixtures_that_the_loader_cannot_read(self):
        """A fixture that the loader cannot read as records is an ERROR row of the rule
        that names the fixture, the line or the element, and the problem, also with
        --report. No row comes from a traceback, and the run judges each other rule.
        Before roadmap item R2d most of these fixtures ended the validator with a
        traceback, and the others gave the rule a verdict row (PASS or FAIL) in the
        place of an ERROR row: SQLite stored NaN as NULL, an envelope whose list is
        null was one record, and a key rowid was a column."""
        good = self.good().read_json(self.BENIGN)
        self.assertTrue(all("eventName" in row for row in good))
        # Each page key of the loader (PAGE_KEYS) has a row with a value of a wrong
        # type: a key added later cannot go without a row.
        keys = in_source(self.good(), self.GATE, r'^(?:PAGE_KEYS = \{| +)"([^"]+)": \("')
        self.assertEqual(len(keys), 6, keys)
        rows = "\n".join(problem for _, _, _, problem in self.unreadable_fixtures(good))
        for key in keys:
            self.assertIn(f"whose page key '{re.escape(key)}' is ", rows, key)
        runs = []
        for label, kind, data, problem in self.unreadable_fixtures(good):
            tree = self.tree()
            with open(tree.path(self.ATTACK if kind == "attack" else self.BENIGN), "wb") as fh:
                fh.write(data)
            runs.append((label, kind, problem, tree, tree.start(self.GATE),
                         tree.start(self.GATE, "--report")))
        rules = len(self.manifest_rules(self.good()))
        for label, kind, problem, tree, plain, report in runs:
            for result in (plain.result(), report.result()):
                with self.subTest(label, report="--report" in result.argv):
                    self.assertNotIn("Traceback", result.output)
                    self.assert_saw(result, self.NO_PROOF)
                    self.assertEqual(len(re.findall(r"^PASS  \[", result.stdout, re.M)),
                                     rules - 1, result.describe())
                    self.assert_rejects(result, self.UNREAD.format(kind, kind, problem),
                                        exit_code=1)

    def test_rejects_unreadable_fixture_in_each_gate_that_reads_it(self):
        """Three fixtures that the loader cannot read, each in a copy, in the three other
        gates that read the cloud fixtures with the loader of the validator, for the
        rule (the faster path of the same code): the benign fixture of
        test_rejects_fixture_record_that_is_not_an_object (a `null` record after the
        good baseline); an attack fixture whose last record holds `eventName` and
        `EventName` (the loader reads it, and the event table cannot hold it); and a
        benign fixture that is a directory (the validator gives it the ERROR row of a
        fixture that is not a file). Each gate names the rule and the fixture, does
        not stop with a traceback, and exits 1. A benign fixture that does not exist is
        named in the same way by check_null_safety.py and check_variants.py
        (check_sufficiency.py, and the validator, look for the file first). Before
        roadmap item R2d some of these runs ended with a traceback, and the others
        named the rule and an error of Python (`cannot check: AttributeError`,
        `cannot check: ValueError`), not the fixture.

        With an attack fixture that it cannot read, R4 of check_sufficiency.py also
        says that the rename test ran on the sidecar positives only, and it does not
        tell the author to add a positive case: the records of the fixture are the
        units that carry the marker. TRR9023 has no sidecar: with its two fixtures
        unreadable, check_null_safety.py and check_variants.py name the two
        fixtures, and not "no sidecar case and no cloud fixture"."""
        rule = "T1078.004/aws_leaked_access_key_recon.yml"
        null_safety, variants, sufficiency = ("detections/check_null_safety.py",
                                              "detections/check_variants.py",
                                              "detections/check_sufficiency.py")
        runs = []
        for kind, label in (("benign", "null"), ("attack", "keys"), ("benign", "directory"),
                            ("benign", "missing")):
            tree = self.tree()
            fixture = self.BENIGN if kind == "benign" else self.ATTACK
            rows = tree.read_json(fixture)
            if label == "missing":
                tree.remove(fixture)
                problem = (f"detections/cloud/fixtures/trr9012/{kind}.json: cannot be read (No "
                           "such file or directory)")
            elif label == "directory":
                tree.remove(fixture)
                os.mkdir(tree.path(fixture))
                problem = f"detections/cloud/fixtures/trr9012/{kind}.json: a directory, not a file"
            else:
                if label == "null":
                    bad = None
                    problem = r"a record that is not a JSON object (null)"
                else:
                    bad = dict(rows[0], EventName=rows[0]["eventName"])
                    problem = ("a record that one event table cannot hold: keys that differ "
                               "only by case: EventName / eventName, which SQLite reads as one "
                               "column name")
                tree.edit_json(fixture, lambda doc: doc + [bad])
                problem = (f"detections/cloud/fixtures/trr9012/{kind}.json, element "
                           f"{len(rows) + 1} of the array: {problem}")
            lines = {
                null_safety: f"FAIL  {rule} :: fixture {kind} trr9012/{kind}.json: the "
                                  f"loader of the cloud validator cannot read the fixture: "
                                  f"{problem}",
                variants: f"FAIL  {rule}: the loader of the cloud "
                                                f"validator cannot read the {kind} fixture: "
                                                f"{problem}",
                sufficiency: f"  [{'R2' if kind == 'benign' else 'R4'}] {rule}: the loader "
                                  f"of the cloud validator cannot read the {kind} fixture: "
                                  f"{problem}"}
            for script, arguments in ((null_safety, (self.RULE,)),
                                      (variants, (self.RULE,)),
                                      (sufficiency, ("--rule", self.RULE))):
                if label == "missing" and script == sufficiency:
                    continue
                runs.append((label, script, lines[script], tree.start(script, *arguments)))
        # TRR9023: a rule without a sidecar, and its two fixtures cannot be read.
        entra = "T1078.004/entra_service_principal_federated_credential_signin.yml"
        tree = self.tree()
        self.assertTrue(tree.exists(f"detections/sigma/{entra}"))
        self.assertFalse(tree.exists(f"detections/sigma/{entra[:-4]}.cases.jsonl"))
        tree.write("detections/cloud/fixtures/trr9023/attack.json", "null\n")
        tree.write("detections/cloud/fixtures/trr9023/benign.json", "[null]\n")
        attack = ("detections/cloud/fixtures/trr9023/attack.json: JSON that is not an array or "
                  "an object (null)")
        benign = ("detections/cloud/fixtures/trr9023/benign.json, element 1 of the array: a "
                  "record that is not a JSON object (null)")
        alone = {
            null_safety: [f"FAIL  {entra} :: fixture {kind} trr9023/{kind}.json: the loader of "
                          f"the cloud validator cannot read the fixture: {problem}"
                          for kind, problem in (("attack", attack), ("benign", benign))],
            variants: [f"FAIL  {entra}: the loader of the cloud validator cannot read the "
                       f"{kind} fixture: {problem}"
                       for kind, problem in (("attack", attack), ("benign", benign))]}
        started = [(script, tree.start(script, f"detections/sigma/{entra}")) for script in alone]
        for label, script, line, pending in runs:
            with self.subTest(label, gate=script):
                result = pending.result()
                self.assertNotIn("Traceback", result.output)
                self.assert_rejects(result, "^" + re.escape(line) + "$", exit_code=1)
                if label == "keys" and script == sufficiency:
                    self.assert_saw(result, "^" + re.escape(
                        f"  [R4] {rule}: attack fixture detections/cloud/fixtures/trr9012/"
                        "attack.json cannot be read; the rename test ran on the sidecar "
                        "positives only") + "$")
                    self.assertNotIn("no positive unit carries an emulation identity",
                                     result.stdout)
        for script, pending in started:
            with self.subTest("no sidecar, two fixtures", gate=script):
                result = pending.result()
                self.assertNotIn("Traceback", result.output)
                for line in alone[script]:
                    self.assert_rejects(result, "^" + re.escape(line) + "$", exit_code=1)
                self.assertEqual(len(re.findall(r"^FAIL ", result.stdout, re.M)), 2,
                                 result.describe())
                self.assertNotIn("no sidecar case and no cloud fixture", result.stdout)

    def test_rejects_nan_in_the_attack_fixture(self):
        """Each record of the attack fixture holds `userIdentity.accessKeyId: NaN`
        (Python's json reads it; JSON has no NaN). SQLite stores NaN as NULL, so the
        item `userIdentity.accessKeyId: [null, '']` of the rule would match each record
        that holds a value: before roadmap item R2d the validator gave the rule a PASS
        on that fixture. The loader names the fixture and the record."""
        tree = self.tree()
        rows = tree.read_json(self.ATTACK)
        self.assertTrue(all(row["userIdentity"].get("accessKeyId") for row in rows))
        self.assertIn("accessKeyId", tree.read(self.RULE))

        def nan(doc):
            for row in doc:
                row["userIdentity"]["accessKeyId"] = float("nan")
            return doc
        tree.edit_json(self.ATTACK, nan)
        self.assertIn('"accessKeyId": NaN', tree.read(self.ATTACK))
        result = self.rejected_as_unproven(tree, self.UNREAD.format(
            "attack", "attack", r", element 1 of the array: a record that one event table "
                                r"cannot hold: the value of userIdentity\.accessKeyId is NaN, "
                                r"a number that JSON does not have \(SQLite stores it as NULL\)"))
        self.assertNotRegex(result.stdout, r"(?m)^PASS +\[TRR9012\b")

    def test_control_json_lines_with_line_separators_in_a_string(self):
        """CONTROL of the loader: the benign fixture as JSON lines, one record on each
        line, and a value of the second record holds U+2028, U+2029 and U+0085 as they
        are (JSON allows them in a string). A line ends at LF only, so the run reads
        each record (str.splitlines() would cut the line in three and refuse it)."""
        tree = self.tree()
        good = tree.read_json(self.BENIGN)
        self.assertGreater(len(good), 1)
        good[1]["userAgent"] = "aws-cli/2 \u2028 \u2029 \u0085 x"
        text = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in good)
        tree.write(self.BENIGN, text)
        self.assertEqual(tree.read(self.BENIGN).count("\n"), len(good))
        self.assertEqual(len(tree.read(self.BENIGN).splitlines()), len(good) + 3)
        result = tree.run(self.GATE)
        self.assert_accepts(result, r"^All \d+ external-cloud detection\(s\) fired ")
        self.assert_saw(result, rf"^PASS  {self.ROW}.* benign baseline clean "
                                rf"\({len(good)} record\(s\)\) ")

    def test_control_json_lines_of_envelopes(self):
        """CONTROL of the loader: each line of JSON lines is read as the one object of a
        file is, and CloudTrail writes each log file as one envelope on one line. The
        attack fixture as JSON lines of envelopes (two records in the first, one in
        each other) and the benign fixture as an envelope on a line before a record on
        a line: the run reads each record. A record that holds an envelope key as a
        string goes in a JSON array, as the text of the loader says, and is read."""
        tree, array = self.tree(), self.tree()
        attack, good = tree.read_json(self.ATTACK), tree.read_json(self.BENIGN)
        self.assertGreater(len(attack), 2)
        self.assertGreater(len(good), 1)
        tree.write(self.ATTACK, "".join(json.dumps({"Records": part}) + "\n"
                                        for part in [attack[:2]] + [[r] for r in attack[2:]]))
        tree.write(self.BENIGN, json.dumps({"Records": good[:-1]}) + "\n"
                   + json.dumps(good[-1]) + "\n")
        array.write(self.BENIGN, json.dumps(good[:-1] + [dict(good[-1], value="abc")]))
        for result in (tree.run(self.GATE), array.run(self.GATE)):
            self.assert_accepts(result, r"^All \d+ external-cloud detection\(s\) fired ")
            self.assert_saw(result, rf"^PASS  {self.ROW}{len(attack)}/{len(attack)} attack "
                                    rf"record\(s\) match; benign baseline clean "
                                    rf"\({len(good)} record\(s\)\) ")

    def test_rejects_attack_records_in_the_benign_baseline_as_json_lines_of_envelopes(self):
        """Definition of done 2 (stays quiet): the benign baseline holds the attack
        records, one CloudTrail envelope on each line. The loader reads the records of
        each envelope, so the rule fires on the baseline and fails. (Before, the loader
        read each line as one record, the envelope itself; the rule did not fire on it,
        and the run gave `benign baseline clean`.) Each record of the baseline is an
        attack record, so the baseline holds no hard record either (R2e): the row is
        NOT HARD too, and the rule has no proof."""
        tree = self.tree()
        attack = tree.read_json(self.ATTACK)
        tree.write(self.BENIGN, "".join(json.dumps({"Records": [r]}) + "\n" for r in attack))
        self.assertEqual(len(tree.read(self.BENIGN).splitlines()), len(attack))
        result = tree.run(self.GATE)
        self.assertNotIn("Traceback", result.output)
        self.assert_rejects(
            result, rf"^FAIL  {self.ROW}NEGATIVE CONTROL FAILED: rule fired on {len(attack)} "
                    r"benign record\(s\); NEGATIVE CONTROL NOT HARD: the benign baseline "
                    + re.escape(self.BENIGN) + r" holds no near-miss or filtered record of "
                    rf"the rule that differs from the attack in a discriminating field "
                    rf"\({len(attack)} match\)", exit_code=1)
        self.assert_saw(result, self.NO_PROOF)

    def test_rejects_attack_records_with_a_list_of_benign_records_as_json_lines(self):
        """Definition of done 2 (stays quiet): the benign baseline as JSON lines, each
        line an attack record with an added `"items": [<a benign record>]`. The loader
        reads only the list of an envelope, so it cannot read such a line as one
        record or as an envelope: the row names the line, the list and the other keys.
        (At f9891b2 the loader read the line as an envelope and dropped the attack
        record without a word: the run gave `benign baseline clean`.)"""
        tree = self.tree()
        attack, good = tree.read_json(self.ATTACK), tree.read_json(self.BENIGN)
        self.assertGreater(len(attack), 1)
        self.assertTrue(all("items" not in row for row in attack))
        tree.write(self.BENIGN, "".join(json.dumps(dict(row, items=[good[0]])) + "\n"
                                        for row in attack))
        keys = sorted(attack[0])
        self.assertGreater(len(keys), 3)
        names = ", ".join(repr(key) for key in keys[:3]) + f" and {len(keys) - 3} more"
        result = self.rejected_as_unproven(tree, self.UNREAD.format(
            "benign", "benign", r", line 1: an envelope \(the list 'items'\) that also holds "
                                r"the keys " + re.escape(names) + self.EXTRA))
        self.assertNotIn("Traceback", result.output)
        self.assertNotRegex(result.stdout, rf"(?m)^PASS  {self.ROW}")

    def test_rejects_attack_fields_with_a_list_of_benign_records_in_one_object(self):
        """Definition of done 2 (stays quiet): the benign baseline as one object, the
        fields of an attack record and `"value": [<the benign records>]`. The row names
        the fixture, the list and the other keys. (On main 224119f and at f9891b2 the
        loader read the object as an envelope and dropped the attack fields without a
        word: the run gave `benign baseline clean`.)"""
        tree = self.tree()
        attack, good = tree.read_json(self.ATTACK), tree.read_json(self.BENIGN)
        self.assertNotIn("value", attack[0])
        tree.write(self.BENIGN, json.dumps(dict(attack[0], value=good)))
        keys = sorted(attack[0])
        names = ", ".join(repr(key) for key in keys[:3]) + f" and {len(keys) - 3} more"
        result = self.rejected_as_unproven(tree, self.UNREAD.format(
            "benign", "benign", r": an envelope \(the list 'value'\) that also holds the keys "
                                + re.escape(names) + self.EXTRA))
        self.assertNotIn("Traceback", result.output)
        self.assertNotRegex(result.stdout, rf"(?m)^PASS  {self.ROW}")

    def test_control_pages_of_list_apis(self):
        """CONTROL of the loader: a page of a list API holds page keys beside its list.
        Five benign baselines as pages: that of the managed-identity rule of TRR9013 as
        an Azure page (`value`, a `nextLink` and an `@odata.context`), that of TRR9014
        as a GCP page (`entries` and a `nextPageToken` of null), that of the Entra rule
        of TRR9013 as a Microsoft Graph page (`@odata.context`, `@odata.nextLink`,
        `value`), that of the consent rule of TRR9017 as a Graph page with $count=true
        (`@odata.count`) and that of the device-code rule of TRR9017 as the last page of
        a Graph delta query (`@odata.deltaLink`). The run reads the records of each
        list, the baselines pass, and each row counts its records."""
        tree = self.tree()
        graph = "https://graph.microsoft.com/v1.0/"
        pages = {
            "trr9013/benign_mi.json": lambda rows: {
                "value": rows, "nextLink": "https://management.example.com/next",
                "@odata.context": "x"},
            "trr9014/benign.json": lambda rows: {"entries": rows, "nextPageToken": None},
            "trr9013/benign.json": lambda rows: {
                "@odata.context": graph + "$metadata#auditLogs/directoryAudits",
                "@odata.nextLink": graph + "auditLogs/directoryAudits?$skiptoken=x",
                "value": rows},
            "trr9017/benign.json": lambda rows: {
                "@odata.context": graph + "$metadata#auditLogs/directoryAudits",
                "@odata.count": len(rows), "value": rows},
            "trr9017/benign_signin.json": lambda rows: {
                "@odata.context": graph + "$metadata#auditLogs/signIns",
                "value": rows, "@odata.deltaLink": graph + "auditLogs/signIns/delta?x=1"}}
        counts = {}
        for name, page in pages.items():
            rel = "detections/cloud/fixtures/" + name
            rows = tree.read_json(rel)
            self.assertGreater(len(rows), 0)
            counts[name] = len(rows)
            tree.write(rel, json.dumps(page(rows)))
        result = tree.run(self.GATE)
        self.assert_accepts(result, r"^All \d+ external-cloud detection\(s\) fired ")
        self.assertGreater(counts["trr9013/benign_mi.json"], 1)
        self.assertGreater(counts["trr9014/benign.json"], 1)
        for row, name in (
                (r"\[TRR9013 Azure\] azure_managed_identity_federated_credential_backdoor\.yml",
                 "trr9013/benign_mi.json"),
                (r"\[TRR9014 GCP\] gcp_public_iam_member_grant\.yml", "trr9014/benign.json"),
                (r"\[TRR9013 Azure\] entra_app_federated_credential_backdoor\.yml",
                 "trr9013/benign.json"),
                (r"\[TRR9017 Azure\] entra_illicit_oauth_consent_grant\.yml",
                 "trr9017/benign.json"),
                (r"\[TRR9017 Azure\] entra_device_code_authentication\.yml",
                 "trr9017/benign_signin.json")):
            self.assert_saw(result, rf"^PASS  {row}: .*benign baseline clean "
                                    rf"\({counts[name]} record\(s\)\) ")

    def test_control_counts_at_the_bounds_of_64_bits(self):
        """CONTROL of the loader: `@odata.count` is an integer of 64 bits (with sign), so
        the bounds -2**63 and 2**63 - 1 are counts. Two benign baselines as Graph pages,
        each with a count at one bound: the run reads the records of each list, and the
        baselines pass. (The rows "a count outside 64 bits" and "a count below 64 bits"
        of the matrix give the numbers just outside.)"""
        tree = self.tree()
        counts = {}
        for name, count in (("trr9017/benign.json", -2 ** 63),
                            ("trr9013/benign.json", 2 ** 63 - 1)):
            rel = "detections/cloud/fixtures/" + name
            rows = tree.read_json(rel)
            counts[name] = len(rows)
            tree.write(rel, json.dumps({"@odata.count": count, "value": rows}))
        result = tree.run(self.GATE)
        self.assert_accepts(result, r"^All \d+ external-cloud detection\(s\) fired ")
        for row, name in (
                (r"\[TRR9017 Azure\] entra_illicit_oauth_consent_grant\.yml", "trr9017/benign.json"),
                (r"\[TRR9013 Azure\] entra_app_federated_credential_backdoor\.yml",
                 "trr9013/benign.json")):
            self.assert_saw(result, rf"^PASS  {row}: .*benign baseline clean "
                                    rf"\({counts[name]} record\(s\)\) ")

    def test_rejects_two_fixtures_that_the_loader_cannot_read_in_one_row(self):
        """The two fixtures of the rule cannot be read: one ERROR row names both, and
        the --json report gives it as the ERROR of the rule. (The run with --json is a
        variant: no workflow runs it.)"""
        tree = self.tree()
        tree.write(self.ATTACK, "null\n")
        tree.write(self.BENIGN, "[1]\n")
        result = tree.run(self.GATE, "--json", tree.out("cloud.json"))
        why = ("the attack fixture detections/cloud/fixtures/trr9012/attack.json: JSON that is "
               "not an array or an object (null); the benign fixture detections/cloud/fixtures/"
               "trr9012/benign.json, element 1 of the array: a record that is not a JSON "
               "object (a number). The loader cannot read them, so nothing proves the rule")
        self.assert_rejects(result, r"^ERROR " + self.ROW + re.escape(why) + " -- ",
                            exit_code=1)
        with open(tree.out("cloud.json"), encoding="utf-8") as fh:
            report = json.load(fh)
        self.assertEqual(report["exit"], 1)
        self.assertEqual([(r["status"], r["detail"]) for r in report["results"]
                          if r["rule"] == "T1078.004/aws_leaked_access_key_recon.yml"],
                         [("ERROR", why)])

    def test_control_records_whose_keys_differ_only_in_letter_case(self):
        """CONTROL of the loader and of the event table: a record of the baseline that
        spells a key `EventName`, beside records that spell it `eventName`. No record
        holds both, so the keys share one column, and the rule reads `EventName` as it
        reads a field in SQLite. A copy of a benign record with that spelling keeps
        the baseline clean; a copy of an attack record with that spelling is a benign
        hit, and the rule fails for it. (Before roadmap item R2d the validator ended
        with a ValueError of sigma_eval.EventTable on each.)"""
        def respelled(row):
            return {("EventName" if key == "eventName" else key): value
                    for key, value in row.items()}
        clean, hit = self.tree(), self.tree()
        good = clean.read_json(self.BENIGN)
        clean.write(self.BENIGN, json.dumps(good + [respelled(good[0])]))
        attack = hit.read_json(self.ATTACK)
        hit.write(self.BENIGN, json.dumps(good + [respelled(attack[0])]))
        clean, hit = clean.start(self.GATE), hit.start(self.GATE)
        self.assert_accepts(clean.result(), r"^All \d+ external-cloud detection\(s\) fired ")
        self.assert_saw(clean.result(), rf"^PASS  {self.ROW}.* benign baseline clean "
                                        rf"\({len(good) + 1} record\(s\)\) ")
        self.assertNotIn("Traceback", hit.result().output)
        self.assert_rejects(hit.result(), rf"^FAIL  {self.ROW}NEGATIVE CONTROL FAILED: rule "
                                          r"fired on 1 benign record\(s\) ", exit_code=1)
        self.assert_saw(hit.result(), rf"^          benign record #{len(good)}: ")


class LinuxValidatorDryRun(gatelib.GateCase):
    """detections/validate_detections.py --dry-run: the CONTROLS table has no bad
    row, every rule of MANIFEST and CONTROLS compiles with pySigma, and every atomic
    and control compiles with gcc.

    No workflow runs --dry-run. The validate job (validate-detections.yml) runs the
    real mode, which does the same check of the table and the same compile step
    first, and stops on their errors."""

    GATE = "detections/validate_detections.py"
    PARTS = ("detections", "atomics")
    ATOMIC = "atomics/T1622/src/ptrace_traceme_behavioral.c"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        gatelib.require_program("gcc", "the Linux dry run compiles the atomics")

    def test_control_good_tree_compiles(self):
        """CONTROL: the counts are those of the rules and C sources that the
        validator's MANIFEST, CONTROLS and NOOP name, and each source is in the copy."""
        good = self.good()
        rules = set(in_source(good, self.GATE, r'"(detections/sigma/[^"]+\.yml)"'))
        sources = set(in_source(good, self.GATE,
                                r'"((?:atomics|detections/controls)/[^"]+\.c)"'))
        self.assertIn(self.ATOMIC, sources)
        self.assert_documented(f"python3 {self.GATE} --dry-run")
        for path in sorted(rules | sources):
            self.assertTrue(good.exists(path), f"{path} is not in the copy")
        self.assert_accepts(
            good.run(self.GATE, "--dry-run"),
            rf"^OK: {len(rules)} rules compiled by pySigma, {len(sources)} atomics/controls "
            r"compiled\.$")

    def test_rejects_atomic_that_does_not_compile(self):
        """An emulation that does not build produces no telemetry. The atomic of
        ptrace_traceme.yml is replaced by a C file that names an undeclared symbol."""
        tree = self.tree()
        tree.plant("validators/broken_atomic.c.txt", self.ATOMIC)
        result = tree.run(self.GATE, "--dry-run")
        self.assert_rejects(
            result,
            r"^  \[ERROR \] ptrace_traceme_behavioral\.c  compile failed for "
            r"atomics/T1622/src/ptrace_traceme_behavioral\.c:$",
            exit_code=1)
        self.assertIn("undeclared_symbol", result.stdout)     # gcc's own message follows
        self.assertEqual(len(re.findall(r"^  \[ERROR \] ", result.stdout, re.MULTILINE)), 1)
        self.assertNotIn("atomics/controls compiled.", result.stdout)

    # The five tests below plant one bad row in the CONTROLS table. The validator
    # checks the table before it compiles or runs anything, in every mode. The row
    # is the one of afxdp_socket.yml (its rule has no other built control).
    AFXDP_ROW = (r"^  \[ERROR \] CONTROLS row \d+ \({source} -> afxdp_socket\.yml\)  ")
    AFXDP_DECLARED = '''"the a0 (AF_XDP) argument constraint was not enforced",
     ["afxdp_socket.a0"]),'''

    def rejects_the_table(self, tree, fault, source=r"afxdp_netlink_socket\.c"):
        """The dry run of `tree` ends with exit code 1, one [ERROR ] line that names
        the CONTROLS row of afxdp_socket.yml with `fault`, and nothing compiled."""
        result = tree.run(self.GATE, "--dry-run")
        self.assert_rejects(result, self.AFXDP_ROW.format(source=source) + fault, exit_code=1)
        self.assertEqual(len(re.findall(r"^  \[ERROR \] ", result.stdout, re.MULTILINE)), 1)
        self.assert_saw(result, r"^ERROR: the CONTROLS table of validate_detections\.py has "
                                r"1 fault\(s\); nothing was compiled and no stimulus ran\.$")
        self.assertNotIn("atomics/controls compiled.", result.stdout)
        return result

    def test_rejects_controls_row_that_declares_nothing(self):
        """A built control must declare what holds it. A row whose declaration is an
        empty list can never be held as declared: an empty list is equal to the grade
        of a control that no item of the rule holds. (At commit 95e3ddc the real mode
        printed `held` for such a control when no item of its rule held it, and
        counted it as live.)"""
        tree = self.tree()
        # BAD: the row declares nothing.
        tree.replace(self.GATE, self.AFXDP_DECLARED,
                     self.AFXDP_DECLARED.replace('["afxdp_socket.a0"]', "[]"))
        self.rejects_the_table(
            tree, r"declares nothing: the fifth field must be a non-empty list of the "
                  r"item\(s\) that hold the control ")

    def test_rejects_controls_row_whose_declaration_is_a_tuple(self):
        """The declared items must be a list. A row that gives them as a tuple
        declares an item, so `declares nothing` is not its fault: the message names
        the value and says that it is a tuple. (At commit db11636 such a row got the
        message of a row that declares nothing.)"""
        tree = self.tree()
        # BAD: the fifth field of the row is a tuple, not a list.
        tree.replace(self.GATE, self.AFXDP_DECLARED,
                     self.AFXDP_DECLARED.replace('["afxdp_socket.a0"]',
                                                 '("afxdp_socket.a0",)'))
        result = self.rejects_the_table(
            tree, r"its declared items \(the fifth field\) are \('afxdp_socket\.a0',\), a "
                  r"tuple and not a list: write the item\(s\) that hold the control as a list ")
        self.assertNotIn("declares nothing", result.stdout)

    def test_rejects_controls_row_with_four_fields(self):
        """A row without its declaration (four fields) is refused with a message that
        names the row. (At commit 95e3ddc the dry run accepted the table, and the real
        mode ended with a traceback after every atomic had run.)"""
        tree = self.tree()
        # BAD: the fifth field of the row is gone.
        tree.replace(self.GATE, self.AFXDP_DECLARED,
                     self.AFXDP_DECLARED.replace(',\n     ["afxdp_socket.a0"]', ""))
        self.rejects_the_table(tree, r"has 4 field\(s\), not five \(rule, C source, arguments, "
                                     r"meaning of a pass, declared items\)$")

    def test_rejects_controls_row_for_a_rule_that_is_not_in_manifest(self):
        """A control is graded against a rule that an atomic proves. The planted
        MANIFEST has no entry for afxdp_socket.yml, and the CONTROLS row of that rule
        stays: no emulation proves the rule, and the validator counts the live
        negative controls for the rules of MANIFEST only."""
        tree = self.tree()
        without_the_manifest_entry(self, tree, self.GATE)
        self.rejects_the_table(
            tree, r"its rule 'detections/sigma/T1040/afxdp_socket\.yml' is not a rule of "
                  r"MANIFEST: ")

    def test_rejects_controls_row_whose_source_does_not_exist(self):
        """A row that names a C source that is not in the repository is refused with
        a message that names the row, before gcc runs. (Without the check the compile
        step fails on that source, with the message of an atomic that does not
        compile.)"""
        tree = self.tree()
        # BAD: the row names a control that does not exist.
        tree.replace(self.GATE, '"detections/controls/afxdp_netlink_socket.c", [],',
                     '"detections/controls/afxdp_no_such_control.c", [],')
        result = self.rejects_the_table(
            tree, r"its C source 'detections/controls/afxdp_no_such_control\.c' does not "
                  r"exist$", source=r"afxdp_no_such_control\.c")
        self.assertNotIn("compile failed", result.stdout)


class LinuxValidatorOffline(gatelib.GateCase):
    """detections/validate_detections.py in its real mode (the validate job:
    `--require-audit`), with the host replaced by canned results.

    The real mode needs root and auditd, so no test can run it. The driver
    known_bad/validators/linux_offline_run_py.txt is planted at the root of a copy.
    It replaces the five functions that touch the host (audit_available,
    load_audit_rules, unload_audit_rules, compile_atomic, run) and takes the canned
    events from the rule sidecars of the copy. The verdict code is the validator's
    own: process_tree() (which records are the stimulus's own), judge(), the control
    table, grade_control() and the exit code. Without an argument the canned run is
    healthy; one argument plants one defect in it (and `--missing` is a host that
    lacks a kernel feature, which is not a defect).

    What these tests cannot show: that a C program in detections/controls/ makes
    the calls that its CONTROLS row declares. The canned events of a mutant come
    from the sidecar case of the item that the row declares, so the grade follows
    the row: no test here compares a row with its program. Only the job `validate`
    grades the programs."""

    GATE = "detections/validate_detections.py"
    DRIVER = "linux_offline_run.py"
    PARTS = gatelib.DETECTIONS      # the driver compiles nothing: no atomics, no gcc
    NOOP = "detections/controls/noop.c"
    # The mutants, the re-runs and the atomics in which a test plants a defect, and
    # two lines of the validator's output.
    AFINET = "detections/controls/afinet_stream_socket.c"        # a second control: `ping`
    PTRACE = "detections/controls/ptrace_attach_child.c"         # the only control
    PTRACE_ATOMIC = "atomics/T1622/src/ptrace_traceme_behavioral.c"
    COPYFAIL = "detections/controls/copyfail_unix_socket_splice.c"   # of a correlation
    COPYFAIL_ATOMIC = "atomics/T1068/src/copyfail_behavioral.c"
    AFXDP = "detections/controls/afxdp_netlink_socket.c"         # an AF_NETLINK socket only
    AFXDP_ATOMIC = "atomics/T1040/src/afxdp_socket_behavioral.c"
    # Two mutants of a correlation that make two syscalls of their rule: the memfd
    # one in two pids (memfd_create, and execveat in a child), the DirtyFrag one in
    # one pid (unshare and socket).
    MEMFD = "detections/controls/memfd_fexecve_in_child.c"
    MEMFD_ATOMIC = "atomics/T1620/src/memfd_exec_behavioral.c"
    DIRTYFRAG = "detections/controls/dirtyfrag_netlink_route_socket.c"
    DIRTYFRAG_ATOMIC = "atomics/T1068/src/dirtyfrag_xfrm_behavioral.c"
    USERFAULTFD = "detections/controls/userfaultfd_bad_flags.c"  # declares the success gate
    # setns_namespace_join.yml: its only built control is the re-run as `runc`.
    SETNS_RERUN = "atomics/T1611/src/setns_namespace_join_behavioral.c as runc"
    # afpacket_raw_socket.yml: the one rule with two emulations (two MANIFEST entries).
    AFPACKET_FIRST = "atomics/T1040/src/afpacket_rawsocket_behavioral.c"
    AFPACKET_SECOND = "atomics/T1040/src/afpacket_mmap_ring_behavioral.c"
    BROKEN_ROW = r"^  \[BROKEN\] "
    SUMMARY = (r"^{passed} passed, {skipped} skipped \(kernel feature missing\), 0 failed; "
               r"{broken} control\(s\) broken\.$")
    # The row of the one exemption: a mutant of a skipped rule, not held as declared,
    # of which the kernel rejected one or more calls that the rule reads. The row
    # ends where this text ends.
    NOT_APPLICABLE = (r"^  \[ N/A  \] {row} +not held as declared \(built to break {built}, "
                      r"graded {graded}\)\. The emulation of this rule was SKIPPED \(kernel "
                      r"feature missing\), and the kernel rejected one or more calls of the "
                      r"control that the rule reads \({refused}\): the validator takes it that "
                      r"this host cannot exercise the control")
    # The line beneath a BROKEN row of a mutant of a skipped rule.
    SKIP_EXPLAINS_NOTHING = (r"^ +the emulation of this rule was SKIPPED, but that does not "
                             r"explain the grade: the kernel rejected no call of the control "
                             r"that the rule reads \(it accepted each one, or the control made "
                             r"none\)$")

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # One copy with the driver for all tests: the validator writes nothing in it
        # (its build directory is under TMPDIR), and each run names its own defect.
        cls.offline = cls.class_tree()
        cls.offline.plant("validators/linux_offline_run_py.txt", cls.DRIVER)

    def canned_run(self, *scenario, report=None):
        """The validator on the canned run, with the argument of the CI step (and
        --json PATH for its machine-readable report)."""
        more = ("--json", report) if report else ()
        return self.offline.run(self.DRIVER, *scenario, "--require-audit", *more)

    def test_ci_runs_the_validator_with_require_audit(self):
        """The validator argument of these tests is the one of the validate job.
        Without --require-audit a host that cannot audit is a SKIP with exit 0."""
        self.assert_ci_runs(self.GATE, "--require-audit")

    def negatives(self, report):
        """{rule file name: its entry} of `negatives` in a --json report: for each
        rule of MANIFEST, the built controls that are live, and a status."""
        with open(report, encoding="utf-8") as fh:
            return {os.path.basename(row["rule"]): row for row in json.load(fh)["negatives"]}

    @staticmethod
    def row_label(control):
        """The start of the validator's label for a control that the driver names
        `SRC` (a mutant) or `ATOMIC as NAME` (a re-run under an allowlisted name)."""
        src, _, name = control.partition(" as ")
        return os.path.basename(src) + (f" as '{name}'" if name else "") + " -> "

    def control_row(self, report, control):
        """The row of one built control in a --json report."""
        with open(report, encoding="utf-8") as fh:
            rows = [row for row in json.load(fh)["controls"]
                    if row["control"].startswith(self.row_label(control))]
        self.assertEqual(len(rows), 1, f"{control}: one row wanted in the report")
        return rows[0]

    def graded(self, report, control):
        """What the validator read for one control, from a --json report: (the kind
        of its grade, the items that hold it, the lines that grade its nearest event
        item by item). The report holds them for a control that is held and for one
        that is broken."""
        row = self.control_row(report, control)
        return row["kind"], row["graded"], "\n".join(row["verdict"])

    def test_control_canned_run_is_accepted(self):
        """CONTROL: every atomic passes on the records of its own process tree, and
        every control holds: the no-op on each rule, each mutant, and each re-run
        under an allowlisted name. Each mutant and each re-run is held by the item
        that it declares, so each rule has a live negative control."""
        tree = self.offline
        atomics = in_source(tree, self.GATE, r'"(atomics/[^"]+\.c)"')      # one per entry
        rules = set(in_source(tree, self.GATE, r'"(detections/sigma/[^"]+\.yml)"'))
        mutants = set(in_source(tree, self.GATE, r'"(detections/controls/[^"]+\.c)"'))
        mutants.discard(self.NOOP)
        report = tree.out("control.json")
        result = self.canned_run(report=report)
        self.assert_accepts(
            result,
            rf"^{len(atomics)} passed, 0 skipped \(kernel feature missing\), 0 failed; "
            r"0 control\(s\) broken\.$")
        self.assertEqual(len(re.findall(r"^  \[ PASS \] ", result.stdout, re.MULTILINE)),
                         len(atomics))
        with open(report, encoding="utf-8") as fh:
            controls = json.load(fh)["controls"]
        self.assertEqual({row["status"] for row in controls}, {"held"})
        # The no-op ran on every rule; its window holds its own record and one of
        # another process. It is graded (it owns a record), and it is never live.
        noop = [row for row in controls if row["control"].startswith("noop -> ")]
        self.assertEqual(len(noop), len(rules))
        self.assertEqual({row["detail"] for row in noop},
                         {"no hit from the stimulus (2 events in window)"})
        self.assertEqual({(row["kind"], row["live"]) for row in noop}, {("baseline", False)})
        # Each mutant and each allowlisted re-run holds for the reason it is built
        # for, and so it is live.
        built = [row for row in controls if row not in noop]
        stimuli = {row["control"].split(" -> ")[0] for row in built}
        for mutant in sorted(mutants):
            self.assertIn(os.path.basename(mutant), stimuli)
        self.assertIn("afinet_raw_socket_behavioral.c as 'ping'", stimuli)
        for row in built:
            self.assertEqual(sorted(row["graded"]), sorted(row["expected"]), row["control"])
            self.assertTrue(row["expected"], row["control"])
            self.assertIs(row["live"], True, row["control"])
        # Each rule has a live negative control, and it is one of those rows.
        negatives = self.negatives(report)
        self.assertEqual(set(negatives), {os.path.basename(rule) for rule in rules})
        labels = {row["control"] for row in built}
        for name, entry in sorted(negatives.items()):
            self.assertEqual(entry["status"], "live", name)
            self.assertTrue(entry["live"], name)
            self.assertLessEqual(set(entry["live"]), labels, name)
            for label in entry["live"]:
                self.assertTrue(label.endswith(f" -> {name}"), label)
        self.assert_saw(result, r"^Live negative control \(a mutant or a re-run that is held as "
                                rf"declared\): {len(rules)} of {len(rules)} rule\(s\)\.$")

    def test_rejects_detection_fired_by_another_process(self):
        """Definition of done 1 (fires on its own emulation). The records that fire
        afinet_raw_socket.yml are in the window, but they carry the pid of another
        process: the atomic's own process tree produced nothing."""
        result = self.canned_run("--foreign", "atomics/T1040/src/afinet_raw_socket_behavioral.c")
        self.assert_rejects(
            result,
            r"^  \[ FAIL \] afinet_raw_socket\.yml +no hit from the stimulus "
            r"\(2 events in window\)$",
            exit_code=1)
        self.assert_saw(result, r"^\d+ passed, 0 skipped \(kernel feature missing\), 1 failed; "
                                r"0 control\(s\) broken\.$")
        # The rule itself matches the foreign record: only the process tree rejects it.
        self.assert_saw(result, r"closest event in the whole window \(NOT from the stimulus "
                                r"tree\):")

    def test_rejects_mutant_control_that_made_no_audited_syscall(self):
        """A control whose process tree made no audited syscall proves nothing (a
        mutant that crashes before its first syscall). detections/README.md: it
        counts as a broken control and fails the run."""
        result = self.canned_run("--vacuous", "detections/controls/afinet_stream_socket.c")
        self.assert_rejects(
            result,
            r"^  \[BROKEN\] afinet_stream_socket\.c -> afinet_raw_socket\.yml +vacuous: the "
            r"control made no audited syscall$",
            exit_code=1)
        self.assert_saw(result, r"^\d+ passed, 0 skipped \(kernel feature missing\), 0 failed; "
                                r"1 control\(s\) broken\.$")

    def test_rejects_atomic_whose_syscalls_the_kernel_rejected(self):
        """Definition of done 1 (fires). The logic of afinet_raw_socket.yml matches the
        atomic's own record, but the kernel rejected the syscall (success=no, EPERM).
        That is an attempt, not an execution: it does not prove the detection."""
        result = self.canned_run("--rejected", "atomics/T1040/src/afinet_raw_socket_behavioral.c")
        self.assert_rejects(
            result,
            r"^  \[ FAIL \] afinet_raw_socket\.yml +fired only on syscalls the kernel rejected "
            r"\(socket: EPERM\): an attempt, not an execution$",
            exit_code=1)
        self.assert_saw(result, r"^\d+ passed, 0 skipped \(kernel feature missing\), 1 failed; "
                                r"0 control\(s\) broken\.$")
        # The rejected record is the stimulus's own: only the success gate fails it.
        self.assert_saw(result, r"^ +audited syscalls from the tree: socket x1 \(EPERM\)$")

    def test_rejects_mutant_control_that_fires_the_rule(self):
        """Definition of done 2 (stays quiet). The process tree of a mutant makes the
        events of the attack itself: the rule fires on its own negative control, so
        the control is broken."""
        result = self.canned_run("--fires", "detections/controls/afinet_stream_socket.c")
        self.assert_rejects(
            result,
            r"^  \[BROKEN\] afinet_stream_socket\.c -> afinet_raw_socket\.yml +passed: the a1 "
            r"\(SOCK_RAW\) argument constraint was not enforced$",
            exit_code=1)
        self.assert_saw(result, r"^\d+ passed, 0 skipped \(kernel feature missing\), 0 failed; "
                                r"1 control\(s\) broken\.$")

    def test_rejects_allowlisted_rerun_that_fires_the_rule(self):
        """Definition of done 2 (stays quiet). The atomic runs again under a name of
        the rule's allowlist (`ping`), and its records still fire the rule: the
        allowlist filter does not suppress what it is written to suppress."""
        result = self.canned_run("--fires",
                                 "atomics/T1040/src/afinet_raw_socket_behavioral.c as ping")
        self.assert_rejects(
            result,
            r"^  \[BROKEN\] afinet_raw_socket_behavioral\.c as 'ping' -> afinet_raw_socket\.yml "
            r"+passed: the allowlist filter did not suppress an allowlisted process$",
            exit_code=1)
        self.assert_saw(result, r"^\d+ passed, 0 skipped \(kernel feature missing\), 0 failed; "
                                r"1 control\(s\) broken\.$")

    def test_rejects_host_that_cannot_audit(self):
        """With --require-audit (the CI argument) a host where auditd does not run
        fails. Without the argument the validator prints SKIP and exits 0."""
        result = self.canned_run("--no-audit", "auditd is not running")
        self.assert_rejects(
            result,
            r"^ERROR: audit validation unavailable \(auditd is not running\) and "
            r"--require-audit set\.$",
            exit_code=1)
        self.assertNotIn("[ PASS ]", result.stdout)

    def test_rejects_noop_control_that_made_no_audited_syscall(self):
        """The no-op is graded for vacuity as the mutants are. A no-op whose process
        tree made no audited syscall is a broken control, and the run fails. (Until
        roadmap item R2b this was the known gap linux-noop-control-vacuous: the
        validator did not grade the no-op, and the real noop.c made no audited
        syscall.)"""
        report = self.offline.out("noop-vacuous.json")
        result = self.canned_run("--vacuous", self.NOOP, report=report)
        # The validator read the canned no-op: on every rule, its window holds only
        # the record of the other process (the control run has 2 events there).
        with open(report, encoding="utf-8") as fh:
            rows = [row for row in json.load(fh)["controls"]
                    if row["control"].startswith("noop -> ")]
        rules = set(in_source(self.offline, self.GATE, r'"(detections/sigma/[^"]+\.yml)"'))
        self.assertEqual(len(rows), len(rules))
        self.assertEqual({row["detail"] for row in rows},
                         {"no hit from the stimulus (1 events in window)"})
        self.assert_rejects(result, r"^  \[BROKEN\] noop -> \S+\.yml +vacuous", exit_code=1)
        # One defect: the no-op row of each rule is broken, and no other row is.
        self.assertEqual({row["status"] for row in rows}, {"BROKEN"})
        self.assertEqual(len(re.findall(self.BROKEN_ROW, result.stdout, re.MULTILINE)),
                         len(rules))

    def test_rejects_rule_that_has_no_built_control(self):
        """Definition of done 2 (stays quiet). Each rule of MANIFEST needs a live
        negative control: a mutant or a re-run that is held by the item it declares.
        The no-op does not count. The planted validator has no CONTROLS row for
        afxdp_socket.yml, and that rule has no allowlist to re-run (the state of seven
        rules before roadmap item R2b)."""
        tree = self.tree()
        tree.plant("validators/linux_offline_run_py.txt", self.DRIVER)

        def without_the_row(text):
            # BAD: the row of CONTROLS for afxdp_socket.yml is gone.
            text, found = re.subn(r'    \("detections/sigma/T1040/afxdp_socket\.yml",\n'
                                  r'     "detections/controls/afxdp_netlink_socket\.c", .*?\]\),\n',
                                  "", text, flags=re.DOTALL)
            self.assertEqual(found, 1, "the CONTROLS row of afxdp_socket.yml was not found")
            return text

        tree.edit(self.GATE, without_the_row)
        report = tree.out("no-control.json")
        result = tree.run(self.DRIVER, "--require-audit", "--json", report)
        # The validator read the rule (its atomic passes and the no-op holds on it),
        # and it ran no built control for it.
        self.assert_saw(result, r"^  \[ PASS \] afxdp_socket\.yml ")
        self.assert_saw(result, r"^  \[ held \] noop -> afxdp_socket\.yml ")
        with open(report, encoding="utf-8") as fh:
            rows = [row for row in json.load(fh)["controls"]
                    if row["rule"].endswith("/afxdp_socket.yml")]
        self.assertEqual([row["control"] for row in rows], ["noop -> afxdp_socket.yml"])
        self.assert_rejects(
            result,
            r"^  \[BROKEN\] afxdp_socket\.yml +no live negative control: no control is built "
            r"for this rule ", exit_code=1)
        self.assert_saw(result, self.SUMMARY.format(passed=r"\d+", skipped=0, broken=1))
        self.assertEqual(len(re.findall(self.BROKEN_ROW, result.stdout, re.MULTILINE)), 1)
        self.assertEqual(self.negatives(report)["afxdp_socket.yml"],
                         {"rule": "detections/sigma/T1040/afxdp_socket.yml",
                          "status": "BROKEN", "live": []})

    def test_rejects_wrong_argument_control_that_no_longer_reaches_its_rule(self):
        """Definition of done 2 (stays quiet). The only built control of
        ptrace_traceme.yml does not make its ptrace call: its one record is far from
        the rule. The rule stays quiet, but not for the reason that the control
        declares (the a0 item), so the control is broken and the rule has no live
        negative control. Before roadmap item R2b the validator printed a WARNING
        for such a control and passed."""
        report = self.offline.out("distant-only-control.json")
        result = self.canned_run("--distant", self.PTRACE, report=report)
        # The validator read the planted record: an ioctl call, not a ptrace call.
        kind, items, nearest = self.graded(report, self.PTRACE)
        self.assertEqual((kind, items), ("distant", []))
        self.assertRegex(nearest,
                         r"(?m)^ +no +syscall +syscall='ioctl' +\(rule wants: 'ptrace'\)$")
        self.assert_rejects(
            result,
            r"^  \[BROKEN\] ptrace_attach_child\.c -> ptrace_traceme\.yml +not held as "
            r"declared: built to break ptrace_traceme\.a0, but graded distant$", exit_code=1)
        self.assert_saw(result, self.SUMMARY.format(passed=r"\d+", skipped=0, broken=1))
        self.assertEqual(len(re.findall(self.BROKEN_ROW, result.stdout, re.MULTILINE)), 1)
        self.assertEqual(self.negatives(report)["ptrace_traceme.yml"]["live"], [])
        self.assertEqual(self.negatives(report)["ptrace_traceme.yml"]["status"], "BROKEN")
        self.assert_saw(result, r"^  none for ptrace_traceme\.yml: see the BROKEN row\(s\) above$")

    def test_rejects_control_held_for_another_reason_on_a_rule_with_a_second_control(self):
        """EVERY built control must be held by the item it declares, not only one for
        each rule. afinet_raw_socket.yml has two built controls. Its mutant does not
        make its SOCK_STREAM call, and the re-run as `ping` is still live: the rule
        has a live negative control, and the run fails all the same."""
        report = self.offline.out("distant-second-control.json")
        result = self.canned_run("--distant", self.AFINET, report=report)
        # The validator read the planted record: an ioctl call, not a socket call.
        kind, items, nearest = self.graded(report, self.AFINET)
        self.assertEqual((kind, items), ("distant", []))
        self.assertRegex(nearest,
                         r"(?m)^ +no +syscall +syscall='ioctl' +\(rule wants: 'socket'\)$")
        self.assert_rejects(
            result,
            r"^  \[BROKEN\] afinet_stream_socket\.c -> afinet_raw_socket\.yml +not held as "
            r"declared: built to break afinet_raw_socket\.a1, but graded distant$", exit_code=1)
        self.assert_saw(result, self.SUMMARY.format(passed=r"\d+", skipped=0, broken=1))
        self.assertEqual(len(re.findall(self.BROKEN_ROW, result.stdout, re.MULTILINE)), 1)
        # A verdict for each rule alone would pass: the rule keeps a live control.
        self.assertEqual(self.negatives(report)["afinet_raw_socket.yml"],
                         {"rule": "detections/sigma/T1040/afinet_raw_socket.yml",
                          "status": "live",
                          "live": ["afinet_raw_socket_behavioral.c as 'ping' -> "
                                   "afinet_raw_socket.yml"]})

    def test_rejects_correlation_control_that_lost_its_wrong_argument_call(self):
        """A mutant of a correlation declares one argument item of one base
        (`base:<name>/<item>`). The control of copyfail_af_alg_authencesn.yml makes
        no socket call: its splice alone leaves the AF_ALG base missing, so the rule
        stays quiet, but no call of the control is one argument away from that
        base. The control is not held by the a0 item that it declares."""
        report = self.offline.out("correlation-without-socket.json")
        result = self.canned_run("--without", self.COPYFAIL, "socket", report=report)
        # The validator read the planted records: the splice, and no socket call.
        kind, items, nearest = self.graded(report, self.COPYFAIL)
        self.assertEqual((kind, items), ("near-miss", ["base:copyfail_af_alg_socket"]))
        self.assertRegex(nearest, r"(?m)^ +\+ base:copyfail_splice matched 1 event\(s\)")
        self.assertRegex(nearest, r"(?m)^ +- base:copyfail_af_alg_socket matched 0 event\(s\)$")
        self.assertRegex(nearest,
                         r"(?m)^ +no +syscall +syscall='splice' +\(rule wants: 'socket'\)$")
        self.assert_rejects(
            result,
            r"^  \[BROKEN\] copyfail_unix_socket_splice\.c -> copyfail_af_alg_authencesn\.yml "
            r"+not held as declared: built to break "
            r"base:copyfail_af_alg_socket/af_alg_socket\.a0, but graded "
            r"base:copyfail_af_alg_socket$", exit_code=1)
        self.assert_saw(result, self.SUMMARY.format(passed=r"\d+", skipped=0, broken=1))
        self.assertEqual(len(re.findall(self.BROKEN_ROW, result.stdout, re.MULTILINE)), 1)

    def test_rejects_built_control_that_cannot_be_graded(self):
        """The grade of a built control is a verdict, not an explanation. In the
        planted tree the grader (sigma_explain.py) does not load. The detections pass
        as before, but nothing shows that a mutant or a re-run is held by the item it
        declares, so each one that an item of its rule must hold is broken. The
        controls that the success gate holds need no grader, and the no-op needs
        none."""
        tree = self.tree()
        tree.plant("validators/linux_offline_run_py.txt", self.DRIVER)
        # BAD: the module that grades the controls fails at import.
        tree.write("detections/sigma_explain.py",
                   "raise ImportError('planted: the grader does not load')\n")
        atomics = in_source(tree, self.GATE, r'"(atomics/[^"]+\.c)"')
        report = tree.out("no-grader.json")
        result = tree.run(self.DRIVER, "--require-audit", "--json", report)
        self.assert_saw(result, r"^\[diag\] sigma_explain failed to import \(ImportError: "
                                r"planted: the grader does not load\)")
        self.assert_rejects(
            result,
            r"^  \[BROKEN\] afinet_stream_socket\.c -> afinet_raw_socket\.yml +not graded: "
            r"nothing shows that the control is held as declared$", exit_code=1)
        with open(report, encoding="utf-8") as fh:
            controls = json.load(fh)["controls"]
        by_item = [row for row in controls if row["expected"] not in (None, ["success"])]
        others = [row for row in controls if row not in by_item]
        self.assertGreater(len(by_item), 10)
        self.assertGreater(len(others), 15)
        self.assertEqual({row["status"] for row in by_item}, {"BROKEN"})
        self.assertEqual({row["kind"] for row in by_item}, {"not graded"})
        self.assertEqual({row["status"] for row in others}, {"held"})
        self.assert_saw(result, self.SUMMARY.format(passed=len(atomics), skipped=0,
                                                    broken=len(by_item)))

    def test_rejects_correlation_control_whose_wrong_argument_call_is_in_another_pid(self):
        """`base:<name>/<item>` means more than a call that misses the base by that
        item: the call must be in the group of the other calls. The control of
        copyfail_af_alg_authencesn.yml makes its AF_UNIX socket call in a child
        process and its splice in the parent. The correlation groups by pid, so the
        rule would stay quiet with an AF_ALG socket in that child too: the a0 item
        is not what holds the control."""
        report = self.offline.out("correlation-split.json")
        result = self.canned_run("--split", self.COPYFAIL, "socket", report=report)
        # The validator read the planted records: the socket call is in the window
        # (3 events, as in the control run) and it misses the base by a0 alone.
        row = self.control_row(report, self.COPYFAIL)
        self.assertEqual(row["detail"], "no hit from the stimulus (3 events in window)")
        kind, items, nearest = self.graded(report, self.COPYFAIL)
        self.assertEqual((kind, items), ("near-miss", ["base:copyfail_af_alg_socket"]))
        self.assertRegex(nearest, r"(?m)^ +nearest event #0 for base:copyfail_af_alg_socket "
                                  r"\(near-miss, one flip: af_alg_socket\.a0\):$")
        self.assertRegex(nearest, r"(?m)^ +yes +syscall +syscall='socket'$")
        self.assert_rejects(
            result,
            r"^  \[BROKEN\] copyfail_unix_socket_splice\.c -> copyfail_af_alg_authencesn\.yml "
            r"+not held as declared: built to break "
            r"base:copyfail_af_alg_socket/af_alg_socket\.a0, but graded "
            r"base:copyfail_af_alg_socket$", exit_code=1)
        self.assert_saw(result, self.SUMMARY.format(passed=r"\d+", skipped=0, broken=1))
        self.assertEqual(len(re.findall(self.BROKEN_ROW, result.stdout, re.MULTILINE)), 1)

    def test_rejects_correlation_control_whose_wrong_argument_call_is_outside_the_window(self):
        """The same for the time window. The control of copyfail_af_alg_authencesn.yml
        makes its AF_UNIX socket call 60 s after its splice, and the correlation has
        a window of 5 s: the rule would stay quiet with an AF_ALG socket at that
        time too."""
        report = self.offline.out("correlation-late.json")
        result = self.canned_run("--late", self.COPYFAIL, "socket", report=report)
        row = self.control_row(report, self.COPYFAIL)
        self.assertEqual(row["detail"], "no hit from the stimulus (3 events in window)")
        kind, items, nearest = self.graded(report, self.COPYFAIL)
        self.assertEqual((kind, items), ("near-miss", ["base:copyfail_af_alg_socket"]))
        self.assertRegex(nearest, r"(?m)^ +nearest event #0 for base:copyfail_af_alg_socket "
                                  r"\(near-miss, one flip: af_alg_socket\.a0\):$")
        self.assert_rejects(
            result,
            r"^  \[BROKEN\] copyfail_unix_socket_splice\.c -> copyfail_af_alg_authencesn\.yml "
            r"+not held as declared: built to break "
            r"base:copyfail_af_alg_socket/af_alg_socket\.a0, but graded "
            r"base:copyfail_af_alg_socket$", exit_code=1)
        self.assert_saw(result, self.SUMMARY.format(passed=r"\d+", skipped=0, broken=1))
        self.assertEqual(len(re.findall(self.BROKEN_ROW, result.stdout, re.MULTILINE)), 1)

    def test_rejects_rerun_under_an_allowlisted_name_that_is_not_held_as_declared(self):
        """A re-run under an allowlisted name declares the allowlist filter
        (`<block>.comm`), and it must be held by that filter, as a mutant by its
        item. The re-run of the atomic of setns_namespace_join.yml as `runc` does not
        make its setns call. The rule stays quiet, but the filter is not what holds
        the process. That re-run is the only built control of the rule, so the rule
        has no live negative control."""
        report = self.offline.out("distant-rerun.json")
        result = self.canned_run("--distant", self.SETNS_RERUN, report=report)
        # The validator read the planted record: an ioctl call under the name `runc`.
        row = self.control_row(report, self.SETNS_RERUN)
        self.assertEqual(row["expected"], ["runtime_processes.comm"])
        kind, items, nearest = self.graded(report, self.SETNS_RERUN)
        self.assertEqual((kind, items), ("distant", []))
        self.assertRegex(nearest,
                         r"(?m)^ +no +syscall +syscall='ioctl' +\(rule wants: 'setns'\)$")
        self.assertRegex(nearest, r"(?m)^ +yes +comm +comm='runc' +\(rule wants: ")
        # The rule has no other built control.
        with open(report, encoding="utf-8") as fh:
            built = [other["control"] for other in json.load(fh)["controls"]
                     if other["rule"].endswith("/setns_namespace_join.yml")
                     and other["expected"] is not None]
        self.assertEqual(built, [row["control"]])
        self.assert_rejects(
            result,
            r"^  \[BROKEN\] setns_namespace_join_behavioral\.c as 'runc' -> "
            r"setns_namespace_join\.yml +not held as declared: built to break "
            r"runtime_processes\.comm, but graded distant$", exit_code=1)
        self.assert_saw(result, self.SUMMARY.format(passed=r"\d+", skipped=0, broken=1))
        self.assertEqual(len(re.findall(self.BROKEN_ROW, result.stdout, re.MULTILINE)), 1)
        self.assertEqual(self.negatives(report)["setns_namespace_join.yml"],
                         {"rule": "detections/sigma/T1611/setns_namespace_join.yml",
                          "status": "BROKEN", "live": []})

    def test_rejects_success_gate_control_that_the_success_gate_does_not_hold(self):
        """A control that declares `success` must be held by the success gate of the
        validator: the logic of its rule matches a call of the control, and the
        kernel rejected that call. The control of userfaultfd_syscall.yml does not
        make its userfaultfd call, so nothing of it reaches that gate. The rule
        reads only the name of the syscall, and the validator grades the planted
        record as a near-miss on that item, which is not what the control declares."""
        report = self.offline.out("distant-success-gate.json")
        result = self.canned_run("--distant", self.USERFAULTFD, report=report)
        row = self.control_row(report, self.USERFAULTFD)
        self.assertEqual(row["expected"], ["success"])
        # The validator read the planted record: an accepted ioctl call.
        kind, items, nearest = self.graded(report, self.USERFAULTFD)
        self.assertEqual((kind, items), ("near-miss", ["userfaultfd_syscall.syscall"]))
        self.assertRegex(nearest,
                         r"(?m)^ +no +syscall +syscall='ioctl' +\(rule wants: 'userfaultfd'\)$")
        self.assert_rejects(
            result,
            r"^  \[BROKEN\] userfaultfd_bad_flags\.c -> userfaultfd_syscall\.yml +not held as "
            r"declared: built to break success, but graded userfaultfd_syscall\.syscall$",
            exit_code=1)
        self.assert_saw(result, self.SUMMARY.format(passed=r"\d+", skipped=0, broken=1))
        self.assertEqual(len(re.findall(self.BROKEN_ROW, result.stdout, re.MULTILINE)), 1)
        self.assertEqual(self.negatives(report)["userfaultfd_syscall.yml"]["status"], "BROKEN")

    def test_rejects_each_built_control_that_does_not_make_its_calls(self):
        """No built control is held by a record that is not of its rule. For each
        mutant of CONTROLS and each re-run of the control run, in a run of its own,
        the process makes only an accepted ioctl call: a syscall that no rule of
        MANIFEST reads. Each of these runs must fail with that control BROKEN, and
        with no other row BROKEN."""
        tree = self.offline
        sources = {os.path.basename(path): path for path in in_source(
            tree, self.GATE, r'"((?:atomics|detections/controls)/[^"]+\.c)"')}
        healthy = tree.out("each-distant-healthy.json")
        self.assert_accepts(self.canned_run(report=healthy), r"0 control\(s\) broken\.$")
        with open(healthy, encoding="utf-8") as fh:
            built = [row for row in json.load(fh)["controls"] if row["expected"] is not None]
        mutants = set(in_source(tree, self.GATE, r'"(detections/controls/[^"]+\.c)"'))
        mutants.discard(self.NOOP)
        # The driver's name of each built control, from the validator's label.
        names = {}
        for row in built:
            found = re.fullmatch(r"(\S+\.c)(?: as '([^']+)')? -> \S+\.yml", row["control"])
            self.assertIsNotNone(found, row["control"])
            names[row["control"]] = (sources[found.group(1)]
                                     + (f" as {found.group(2)}" if found.group(2) else ""))
        self.assertLessEqual(mutants, set(names.values()))      # each row of CONTROLS
        self.assertGreater(len(names), len(mutants))            # and the re-runs
        runs = {label: (tree.out(f"each-distant-{number}.json"),
                        tree.start(self.DRIVER, "--distant", name, "--require-audit", "--json",
                                   tree.out(f"each-distant-{number}.json")))
                for number, (label, name) in enumerate(sorted(names.items()))}
        for row in built:
            label = row["control"]
            report, pending = runs[label]
            result = pending.result()
            with self.subTest(control=label):
                planted = self.control_row(report, names[label])
                # The validator read the planted record: it is alone in the tree of
                # the control, and no item that the control declares holds it.
                self.assertEqual(planted["detail"],
                                 "no hit from the stimulus (2 events in window)")
                self.assertIn(planted["kind"], ("distant", "trivial", "near-miss"))
                if planted["kind"] == "near-miss":      # a rule that reads only the name
                    self.assertEqual(len(planted["graded"]), 1, label)
                    self.assertTrue(planted["graded"][0].endswith(".syscall"), label)
                else:
                    self.assertEqual(planted["graded"], [], label)
                self.assertNotEqual(sorted(planted["graded"]), sorted(planted["expected"]))
                self.assert_rejects(
                    result,
                    rf"^  \[BROKEN\] {re.escape(label)} +not held as declared: built to break "
                    rf"{re.escape(', '.join(row['expected']))}, but graded ", exit_code=1)
                self.assert_saw(result, self.SUMMARY.format(passed=r"\d+", skipped=0, broken=1))
                self.assertEqual(len(re.findall(self.BROKEN_ROW, result.stdout, re.MULTILINE)),
                                 1)
                self.assertIs(planted["live"], False)

    def test_control_refused_mutant_of_a_skipped_rule_is_not_applicable(self):
        """CONTROL of the one exemption. The kernel-feature probe turns the emulation
        of ptrace_traceme.yml into a SKIP, and the kernel rejects the one call of the
        rule's mutant too (the model: Yama refuses the PTRACE_ATTACH of
        ptrace_attach_child.c). The mutant is not held as declared, and the validator
        takes it that this host cannot exercise it: its row is N/A, with the reason,
        and the run passes. The two CONTROLs below are mutants of which the kernel
        rejects one call and accepts another. The rejection tests below them hold
        the limits of the exemption."""
        atomics = in_source(self.offline, self.GATE, r'"(atomics/[^"]+\.c)"')
        report = self.offline.out("skipped-rule.json")
        result = self.canned_run("--missing", self.PTRACE_ATOMIC, "--refused", self.PTRACE,
                                 report=report)
        self.assert_accepts(result, self.SUMMARY.format(passed=len(atomics) - 1, skipped=1,
                                                        broken=0))
        self.assert_saw(result, r"^  \[ SKIP \] ptrace_traceme\.yml +the kernel lacks the feature "
                                r"\(canned\)$")
        self.assert_saw(result, self.NOT_APPLICABLE.format(
            row=r"ptrace_attach_child\.c -> ptrace_traceme\.yml", built=r"ptrace_traceme\.a0",
            graded="all rejected", refused="ptrace: EPERM") + "$")
        self.assertNotRegex(result.stdout, re.compile(self.BROKEN_ROW, re.MULTILINE))
        self.assertEqual(self.control_row(report, self.PTRACE)["refused"], ["ptrace: EPERM"])
        self.assertEqual(self.negatives(report)["ptrace_traceme.yml"]["status"], "N/A")
        # The exemption is for that rule only: every other rule keeps its live control.
        self.assertEqual({name for name, entry in self.negatives(report).items()
                          if entry["status"] != "live"}, {"ptrace_traceme.yml"})

    def test_control_mutant_of_a_skipped_rule_with_one_rejected_call_is_not_applicable(self):
        """CONTROL. One rejected call of the rule is sufficient for the exemption.
        The model is a host with vm.memfd_noexec = 2. The probe turns the emulation
        of memfd_create_execveat.yml into a SKIP. The kernel accepts the memfd_create
        of the rule's mutant (memfd_fexecve_in_child.c) and rejects its execveat, in
        the forked child; the rule reads both syscalls. The mutant is not held by the
        group-by that it declares. Its row is N/A, the line beneath the row names the
        rejected call, and the run passes. (At commit db11636 one accepted call of
        the rule refused the exemption: this row was BROKEN, and the run failed on a
        host where the rule is not applicable. The canned rejection of the driver is
        EPERM; on that host the errno is EACCES.)"""
        atomics = in_source(self.offline, self.GATE, r'"(atomics/[^"]+\.c)"')
        report = self.offline.out("skipped-memfd.json")
        result = self.canned_run("--missing", self.MEMFD_ATOMIC, "--refused", self.MEMFD,
                                 "execveat", report=report)
        # The validator read the planted records: the accepted memfd_create matches
        # its base, and the rejected execveat is the one refused call.
        row = self.control_row(report, self.MEMFD)
        self.assertEqual(row["expected"], ["group-by"])
        self.assertEqual((row["kind"], row["graded"]), ("near-miss", ["base:memfd_exec_execveat"]))
        self.assertEqual(row["refused"], ["execveat: EPERM"])
        self.assertRegex("\n".join(row["verdict"]),
                         r"(?m)^ +\+ base:memfd_exec_memfd_create matched 1 event\(s\)")
        self.assertEqual((row["status"], row["live"]), ("N/A", False))
        self.assert_accepts(result, self.SUMMARY.format(passed=len(atomics) - 1, skipped=1,
                                                        broken=0))
        self.assert_saw(result, r"^  \[ SKIP \] memfd_create_execveat\.yml +the kernel lacks the "
                                r"feature \(canned\)$")
        # The row, and the line beneath it.
        self.assert_saw(result, self.NOT_APPLICABLE.format(
            row=r"memfd_fexecve_in_child\.c -> memfd_create_execveat\.yml", built="group-by",
            graded="base:memfd_exec_execveat", refused="execveat: EPERM")
            + r"\n +the rule stayed quiet, but not for the declared reason: near-miss on "
              r"base:memfd_exec_execveat \(rejected syscalls not graded: execveat: EPERM\)$")
        self.assertNotRegex(result.stdout, re.compile(self.BROKEN_ROW, re.MULTILINE))
        self.assertNotIn("does not explain the grade", result.stdout)
        self.assertEqual(self.negatives(report)["memfd_create_execveat.yml"],
                         {"rule": "detections/sigma/T1620/memfd_create_execveat.yml",
                          "status": "N/A", "live": []})
        self.assert_saw(result, r"^  none for memfd_create_execveat\.yml: not applicable on this "
                                r"host ")
        # The exemption is for that rule only: every other rule keeps its live control.
        self.assertEqual({name for name, entry in self.negatives(report).items()
                          if entry["status"] != "live"}, {"memfd_create_execveat.yml"})

    def test_control_partly_refused_mutant_of_a_skipped_rule_is_not_applicable(self):
        """CONTROL. The same for a mutant that makes its calls in one pid. The
        emulation of dirtyfrag_xfrm_unshare_netlink.yml is SKIPPED (no NETLINK_XFRM).
        The kernel rejects the unshare calls of the rule's mutant and accepts its
        NETLINK_ROUTE socket call. The mutant is not held by the a2 item that it
        declares, and one of its rule calls is rejected: its row is N/A, and the run
        passes. (At commit db11636 this row was BROKEN.)"""
        atomics = in_source(self.offline, self.GATE, r'"(atomics/[^"]+\.c)"')
        report = self.offline.out("skipped-partly-refused.json")
        result = self.canned_run("--missing", self.DIRTYFRAG_ATOMIC, "--refused",
                                 self.DIRTYFRAG, "unshare", report=report)
        # The validator read the planted records: a rejected unshare, an accepted socket.
        row = self.control_row(report, self.DIRTYFRAG)
        self.assertEqual(row["refused"], ["unshare: EPERM"])
        self.assertEqual((row["kind"], row["graded"]), ("trivial", []))
        self.assertRegex(row["explanation"][0], r"\(rejected syscalls not graded: unshare: "
                                                r"EPERM\)$")
        self.assertRegex("\n".join(row["verdict"]), r"(?m)^ +yes +syscall +syscall='socket'$")
        self.assert_accepts(result, self.SUMMARY.format(passed=len(atomics) - 1, skipped=1,
                                                        broken=0))
        self.assert_saw(result, r"^  \[ SKIP \] dirtyfrag_xfrm_unshare_netlink\.yml +the kernel "
                                r"lacks the feature \(canned\)$")
        self.assert_saw(result, self.NOT_APPLICABLE.format(
            row=r"dirtyfrag_netlink_route_socket\.c -> dirtyfrag_xfrm_unshare_netlink\.yml",
            built=r"base:dirtyfrag_xfrm_netlink_xfrm_socket/netlink_xfrm_socket\.a2",
            graded="trivial", refused="unshare: EPERM") + "$")
        self.assertNotRegex(result.stdout, re.compile(self.BROKEN_ROW, re.MULTILINE))
        self.assertEqual(
            self.negatives(report)["dirtyfrag_xfrm_unshare_netlink.yml"]["status"], "N/A")

    def skipped_and_broken(self, result, skipped, broken):
        """The run failed with one emulation SKIPPED (`skipped`: its rule file name)
        and one control BROKEN (`broken`: the row, as a regular expression)."""
        self.assert_saw(result, rf"^  \[ SKIP \] {re.escape(skipped)} +the kernel lacks the "
                                r"feature \(canned\)$")
        self.assert_rejects(result, broken, exit_code=1)
        self.assert_saw(result, self.SUMMARY.format(passed=r"\d+", skipped=1, broken=1))
        self.assertEqual(len(re.findall(self.BROKEN_ROW, result.stdout, re.MULTILINE)), 1)
        self.assertNotRegex(result.stdout, re.compile(r"^  \[ N/A  \] \S+\.c -> ", re.MULTILINE))

    def test_rejects_refused_mutant_of_a_rule_that_is_not_skipped(self):
        """The exemption is for a skipped rule only. The emulation of afxdp_socket.yml
        is SKIPPED, the emulation of ptrace_traceme.yml passes, and the kernel rejects
        the call of the mutant of ptrace_traceme.yml: the artifact of the first
        CONTROL of the exemption, on a rule that the host proves. That mutant is
        BROKEN."""
        report = self.offline.out("refused-not-skipped.json")
        result = self.canned_run("--missing", self.AFXDP_ATOMIC, "--refused", self.PTRACE,
                                 report=report)
        self.assert_saw(result, r"^  \[ PASS \] ptrace_traceme\.yml ")
        self.assertEqual(self.control_row(report, self.PTRACE)["refused"], ["ptrace: EPERM"])
        self.skipped_and_broken(
            result, "afxdp_socket.yml",
            r"^  \[BROKEN\] ptrace_attach_child\.c -> ptrace_traceme\.yml +not held as "
            r"declared: built to break ptrace_traceme\.a0, but graded all rejected$")
        self.assertEqual(self.negatives(report)["ptrace_traceme.yml"]["status"], "BROKEN")
        self.assertEqual(self.negatives(report)["afxdp_socket.yml"]["status"], "live")

    def test_rejects_vacuous_mutant_of_a_skipped_rule(self):
        """A control that left no record is BROKEN on every host, also when the
        emulation of its rule is SKIPPED: nothing shows that the kernel rejected a
        call of it."""
        result = self.canned_run("--missing", self.PTRACE_ATOMIC, "--vacuous", self.PTRACE)
        self.skipped_and_broken(
            result, "ptrace_traceme.yml",
            r"^  \[BROKEN\] ptrace_attach_child\.c -> ptrace_traceme\.yml +vacuous: the control "
            r"made no audited syscall$")

    def test_rejects_mutant_of_a_skipped_rule_that_fires_the_rule(self):
        """A control on which its rule fires is BROKEN on every host, also when the
        emulation of the rule is SKIPPED."""
        result = self.canned_run("--missing", self.PTRACE_ATOMIC, "--fires", self.PTRACE)
        self.skipped_and_broken(
            result, "ptrace_traceme.yml",
            r"^  \[BROKEN\] ptrace_attach_child\.c -> ptrace_traceme\.yml +passed: the a0 "
            r"\(PTRACE_TRACEME\) argument constraint was not enforced$")

    def test_rejects_mutant_of_a_skipped_rule_that_made_no_call_of_the_rule(self):
        """The exemption needs a call of the rule that the kernel rejected. The
        emulation of afxdp_socket.yml is SKIPPED (no AF_XDP). The mutant of that rule
        opens only an AF_NETLINK socket, which needs no AF_XDP; here it does not make
        that call, and its one call (of a syscall that the rule does not read) is
        accepted. The missing feature does not explain that, so the mutant is BROKEN.
        (At commit 95e3ddc it was N/A, and the run passed.)"""
        report = self.offline.out("skipped-not-refused.json")
        result = self.canned_run("--missing", self.AFXDP_ATOMIC, "--distant", self.AFXDP,
                                 report=report)
        row = self.control_row(report, self.AFXDP)
        self.assertEqual((row["kind"], row["graded"], row["refused"]), ("distant", [], []))
        self.skipped_and_broken(
            result, "afxdp_socket.yml",
            r"^  \[BROKEN\] afxdp_netlink_socket\.c -> afxdp_socket\.yml +not held as declared: "
            r"built to break afxdp_socket\.a0, but graded distant$")
        self.assert_saw(result, self.SKIP_EXPLAINS_NOTHING)
        self.assertEqual(self.negatives(report)["afxdp_socket.yml"]["status"], "BROKEN")

    def test_rejects_mutant_of_a_skipped_rule_whose_calls_the_kernel_accepted(self):
        """The same when the mutant makes the calls of the rule and the kernel accepts
        each one. The emulation of copyfail_af_alg_authencesn.yml is SKIPPED (no
        AF_ALG). The rule's mutant makes its AF_UNIX socket call in a child process
        and its splice in the parent, both accepted: it is not held by the a0 item
        that it declares, and the kernel rejected nothing. The mutant is BROKEN."""
        report = self.offline.out("skipped-all-accepted.json")
        result = self.canned_run("--missing", self.COPYFAIL_ATOMIC, "--split", self.COPYFAIL,
                                 "socket", report=report)
        # The validator read the planted records: the socket call misses its base by
        # a0 alone, in another pid than the splice, and no call is rejected.
        row = self.control_row(report, self.COPYFAIL)
        self.assertEqual((row["kind"], row["graded"], row["refused"]),
                         ("near-miss", ["base:copyfail_af_alg_socket"], []))
        self.assertNotIn("rejected syscalls not graded", row["explanation"][0])
        self.assertRegex("\n".join(row["verdict"]), r"(?m)^ +yes +syscall +syscall='socket'$")
        self.skipped_and_broken(
            result, "copyfail_af_alg_authencesn.yml",
            r"^  \[BROKEN\] copyfail_unix_socket_splice\.c -> copyfail_af_alg_authencesn\.yml "
            r"+not held as declared: built to break "
            r"base:copyfail_af_alg_socket/af_alg_socket\.a0, but graded "
            r"base:copyfail_af_alg_socket$")
        self.assert_saw(result, self.SKIP_EXPLAINS_NOTHING)
        self.assertEqual(
            self.negatives(report)["copyfail_af_alg_authencesn.yml"]["status"], "BROKEN")

    def test_control_rerun_uses_an_emulation_that_passed(self):
        """CONTROL. afpacket_raw_socket.yml has two emulations. The first is SKIPPED
        and the second passes: the rule is proven on this host, so its re-run under
        an allowlisted name runs, with the emulation that passed, and the rule has a
        live negative control. (At commit 95e3ddc the first emulation alone decided:
        the re-run did not run, and the rule ended as not applicable. The two
        emulations have the same kernel-feature probe in MANIFEST; the driver gives
        the canned probe to the first one only.)"""
        atomics = in_source(self.offline, self.GATE, r'"(atomics/[^"]+\.c)"')
        self.assertEqual(self.offline.read(self.GATE).count(
            '"detections/sigma/T1040/afpacket_raw_socket.yml"'), 2)
        report = self.offline.out("second-emulation.json")
        result = self.canned_run("--missing", self.AFPACKET_FIRST, report=report)
        self.assert_accepts(result, self.SUMMARY.format(passed=len(atomics) - 1, skipped=1,
                                                        broken=0))
        with open(report, encoding="utf-8") as fh:
            results = [(row["atomic"], row["status"]) for row in json.load(fh)["results"]
                       if row["rule"].endswith("/afpacket_raw_socket.yml")]
        self.assertEqual(results, [(self.AFPACKET_FIRST, "SKIP"), (self.AFPACKET_SECOND, "PASS")])
        rerun = self.control_row(report, self.AFPACKET_SECOND + " as tcpdump")
        self.assertEqual((rerun["status"], rerun["live"], rerun["graded"]),
                         ("held", True, ["sniffer_processes.comm"]))
        self.assertNotRegex(result.stdout, re.compile(r"^  \[ N/A  \] ", re.MULTILINE))
        self.assertEqual(self.negatives(report)["afpacket_raw_socket.yml"],
                         {"rule": "detections/sigma/T1040/afpacket_raw_socket.yml",
                          "status": "live", "live": [rerun["control"]]})

    def test_rejects_refused_rerun_of_a_rule_with_one_skipped_emulation(self):
        """A rule is skipped only when EVERY emulation of it is SKIPPED. The first
        emulation of afpacket_raw_socket.yml is SKIPPED and the second passes, and the
        kernel rejects the socket call of the re-run as `tcpdump`. The rule is proven
        on this host, so the exemption does not apply: the re-run is BROKEN."""
        report = self.offline.out("second-emulation-refused.json")
        result = self.canned_run("--missing", self.AFPACKET_FIRST, "--refused",
                                 self.AFPACKET_SECOND + " as tcpdump", report=report)
        self.assert_saw(result, r"^  \[ PASS \] afpacket_raw_socket\.yml ")
        rerun = self.control_row(report, self.AFPACKET_SECOND + " as tcpdump")
        self.assertEqual(rerun["refused"], ["socket: EPERM"])
        self.skipped_and_broken(
            result, "afpacket_raw_socket.yml",
            r"^  \[BROKEN\] afpacket_mmap_ring_behavioral\.c as 'tcpdump' -> "
            r"afpacket_raw_socket\.yml +not held as declared: built to break "
            r"sniffer_processes\.comm, but graded all rejected$")
        self.assertEqual(self.negatives(report)["afpacket_raw_socket.yml"]["status"], "BROKEN")

    # control_row() with one control that no item of its rule holds (grade []), and
    # the declaration that the test gives. Prints the status, the detail and `live`.
    CONTROL_ROW = (
        "import json, sys\n"
        "sys.path.insert(0, 'detections')\n"
        "import validate_detections as v\n"
        "info = {'control': 'c -> r', 'rule': 'r', 'judge': 'FAIL', 'graded': json.loads("
        "sys.argv[2]), 'expected': json.loads(sys.argv[1]), 'kind': 'distant', 'grade': "
        "'distant', 'verdict': [], 'explanation': []}\n"
        "row = v.control_row('c -> r', 'no hit', 'meaning', info, set())\n"
        "print(json.dumps([row[0], row[2], info['live']]))\n")

    def test_control_row_never_holds_a_control_that_declares_nothing(self):
        """The second barrier against an empty declaration. The check of the CONTROLS
        table refuses such a row before a stimulus runs, so no run of the validator
        reaches control_row() with it; the test calls the function. A control that no
        item of its rule holds has the grade [], which is equal to an empty
        declaration: the function must say BROKEN, not `held`."""
        def row(expected, graded):
            result = self.offline.run_python(self.CONTROL_ROW, json.dumps(expected),
                                             json.dumps(graded))
            self.assertEqual((result.returncode, result.stderr), (0, ""), result.describe())
            return json.loads(result.stdout)

        # CONTROL of the snippet: a declaration that is equal to the grade is held.
        self.assertEqual(row(["x.a0"], ["x.a0"]), ["held", "no hit", True])
        self.assertEqual(row(["x.a0"], [])[0], "BROKEN")
        self.assertEqual(row([], []), ["BROKEN", "declares nothing: a built control must "
                                                 "declare what holds it", False])

    # ending() for one exit code and one stderr text, then control_row() for a control
    # that is held as declared and that ended so. Prints the line of ending(), the
    # status and `live` as JSON, then the row as the validator prints it.
    ENDING_ROW = (
        "import json, sys\n"
        "sys.path.insert(0, 'detections')\n"
        "import validate_detections as v\n"
        "ended = v.ending(*json.loads(sys.argv[1]))\n"
        "info = {'control': 'c -> r', 'rule': 'r', 'judge': 'FAIL', 'graded': ['x.a0'], "
        "'expected': ['x.a0'], 'kind': 'near-miss', 'grade': 'near-miss on x.a0', 'verdict': [], "
        "'explanation': [], 'ended': ended}\n"
        "row = v.control_row('c -> r', 'no hit', 'meaning', info, set())\n"
        "print(json.dumps([ended, row[0], info['live']]))\n"
        "v.print_table('Controls:', [row])\n")

    def test_control_row_shows_how_the_control_process_ended(self):
        """Beneath the row of a control, the report shows the exit code of its process
        (when that is not 0) and its last stderr line, for the reader. The canned
        run() of the driver gives no ending, so no run of the validator here prints
        that line; the test calls ending() and control_row(), and prints the row with
        print_table(). The line changes no verdict: the control of the snippet is held
        as declared with exit code 1 too, and when a signal ended it."""
        def row(code, stderr):
            result = self.offline.run_python(self.ENDING_ROW, json.dumps([code, stderr]))
            self.assertEqual((result.returncode, result.stderr), (0, ""), result.describe())
            first, _, table = result.stdout.partition("\n")
            return json.loads(first), table

        # The exit code, and the last line of two stderr lines.
        last = "ptrace(PTRACE_ATTACH): Operation not permitted"
        summary, table = row(1, f"the first line\n{last}\n")
        self.assertEqual(summary, [f"exit code 1; stderr: {last}", "held", True])
        self.assertRegex(table, r"(?m)^  \[ held \] c -> r  no hit\n"
                                r" +held: near-miss on x\.a0\n"
                                r" +the control process: exit code 1; stderr: "
                                + re.escape(last) + "$")
        self.assertNotIn("the first line", table)
        # A signal, and no stderr.
        summary, table = row(-9, "")
        self.assertEqual(summary, ["ended by signal 9", "held", True])
        self.assertRegex(table, r"(?m)^ +the control process: ended by signal 9$")
        # Exit code 0 with a stderr line: only that line.
        summary, table = row(0, "a warning\n")
        self.assertEqual(summary, ["stderr: a warning", "held", True])
        self.assertRegex(table, r"(?m)^ +the control process: stderr: a warning$")
        # CONTROL of the snippet: exit code 0 and no stderr give no such line.
        summary, table = row(0, "")
        self.assertEqual(summary, ["", "held", True])
        self.assertRegex(table, r"(?m)^  \[ held \] c -> r  no hit\n +held: near-miss on x\.a0$")
        self.assertNotIn("the control process", table)

    # refused_calls() on the records of one process tree (pid 10 and its child 11).
    # The arguments: the syscalls that the rule reads, and the records. Each record
    # is [syscall, pid, exit]. An exit below 0 is a call that the kernel rejected:
    # -1 is EPERM, -13 is EACCES.
    REFUSED_CALLS = (
        "import json, sys\n"
        "sys.path.insert(0, 'detections')\n"
        "import validate_detections as v\n"
        "events = [{'syscall': name, 'pid': pid, 'ppid': pid - 1, 'success': 'yes' if code >= 0 "
        "else 'no', 'exit': str(code)} for name, pid, code in json.loads(sys.argv[2])]\n"
        "print(json.dumps(v.refused_calls(set(json.loads(sys.argv[1])), events, "
        "v.process_tree(10, events))))\n")

    def test_exemption_reads_only_the_calls_of_the_rule(self):
        """The exemption for a skipped rule asks one question of a mutant: did the
        kernel reject one or more of the calls that the mutant made and that the rule
        reads? refused_calls() gives those calls. No canned control makes an audited
        call that its rule does not read, and the rejection of the driver is always
        EPERM, so the driver cannot plant these states; the test calls the function.
        One rejected call of the rule is sufficient: an accepted call of the rule
        does not change the answer, and an accepted call of another syscall does not
        change it. With no rejected call of the rule in the process tree, the answer
        is `no`."""
        def refused(reads, *records):
            result = self.offline.run_python(self.REFUSED_CALLS, json.dumps(reads),
                                             json.dumps(records))
            self.assertEqual((result.returncode, result.stderr), (0, ""), result.describe())
            return json.loads(result.stdout)

        ptrace = ["ptrace"]
        self.assertEqual(refused(ptrace, ["ptrace", 10, -1]), ["ptrace: EPERM"])
        # An accepted ioctl, which the rule does not read, in the same tree.
        self.assertEqual(refused(ptrace, ["ptrace", 10, -1], ["ioctl", 10, 0]),
                         ["ptrace: EPERM"])
        # One call of the rule is rejected and one is accepted (in a child of the
        # stimulus): yes. (At commit db11636: no.)
        self.assertEqual(refused(ptrace, ["ptrace", 10, -1], ["ptrace", 11, 0]),
                         ["ptrace: EPERM"])
        # The memfd model: an accepted memfd_create, and a rejected execveat in the
        # child. The rule reads both.
        memfd = ["memfd_create", "execveat"]
        self.assertEqual(refused(memfd, ["memfd_create", 10, 4], ["execveat", 11, -13]),
                         ["execveat: EACCES"])
        # Each pair of syscall and errno is named once, in sorted order.
        self.assertEqual(refused(memfd, ["memfd_create", 10, -13], ["execveat", 11, -13],
                                 ["execveat", 11, -13], ["execveat", 10, -1]),
                         ["execveat: EACCES", "execveat: EPERM", "memfd_create: EACCES"])
        # No rejected call of the rule: the kernel accepted each one.
        self.assertEqual(refused(ptrace, ["ptrace", 10, 0], ["ptrace", 11, 0]), [])
        self.assertEqual(refused(memfd, ["memfd_create", 10, 4], ["execveat", 11, 0]), [])
        # No call of the rule at all: no. A rejected call of another process: no.
        self.assertEqual(refused(ptrace, ["ioctl", 10, -1]), [])
        self.assertEqual(refused(ptrace, ["ptrace", 500, -1], ["ioctl", 10, 0]), [])

    def test_rejects_controls_row_for_a_rule_that_is_not_in_manifest_before_a_stimulus(self):
        """The CONTROLS table is checked in the real mode too, before the first
        stimulus runs. The planted MANIFEST has no entry for afxdp_socket.yml, and the
        CONTROLS row of that rule stays. (At commit 95e3ddc the validator ran that
        control, printed `held`, and gave the rule no entry in `negatives`.)"""
        tree = self.tree()
        tree.plant("validators/linux_offline_run_py.txt", self.DRIVER)
        without_the_manifest_entry(self, tree, self.GATE)
        result = tree.run(self.DRIVER, "--require-audit")
        self.assert_rejects(
            result,
            r"^  \[ERROR \] CONTROLS row \d+ \(afxdp_netlink_socket\.c -> afxdp_socket\.yml\)  "
            r"its rule 'detections/sigma/T1040/afxdp_socket\.yml' is not a rule of MANIFEST: ",
            exit_code=1)
        self.assert_saw(result, r"^ERROR: the CONTROLS table of validate_detections\.py has "
                                r"1 fault\(s\); nothing was compiled and no stimulus ran\.$")
        # No stimulus ran: no probe line, no detection row and no control row.
        for line in ("Kernel-feature probes", "Detections (", "[ PASS ]", "Controls (",
                     "[ held ]", "control(s) broken"):
            self.assertNotIn(line, result.stdout)


class K8sValidator(gatelib.GateCase):
    """detections/validate_k8s_detections.py (TRR9002, detections/sigma/T1609/).

    --dry-run is the offline command of AGENTS.md; no workflow runs it, and a live
    run does the same compile step first. The negative control is the step of the
    validate job (validate-k8s-detections.yml) that reads the audit log captured
    before the emulation; the tests run that step, with a log at /tmp/ built from
    the cases of the rule sidecar. A negative control that read no record cannot
    fail: the step must fail on a log without a record, on a log that is missing
    and on a command that names no log."""

    GATE = "detections/validate_k8s_detections.py"
    PARTS = gatelib.DETECTIONS
    RULE = "detections/sigma/T1609/k8s_pod_exec_attach.yml"
    CASES = "detections/sigma/T1609/k8s_pod_exec_attach.cases.jsonl"
    LOG = "pre-emulation-audit.log"
    BENIGN = ("pod-logs-read", "pod-get-describe")      # near-misses: no rule fires

    def negative_control_step(self):
        return gatelib.ci_step("validate-k8s-detections.yml", "validate", "--expect-miss")

    def test_control_dry_run_compiles_every_rule(self):
        """CONTROL: the dry run compiles the rules of MANIFEST."""
        good = self.good()
        rules = set(in_source(good, self.GATE, r'^    \("(k8s_\w+\.yml)", "'))
        self.assertIn(os.path.basename(self.RULE), rules)
        self.assert_documented(f"python3 {self.GATE} --dry-run")
        result = good.run(self.GATE, "--dry-run")
        self.assert_accepts(result, rf"^Dry run OK: {len(rules)} rule\(s\) compile with "
                                    r"pySigma\.$")
        self.assert_saw(result, r"^OK \(compile\)  k8s_pod_exec_attach\.yml  ")

    def test_rejects_rule_whose_condition_names_no_selection(self):
        """A rule that does not compile can match nothing. The condition gets a
        `not filter_missing`, and the rule defines no selection of that name."""
        tree = self.tree()
        tree.replace(self.RULE, "condition: select_exec_attach",
                     "condition: select_exec_attach and not filter_missing")
        result = tree.run(self.GATE, "--dry-run")
        self.assert_rejects(
            result,
            r"^ERROR compile k8s_pod_exec_attach\.yml: Detection 'filter_missing' not defined "
            r"in detections$",
            exit_code=1)
        # The count is not asserted: the folder loop compiles a MANIFEST rule again.
        self.assert_saw(result, r"^Dry run FAILED: \d+ compile error\(s\)\.$")

    def test_ci_runs_the_negative_control_on_the_pre_emulation_log(self):
        self.assert_ci_runs(self.GATE, "--audit-log /tmp/pre-emulation-audit.log",
                            "--expect-miss")

    def test_control_negative_control_holds_on_a_benign_log(self):
        """CONTROL of the negative control: a log with records, none from the
        emulation. The proof is the number of records that the gate loaded."""
        good = self.good()
        count = write_log(good, self.LOG, self.CASES, *self.BENIGN)
        result = good.run_step(self.negative_control_step())
        self.assert_accepts(result, r"^Negative control held: no procedure gate matches "
                                    r"without the emulation\.$")
        self.assert_saw(result, rf"^Loaded {count} audit event\(s\) from ")

    def test_rejects_pre_emulation_log_that_holds_an_emulation_record(self):
        """Definition of done 2 for Kubernetes. The log captured before the emulation
        already holds an exec into the target pod: a rule passes without the
        emulation, so a pass after it proves nothing. --report does not waive that:
        the step with --report (a variant: no workflow runs it) fails in the same
        way."""
        good = self.good()
        write_log(good, self.LOG, self.CASES, *self.BENIGN, "exec-websocket-get-procA")
        step = self.negative_control_step()
        for variant in (step, with_report(self, step)):
            result = good.run_step(variant)
            self.assert_rejects(
                result,
                r"^PASS  \[A/B/C\] k8s_pod_exec_attach\.yml: 1 emulation event\(s\) match$[\s\S]*"
                r"^NEGATIVE CONTROL FAILED: 1 rule\(s\) passed on a log captured before the "
                r"emulation ran \(a procedure gate matched\)\.$",
                exit_code=1)
            self.assertNotIn("Negative control held", result.stdout)

    VACUOUS = r"A negative control that read no record cannot fail, so it proves nothing\.$"

    def test_rejects_negative_control_on_an_empty_log(self):
        """A negative control that read no record fails as vacuous. The capture step
        always creates the file (a shell redirect), so an empty file is what a
        capture that recorded nothing leaves. (This was the known gap
        k8s-negative-control-empty-log.)"""
        good = self.good()
        # The artifact is bad: the log of the negative control holds no record.
        self.assertEqual(write_log(good, self.LOG), 0)
        result = good.run_step(self.negative_control_step())
        # The gate read that log (the line is printed before any verdict).
        self.assert_saw(result, r"^Loaded 0 audit event\(s\) from ")
        self.assert_saw(result, r"^NEGATIVE CONTROL FAILED: the pre-emulation audit log \S+/"
                                r"pre-emulation-audit\.log holds no audit event \(0 records read "
                                r"from 0 non-blank line\(s\)\)\. " + self.VACUOUS)
        # No rule is judged on a log without a record.
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_rejects(
            result,
            r"(?i)^\s*(NEGATIVE CONTROL FAILED|CONTROL FAILED|FAILED|ERROR)\b.*\b(empty|vacuous|"
            r"proves nothing|(no|0) (audit )?(event|record))",
            exit_code=1)

    def test_rejects_negative_control_on_a_log_of_blank_and_unparsable_lines(self):
        """A log with bytes and without a record: the loader skips the blank lines, so
        the rules get nothing to read. The message gives the number of lines, which
        tells this log from an empty capture. The two lines that are not JSON are
        named too: a capture can cut only the last line of a log, and the last line
        here ends with a line feed. (Before, the loader skipped each line that json
        refused, and named neither.)"""
        good = self.good()
        write_text_log(good, self.LOG, "\n   \nnot an audit event\n{\"kind\": \"Event\", \n")
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, r"^Loaded 0 audit event\(s\) from ")
        log = r"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
        self.assert_saw(result, log + r"3: not JSON \(Expecting value, at character 1\)$")
        self.assert_saw(result, log + r"4: not JSON \(Expecting property name enclosed in double "
                                      r"quotes, at character 18\); a capture can cut only the "
                                      r"last line of a log, and a cut line has no line feed$")
        self.assert_saw(result, LINES_NOT_RECORDS.format(2))
        self.assert_rejects(
            result,
            r"^NEGATIVE CONTROL FAILED: the pre-emulation audit log \S+/pre-emulation-audit\.log "
            r"holds no audit event \(0 records read from 2 non-blank line\(s\)\)\. " + self.VACUOUS,
            exit_code=1)

    def test_rejects_negative_control_on_a_missing_log(self):
        """The capture left no file (the copy is a private one: the shared copy keeps
        the logs of the other tests). Before, the step printed SKIP and passed."""
        tree = self.tree()
        self.assertFalse(os.path.lexists(tree.tmp_path(self.LOG)))
        result = tree.run_step(self.negative_control_step())
        self.assert_rejects(
            result,
            r"^ERROR: the pre-emulation audit log \S+/pre-emulation-audit\.log was not found\. "
            + self.VACUOUS,
            exit_code=1)
        self.assertNotIn("SKIP", result.stdout)

    def test_rejects_negative_control_without_a_log(self):
        """The command names no log (a variant of the step: CI gives the log). The
        negative control has no default log: the default of a strict run is the log
        of a live run, which holds the emulation. The log of the control is in
        /tmp/, so the option is the one thing that is missing. An empty value of
        the option (`--audit-log ''`, a second variant) counts as a log that is not
        given."""
        good = self.good()
        write_log(good, self.LOG, self.CASES, *self.BENIGN)
        for variant in (without_option, with_empty_value):
            step = variant(self, self.negative_control_step(),
                           "--audit-log /tmp/pre-emulation-audit.log")
            result = good.run_step(step)
            self.assert_rejects(
                result,
                r"^ERROR: no pre-emulation audit log was given \(--audit-log\)\. "
                + self.VACUOUS,
                exit_code=1)
            self.assertNotRegex(result.stdout, r"(?m)^Loaded ")

    def test_rejects_negative_control_on_an_empty_log_with_report(self):
        """--report makes a rule miss non-fatal. It does not waive a negative control
        that read no record: the step with --report (a variant: no workflow runs it)
        fails on the empty log as the step of CI does."""
        good = self.good()
        self.assertEqual(write_log(good, self.LOG), 0)
        result = good.run_step(with_options(self, self.negative_control_step(), "--report"))
        self.assert_rejects(
            result,
            r"^NEGATIVE CONTROL FAILED: the pre-emulation audit log \S+/pre-emulation-audit\.log "
            r"holds no audit event \(0 records read from 0 non-blank line\(s\)\)\. " + self.VACUOUS,
            exit_code=1)
        self.assertNotIn("not gated (--report)", result.stdout)
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")

    def test_json_report_says_that_the_control_of_an_empty_log_failed(self):
        """The --json report holds the control of the pre-emulation log. For a log
        with records it says `held` and gives the count of the records (the log of
        that run also holds a last line that a capture cut, which is no record); for
        a log whose last line is not JSON and ends with a line feed (a line that a
        capture does not cut), for the empty log and for a log that does not exist it
        says `FAILED` and names the log. (The step with --json is a variant: no
        workflow runs it.)"""
        good = self.good()
        step = with_options(self, self.negative_control_step(), "--json /tmp/k8sneg.json")

        def control(records):
            """One run of the step, and the control of its report. records: the
            number of the `Loaded` line, or None for a run that loads no log."""
            result = good.run_step(step)
            with open(good.tmp_path("k8sneg.json"), encoding="utf-8") as fh:
                report = json.load(fh)
            self.assertEqual((report["mode"], report["exit"]),
                             ("expect-miss", result.returncode), result.describe())
            if records is None:
                self.assertNotRegex(result.stdout, r"(?m)^Loaded ")
            else:
                self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
            self.assertEqual([entry["control"] for entry in report["controls"]],
                             ["the pre-emulation audit log holds a record"])
            return result, report["controls"][0]

        records = write_log(good, self.LOG, self.CASES, *self.BENIGN)
        # One more line, which is not JSON and ends with a line feed: it is not a line
        # that a capture cut, so the control fails and names the log. (Before, the
        # reader skipped it, and the control held.)
        with open(good.tmp_path(self.LOG), "a", encoding="utf-8") as fh:
            fh.write("not an audit event\n")
        result, entry = control(records)
        self.assertEqual((result.returncode, entry["status"]), (1, "FAILED"), result.describe())
        self.assertRegex(entry["detail"], r"^1 line\(s\) of the pre-emulation audit log "
                                          r"\S+/pre-emulation-audit\.log are not audit events$")
        # The last line cut by the capture (no line feed): the log holds more lines
        # than records, and the report gives the number of the records.
        records = write_log(good, self.LOG, self.CASES, *self.BENIGN)
        with open(good.tmp_path(self.LOG), "a", encoding="utf-8") as fh:
            fh.write('{"kind": "Event", "apiVersion": "audit.k8s.io/v1", "verb": "ge')
        result, entry = control(records)
        self.assertEqual((result.returncode, entry["status"], entry["detail"]),
                         (0, "held", f"{records} audit event(s)"))
        self.assertEqual(write_log(good, self.LOG), 0)
        result, entry = control(0)
        self.assertEqual((result.returncode, entry["status"]), (1, "FAILED"), result.describe())
        self.assertRegex(entry["detail"],
                         r"^the pre-emulation audit log \S+/pre-emulation-audit\.log holds no "
                         r"audit event \(0 records read from 0 non-blank line\(s\)\)$")
        # The log does not exist. (Each test that reads this log of the shared copy
        # writes it first.)
        os.remove(good.tmp_path(self.LOG))
        result, entry = control(None)
        self.assertEqual((result.returncode, entry["status"]), (1, "FAILED"), result.describe())
        self.assertRegex(entry["detail"], r"^the pre-emulation audit log \S+/"
                                          r"pre-emulation-audit\.log was not found$")

    def test_control_strict_run_without_a_log_is_a_skip(self):
        """CONTROL of a strict run that finds no audit log: SKIP, exit 0."""
        strict_runs_without_a_log(self, r"^SKIP: no audit log to validate against "
                                        r"\(exit 0\)\.$")

    def test_control_strict_run_on_an_empty_log_reports_each_rule_as_a_miss(self):
        """CONTROL of a strict run on a log without a record. The check that a log
        holds a record is for the negative control only: a strict run judges each
        rule, each rule is a miss, and --report makes the misses non-fatal."""
        good = self.good()
        rules = set(in_source(good, self.GATE, r'^    \("(k8s_\w+\.yml)", "'))
        log = "strict-empty-audit.log"
        self.assertEqual(write_log(good, log), 0)
        result = good.run(self.GATE, "--audit-log", good.tmp_path(log), "--report")
        self.assert_accepts(result, rf"^Reported {len(rules)} miss\(es\); not gated "
                                    r"\(--report\)\.$")
        self.assert_saw(result, r"^Loaded 0 audit event\(s\) from ")
        self.assertEqual(len(re.findall(r"^MISS  \[", result.stdout, re.MULTILINE)), len(rules))
        self.assertNotIn("NEGATIVE CONTROL", result.stdout)

    NOT_AUDIT_EVENT = NOT_A_RECORD["{}"]["audit"] + "$"

    def log_with(self, tree, *lines, name=None):
        """The audit log of the negative control (or the log `name`) in `tree`: the
        records of the control, then `lines` (text, or bytes for a line that is not
        UTF-8). Returns the number of the records."""
        name = name or self.LOG
        records = write_log(tree, name, self.CASES, *self.BENIGN)
        with open(tree.tmp_path(name), "ab") as fh:
            for line in lines:
                fh.write((line if isinstance(line, bytes) else line.encode("utf-8")) + b"\n")
        return records

    def test_rejects_log_of_objects_that_are_not_audit_events(self):
        """A pre-emulation audit log whose lines are all `{}` holds no record of the API
        server, so the control read nothing that a rule can match. The validator does
        not count such an object as a record, and it names the log and each line.
        (This was the known gap k8s-log-object-not-an-audit-event: the step printed
        `Loaded 3 audit event(s)` and `Negative control held`.)"""
        good = self.good()
        lines = 3
        write_text_log(good, self.LOG, "{}\n" * lines)
        # The artifact is bad in one way: each line of the audit log is a JSON object
        # without a field, so no line is a record of the API server.
        with open(good.tmp_path(self.LOG), encoding="utf-8") as fh:
            self.assertEqual([json.loads(line) for line in fh], [{}] * lines)
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, r"^Loaded 0 audit event\(s\) from \S+/pre-emulation-audit\.log$")
        self.assertEqual(re.findall(r"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
                                    r"(\d+): " + self.NOT_AUDIT_EVENT, result.stdout, re.M),
                         [str(n) for n in range(1, lines + 1)])
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_rejects(
            result,
            r"(?i)\A(?![\s\S]*^Loaded [1-9]\d* audit event)[\s\S]*"
            r"^\s*(NEGATIVE CONTROL FAILED|FAILED|ERROR)\b.*pre-emulation-audit\.log.*"
            r"\bline(s|\(s\))? 1\b",
            exit_code=1)

    def test_rejects_log_line_that_is_not_an_object(self):
        """A line of the pre-emulation audit log that is JSON and not an object (`[]`),
        after the records of the control. The validator names the log and the line,
        does not count the line, and judges no rule. (This was the known gap
        k8s-log-line-not-an-object: the run ended with an AttributeError of
        sigma_eval.flatten.)"""
        good = self.good()
        records = self.log_with(good, "[]")
        # The artifact is bad in one way: the last line of the log is a JSON list. The
        # lines before it are the records of the control, which the step accepts.
        with open(good.tmp_path(self.LOG), encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        self.assertEqual(len(lines), records + 1)
        self.assertEqual(json.loads(lines[-1]), [])
        result = good.run_step(self.negative_control_step())
        # The gate read the planted line, and it did not count it.
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_saw(result, rf"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
                                rf"{records + 1}: JSON that is not an object \(a list\)$")
        self.assert_rejects(
            result,
            r"(?i)^\s*(NEGATIVE CONTROL FAILED|FAILED|ERROR)\b.*pre-emulation-audit\.log.*"
            rf"\bline {records + 1}\b",
            exit_code=1)

    def test_rejects_objects_that_are_not_audit_events_among_records(self):
        """Two JSON objects that are not audit events, after the records of the
        control: an audit EventList (the batch that the webhook backend sends: the
        apiVersion of the group, and not the kind) and a core Event of `kubectl get
        events` (the kind, and not the apiVersion). The log holds records, and the run
        still fails: each of the two lines is named, and no rule is judged."""
        good = self.good()
        records = self.log_with(
            good, json.dumps({"kind": "EventList", "apiVersion": "audit.k8s.io/v1", "items": []}),
            json.dumps({"kind": "Event", "apiVersion": "v1", "reason": "Pulled"}))
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        self.assertEqual(re.findall(r"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
                                    r"(\d+): " + self.NOT_AUDIT_EVENT, result.stdout, re.M),
                         [str(records + 1), str(records + 2)])
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_rejects(result, LINES_NOT_RECORDS.format(2), exit_code=1)

    def test_rejects_strict_run_on_a_line_that_is_not_an_object(self):
        """A line that is not a record fails a strict run too (the run on the log of the
        emulation), also with --report: --report makes a rule miss non-fatal, not a log
        that the validator cannot read. No rule is judged."""
        good = self.good()
        log = "strict-list-line.log"
        records = self.log_with(good, "[]", name=log)
        result = good.run(self.GATE, "--audit-log", good.tmp_path(log), "--report")
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        self.assertNotIn("not gated (--report)", result.stdout)
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_saw(result, LINES_NOT_RECORDS.format(1))
        self.assert_rejects(result, rf"^ERROR: the audit log \S+, line {records + 1}: JSON that "
                                    r"is not an object \(a list\)$", exit_code=1)

    def test_rejects_a_log_line_that_is_not_utf8(self):
        """Two lines of an audit event, each with one byte that is not UTF-8: one
        before the JSON text (the line is then not JSON), and one in a string of the
        event (the line is then JSON). A reader that replaced the byte would skip the
        first line and count the second as a record. Each line is named, with the
        byte and its character in the line (from 1)."""
        good = self.good()
        event = json.dumps(case_events(good, self.CASES, self.BENIGN[0])[0]).encode("ascii")
        inside = event.replace(b'"verb": "', b'"verb": "\xe9', 1)
        self.assertNotEqual(inside, event)
        at = inside.index(b"\xe9") + 1
        records = self.log_with(good, b"\xff" + event, inside)
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        self.assert_saw(result, rf"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
                                rf"{records + 1}: bytes that are not UTF-8 \(the byte 0xff at "
                                r"character 1 of the line\)$")
        self.assert_saw(result, rf"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
                                rf"{records + 2}: bytes that are not UTF-8 \(the byte 0xe9 at "
                                rf"character {at} of the line\)$")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_rejects(result, LINES_NOT_RECORDS.format(2), exit_code=1)

    def test_rejects_a_log_that_starts_with_a_byte_order_mark(self):
        """The log starts with the byte order mark of UTF-8. json.loads() refuses the
        line, so the first record is lost: the ERROR line names the mark, the cause.
        (A reader that skipped each line that json refused lost the record without a
        word.)"""
        good = self.good()
        records = write_log(good, self.LOG, self.CASES, *self.BENIGN)
        with open(good.tmp_path(self.LOG), "rb") as fh:
            text = fh.read()
        with open(good.tmp_path(self.LOG), "wb") as fh:
            fh.write(b"\xef\xbb\xbf" + text)
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {records - 1} audit event\(s\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_rejects(result, r"^ERROR: the audit log \S+/pre-emulation-audit\.log, line 1: "
                                    r"the line starts with the byte order mark of UTF-8 "
                                    r"\(EF BB BF\)$", exit_code=1)

    def test_rejects_a_byte_order_mark_at_the_start_of_a_later_line(self):
        """After the records of the control, the log holds the byte order mark of UTF-8
        and then an emulation record of the rule (two logs joined). json refuses the
        line: before, the reader skipped it as a cut line, the record was lost without
        a word, and the negative control held on a log that holds a record on which
        the rule fires. Now the line is named with the mark, and the run fails."""
        good = self.good()
        (positive,) = case_events(good, self.CASES, "exec-websocket-get-procA")
        records = self.log_with(good, b"\xef\xbb\xbf" + json.dumps(positive).encode())
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assertNotIn("Negative control held", result.stdout)
        self.assert_rejects(result, rf"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
                                    rf"{records + 1}: the line starts with the byte order mark "
                                    r"of UTF-8 \(EF BB BF\)$", exit_code=1)

    def test_rejects_an_audit_event_that_holds_a_key_two_times(self):
        """After the records of the control, a line of the log holds an emulation
        record of the rule whose key `objectRef` comes two times: first the object of
        the record, then the object of a benign record. json keeps only the last value,
        so a reader that read the line got a benign record: the rule did not fire, and
        the negative control held on a log that holds a record on which the rule fires.
        Now the line is named with the key, and no rule is judged. (Before, the reader
        read such a line without a word.)"""
        good = self.good()
        (positive,) = case_events(good, self.CASES, "exec-websocket-get-procA")
        benign = case_events(good, self.CASES, self.BENIGN[0])[0]
        self.assertNotEqual(positive["objectRef"], benign["objectRef"])
        line = (json.dumps(positive)[:-1] + ', "objectRef": ' + json.dumps(benign["objectRef"])
                + "}")
        records = self.log_with(good, line)
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        self.assertNotIn("Negative control held", result.stdout)
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_saw(result, LINES_NOT_RECORDS.format(1))
        self.assert_rejects(result, rf"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
                                    rf"{records + 1}: an object holds the key 'objectRef' two "
                                    r"times \(json keeps only the last value\)$", exit_code=1)

    def test_rejects_an_audit_event_whose_two_keys_give_one_field(self):
        """After the records of the control, a line of the log holds an emulation
        record of the rule with the key `objectRef.subresource` (the value `exec` of
        the emulation) before its object `objectRef`, whose `subresource` is the value
        `log` of a benign record. Both keys give the field objectRef.subresource, and
        sigma_eval.flatten() keeps only the last value: a reader that read the line got
        a benign record, the rule did not fire, and the negative control held on a log
        that holds a record on which the rule fires (a store that merges a dotted key
        with an object sees `exec`). Now the line is named with the field, and no rule
        is judged. (Before, the reader read such a line without a word.)"""
        good = self.good()
        (positive,) = case_events(good, self.CASES, "exec-websocket-get-procA")
        benign = case_events(good, self.CASES, self.BENIGN[0])[0]
        self.assertEqual((positive["objectRef"]["subresource"],
                          benign["objectRef"]["subresource"]), ("exec", "log"))
        hidden = {"objectRef.subresource": "exec",
                  **dict(positive, objectRef=dict(positive["objectRef"], subresource="log"))}
        records = self.log_with(good, json.dumps(hidden))
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        self.assertNotIn("Negative control held", result.stdout)
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_saw(result, LINES_NOT_RECORDS.format(1))
        self.assert_rejects(result, rf"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
                                    rf"{records + 1}: an audit event that one event table cannot "
                                    r"hold: two keys of the record give the one field "
                                    r"'objectRef\.subresource' \(sigma_eval\.flatten keeps only "
                                    r"one value\)$", exit_code=1)

    # A line that a capture can cut: an audit event without its end (and so without
    # its line feed), as `cat` reads it while the writer adds the line.
    CUT = '{"kind": "Event", "apiVersion": "audit.k8s.io/v1", "verb": "ge'

    def not_json(self, line, blanks=0):
        """The end of the ERROR line of `line`, a line that json refuses and that
        starts with "{": its error, and the rule of a cut line. `blanks` blanks before
        the line in the log count in the character of the error."""
        try:
            json.loads(line)
        except json.JSONDecodeError as e:
            return (rf"not JSON \({re.escape(e.msg)}, at character {e.colno + blanks}\); a "
                    r"capture can cut only the last line of a log, and a cut line has no line "
                    r"feed$")
        raise AssertionError(f"json reads {line!r}")

    def test_rejects_a_record_behind_bytes_that_json_refuses(self):
        """After the records of the control, a line of the log holds an emulation
        record of the rule behind 8 NUL bytes (a copytruncate rotation of a log leaves
        them), or behind U+200B. json refuses the line at character 1. A capture can
        cut only the last line of a log, and it cuts the end of that line, not its
        start: so the line is named, the negative control does not hold, and no rule
        is judged. Four runs, started together: each prefix on a line that ends with a
        line feed, and the NUL bytes on the last line without a line feed (that line
        does not start with "{"). (Before, the reader skipped each line that json
        refused as a cut line: the record was lost without a word, and the step gave
        `Negative control held`.)"""
        (positive,) = case_events(self.good(), self.CASES, "exec-websocket-get-procA")
        runs = []
        for label, prefix, end in (("NUL bytes", "\x00" * 8, "\n"), ("U+200B", "\u200b", "\n"),
                                   ("NUL bytes on the last line without a line feed",
                                    "\x00" * 8, "")):
            tree = self.tree()
            records = write_log(tree, self.LOG, self.CASES, *self.BENIGN)
            with open(tree.tmp_path(self.LOG), "a", encoding="utf-8") as fh:
                fh.write(prefix + json.dumps(positive) + end)
            runs.append((label, records, tree.start_step(self.negative_control_step())))
        for label, records, pending in runs:
            with self.subTest(label):
                result = pending.result()
                self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
                self.assertNotIn("Negative control held", result.stdout)
                self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
                self.assert_saw(result, LINES_NOT_RECORDS.format(1))
                self.assert_rejects(result, r"^ERROR: the audit log \S+/pre-emulation-audit\.log, "
                                            rf"line {records + 1}: not JSON \(Expecting value, at "
                                            r"character 1\)$", exit_code=1)

    def test_rejects_a_cut_line_that_is_not_the_last_line_of_a_capture(self):
        """A line that json refuses and that starts with "{" (an audit event without
        its end) is named when a capture cannot have cut it. Three runs, started
        together, after the records of the control: the line ends with a line feed
        and a complete audit event follows it (the middle of the log); the line ends
        with a line feed and is the last line; the line ends with a carriage return
        alone and a complete audit event follows it (the reader keeps the end of each
        line as the log holds it, so that line has no line feed and is not the last
        line); and three blanks before the line in the middle of the log (the
        character of the error counts the blanks: it is the place in the line as the
        log holds it). In each run the ERROR line names the line and says that a
        capture can cut only the last line, and no rule is judged. (Before, the reader
        skipped each line that json refused.)"""
        good = self.good()
        after = json.dumps(case_events(good, self.CASES, self.BENIGN[0])[0])
        runs = []
        for label, text, loaded, blanks in (
                ("the middle of the log", self.CUT + "\n" + after + "\n", 1, 0),
                ("the last line with a line feed", self.CUT + "\n", 0, 0),
                ("a carriage return alone, before a record", self.CUT + "\r" + after + "\n", 1,
                 0),
                ("three blanks before the line", "   " + self.CUT + "\n" + after + "\n", 1, 3)):
            tree = self.tree()
            records = write_log(tree, self.LOG, self.CASES, *self.BENIGN)
            with open(tree.tmp_path(self.LOG), "a", encoding="utf-8", newline="") as fh:
                fh.write(text)
            runs.append((label, records, loaded, blanks,
                         tree.start_step(self.negative_control_step())))
        for label, records, loaded, blanks, pending in runs:
            with self.subTest(label):
                result = pending.result()
                self.assert_saw(result, rf"^Loaded {records + loaded} audit event\(s\) from ")
                self.assertNotIn("Negative control held", result.stdout)
                self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
                self.assert_saw(result, LINES_NOT_RECORDS.format(1))
                self.assert_rejects(result, r"^ERROR: the audit log \S+/pre-emulation-audit\.log, "
                                            rf"line {records + 1}: "
                                            + self.not_json(self.CUT, blanks), exit_code=1)

    def test_control_the_last_line_cut_by_a_capture_is_skipped(self):
        """CONTROL of the reader: CI copies the log with `cat` while the writer adds
        one line for each record, so the last line can be an audit event without its
        end and without its line feed. After the records of the control the log holds
        such a line: the reader skips it, the Loaded line counts the records, and the
        negative control holds."""
        good = self.good()
        records = write_log(good, self.LOG, self.CASES, *self.BENIGN)
        with open(good.tmp_path(self.LOG), "a", encoding="utf-8") as fh:
            fh.write(self.CUT)
        with open(good.tmp_path(self.LOG), encoding="utf-8") as fh:
            self.assertFalse(fh.read().endswith("\n"))
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^ERROR")
        self.assert_accepts(result, r"^Negative control held")

    # The end of the ERROR line of the last line without a line end that starts with
    # "{" and that a capture did not cut.
    NOT_CUT = "; the line is not the start of one JSON object, so a capture did not cut it$"
    # Last lines without a line end that no capture cut, and that are a cut when the
    # white space at their end is removed: a word or a number before a blank, and a
    # raw VT at the end of a string (sigma_eval.cut_json() refuses each; the reader
    # removes only the white space at the start of the line).
    NOT_CUT_AT_THE_END = {
        "a word before a blank at the end": '{"kind": "Event", "apiVersion": "audit.k8s.io/v1", '
                                            '"stage": tru ',
        "a number before a blank at the end": '{"kind": "Event", "apiVersion": '
                                              '"audit.k8s.io/v1", "n": 1. ',
        "a raw VT at the end of a string": '{"kind": "Event", "apiVersion": "audit.k8s.io/v1", '
                                           '"verb": "cr\x0b'}

    @staticmethod
    def not_json_last(line):
        """The end of the ERROR line of `line`, the last line without a line end, which
        json refuses (without the white space at its ends) and which no capture cut."""
        try:
            json.loads(line.strip())
        except json.JSONDecodeError as e:
            at = e.colno + len(line) - len(line.lstrip())
            return rf"not JSON \({re.escape(e.msg)}, at character {at}\)" + K8sValidator.NOT_CUT
        raise AssertionError(f"json reads {line!r}")

    def last_line_runs(self, rows):
        """Runs of the negative-control step, started together, each in a private copy:
        the records of the control, then the bytes of a row (the last line of the log,
        and so without a line feed unless the row holds one). {label: (records,
        result)}."""
        runs = {}
        for label, data in rows.items():
            tree = self.tree()
            records = write_log(tree, self.LOG, self.CASES, *self.BENIGN)
            with open(tree.tmp_path(self.LOG), "ab") as fh:
                fh.write(data)
            runs[label] = (records, tree.start_step(self.negative_control_step()))
        return {label: (records, pending.result()) for label, (records, pending)
                in runs.items()}

    def test_rejects_a_last_line_that_a_capture_did_not_cut(self):
        """The last line of the log, without a line end, is skipped only when it is cut
        JSON: the start of one JSON object without its end (sigma_eval.cut_json()).
        Six runs, started together: an emulation record of the rule followed by the
        start of a record on the same line; that record with U+200B after its "{";
        a cut record that ends with a carriage return alone (a line end: the reader
        splits the lines at it); a cut record with the byte 0xe9 before its end; a cut
        record with the byte 0xff at its end, which starts no character of UTF-8; and
        a cut record with the bytes E0 80 at its end, which UTF-8 does not have; and
        three lines that are a cut only without the white space at their end (a word
        and a number before a blank, a raw VT at the end of a string: the reader keeps
        the end of the line). Each
        is an ERROR line that names the last line, the negative control does not hold,
        and no rule is judged. (Before, the reader skipped each last line without a
        line feed that started with "{" and that json refused: in the first two runs
        the negative control held on a log that holds a record on which the rule
        fires. The last three were refused, but by a test of bytes before the test of
        a cut line.)"""
        (positive,) = case_events(self.good(), self.CASES, "exec-websocket-get-procA")
        record = json.dumps(positive)
        cut = self.CUT.encode()
        runs = self.last_line_runs({
            "a record and the start of a record": (record + '{"kind": "Ev').encode(),
            "U+200B after the brace of a record": ("{\u200b" + record[1:]).encode(),
            "a carriage return alone at the end": cut + b"\r",
            "a byte that is not UTF-8 before the end": cut.replace(b"Event", b"Ev\xe9ent"),
            "a byte that is not UTF-8 at the end": cut + b"\xff",
            "a sequence that UTF-8 does not have at the end": cut + b"\xe0\x80",
            **{label: line.encode() for label, line in self.NOT_CUT_AT_THE_END.items()}})
        wanted = {
            "a record and the start of a record":
                rf"not JSON \(Extra data, at character {len(record) + 1}\)" + self.NOT_CUT,
            "U+200B after the brace of a record":
                r"not JSON \(Expecting property name enclosed in double quotes, at character "
                r"2\)" + self.NOT_CUT,
            "a carriage return alone at the end": self.not_json(self.CUT),
            "a byte that is not UTF-8 before the end":
                r"bytes that are not UTF-8 \(the byte 0xe9 at character 13 of the line\)$",
            "a byte that is not UTF-8 at the end":
                rf"bytes that are not UTF-8 \(the byte 0xff at character {len(cut) + 1} of "
                r"the line\)$",
            "a sequence that UTF-8 does not have at the end":
                rf"bytes that are not UTF-8 \(the byte 0xe0 at character {len(cut) + 1} of "
                r"the line\)$",
            **{label: self.not_json_last(line) for label, line in self.NOT_CUT_AT_THE_END.items()}}
        for label, (records, result) in runs.items():
            with self.subTest(label):
                self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
                self.assertNotIn("Negative control held", result.stdout)
                self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
                self.assert_saw(result, LINES_NOT_RECORDS.format(1))
                self.assert_rejects(result, r"^ERROR: the audit log \S+/pre-emulation-audit\.log, "
                                            rf"line {records + 1}: " + wanted[label],
                                    exit_code=1)

    def test_control_last_lines_that_a_capture_cut(self):
        """CONTROL of the reader: three more forms of a last line that a capture cut,
        each skipped (three runs, started together). The cut is inside the escape
        \\u0026 that Go writes for "&" in an audit event; the line starts with a blank
        before its "{" (json reads a record with such a blank too); the cut splits the
        two bytes of the character U+00E9 in a string; U+00A0 (white space that JSON does
        not have) before the "{"; a tab after a comma at the end. The Loaded line counts
        the records, no ERROR line is printed, and the negative control holds. (Before,
        the third run was an ERROR line of bytes that are not UTF-8: a test of bytes
        before the test of a cut line.)"""
        escaped = json.dumps(dict(json.loads(self.CUT + 't"}'), userAgent="a&b")).replace(
            "&", "\\u0026")
        runs = self.last_line_runs({
            "a cut inside an escape": escaped[:escaped.index("\\u0026") + 4].encode(),
            "a blank before the brace": b" " + self.CUT.encode(),
            "a cut inside a character of UTF-8": self.CUT.encode() + "\u00e9".encode()[:1],
            # The reader removes the white space at the start of a line, as json reads a
            # record: also U+00A0, which JSON does not have.
            "U+00A0 before the brace": "\u00a0".encode() + self.CUT.encode(),
            # A blank of JSON at the end of a cut is a cut: a tab after a comma.
            "a tab at the end": b'{"kind": "Event", "apiVersion": "audit.k8s.io/v1",\t'})
        for label, (records, result) in runs.items():
            with self.subTest(label):
                self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
                self.assertNotRegex(result.stdout, r"(?m)^ERROR")
                self.assert_accepts(result, r"^Negative control held")

    def test_rejects_a_last_line_too_deep_for_json_and_cut_inside_a_character(self):
        """After the records of the control, the last line of the log, without a line
        end: an audit event whose requestObject holds lists 2,000,000 deep, then the
        first byte of U+00E9. The reader tests the line as a cut: sigma_eval.cut_json()
        asks json to read the closed text, which is too deep for json (a
        RecursionError). So the line is no cut, and it is a named problem (bytes that
        are not UTF-8), not a traceback. Where json can read the closed text (a stack
        of the process large enough for the depth, Python 3.14), the line is a cut, and
        the reader skips it."""
        good = self.good()
        head = ('{"kind": "Event", "apiVersion": "audit.k8s.io/v1", "requestObject": '
                + "[" * 2000000 + '"x')
        readable = subprocess.run(
            [sys.executable, "-c", "import json; json.loads('{\"a\": ' + '[' * 2000000 + "
                                   "'\"\"' + ']' * 2000000 + '}')"],
            capture_output=True).returncode == 0
        records = write_log(good, self.LOG, self.CASES, *self.BENIGN)
        with open(good.tmp_path(self.LOG), "ab") as fh:
            fh.write(head.encode() + b"\xc3")
        result = good.run_step(self.negative_control_step())
        self.assertNotIn("Traceback", result.output)
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        if readable:
            self.assert_accepts(result, r"^Negative control held")
            return
        self.assertNotIn("Negative control held", result.stdout)
        self.assert_rejects(result, r"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
                                    rf"{records + 1}: bytes that are not UTF-8 \(the byte 0xc3 at "
                                    rf"character {len(head) + 1} of the line\)$", exit_code=1)

    def test_rejects_json_that_the_validator_cannot_read(self):
        """Two lines of JSON that is too deep, and one with a number that is too long.
        Each is a named problem, not a traceback.

        - Lists 100000 deep. Python 3.13 and older stop at the limit of the recursion
          (a RecursionError of json.loads()). From Python 3.14 the limit is the C stack
          of the thread: with a large stack json.loads() reads the line, and it is a
          list, which is not an object. Either way the line is named. The lists are
          closed: where the stack is large, an open `[` * 100000 is a line that is not
          JSON, and that does not show that the reader catches a RecursionError of
          json.loads(). Where the stack is large, this line does not show it either.
        - An audit event whose requestObject holds objects 3000 deep: json.loads()
          reads it, and sigma_eval.flatten() stops at the limit of the recursion of
          Python (a RecursionError on each version).
        - An audit event with a number of 5000 digits: json.loads() refuses it with a
          ValueError when the limit of the digits of an int
          (sys.get_int_max_str_digits(), from Python 3.10.7) is less than 5000.
          Without the limit the line is a record."""
        good = self.good()
        deep = ('{"kind": "Event", "apiVersion": "audit.k8s.io/v1", "verb": "get", '
                '"requestObject": ' + '{"a": ' * 3000 + "1" + "}" * 3000 + "}")
        long = ('{"kind": "Event", "apiVersion": "audit.k8s.io/v1", "verb": "get", '
                '"stageTimestamp": ' + "1" * 5000 + "}")
        limit = getattr(sys, "get_int_max_str_digits", lambda: 0)()
        refused = 0 < limit < 5000
        records = self.log_with(good, "[" * 100000 + "]" * 100000, deep, long)
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {records + (0 if refused else 1)} audit event\(s\) "
                                r"from ")
        log = r"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
        self.assertRegex(result.stdout, re.compile(
            log + rf"{records + 1}: (JSON that the validator cannot read \(RecursionError: "
                  r"|JSON that is not an object \(a list\)$)", re.M))
        self.assertIn(re.findall(log + r"(\d+): JSON that the validator cannot read "
                                       r"\(RecursionError: ", result.stdout, re.M),
                      ([str(records + 1), str(records + 2)], [str(records + 2)]))
        self.assertEqual(re.findall(r"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
                                    r"(\d+): JSON that the validator cannot read "
                                    r"\(ValueError: ", result.stdout, re.M),
                         [str(records + 3)] if refused else [])
        self.assert_rejects(result, LINES_NOT_RECORDS.format(3 if refused else 2), exit_code=1)

    def test_rejects_json_values_that_are_not_objects(self):
        """Five lines of JSON that is not an object, after the records of the control: a
        string, a number, true, false and null. Each line is named with its JSON type,
        is not counted, and no rule is judged."""
        good = self.good()
        values = {'"text"': "a string", "1": "a number", "true": "true", "false": "false",
                  "null": "null"}
        records = self.log_with(good, *values)
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        self.assertEqual(re.findall(r"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
                                    r"(\d+): JSON that is not an object \((.+)\)$",
                                    result.stdout, re.M),
                         [(str(records + n), kind) for n, kind in enumerate(values.values(), 1)])
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_rejects(result, LINES_NOT_RECORDS.format(len(values)), exit_code=1)

    def test_json_report_holds_ten_problems_of_a_log_and_their_number(self):
        """A log of records and 12 lines that are not records. The console shows 10
        ERROR lines and the number of the others, and so does --json (`log_problems`):
        a log of a million such lines gives a short output. The control of the log
        says FAILED, also when the log holds records. (The step with --json is a
        variant: no workflow runs it.)"""
        good = self.good()
        bad = 12
        records = self.log_with(good, *["{}"] * bad)
        result = good.run_step(with_options(self, self.negative_control_step(),
                                            "--json /tmp/k8sproblems.json"))
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        shown = re.findall(r"^ERROR: the audit log \S+/pre-emulation-audit\.log, line (\d+): "
                           + self.NOT_AUDIT_EVENT, result.stdout, re.M)
        self.assertEqual(shown, [str(records + n) for n in range(1, 11)], result.describe())
        self.assert_saw(result, r"^ERROR: the audit log \S+/pre-emulation-audit\.log: 2 more "
                                r"problem\(s\), not shown$")
        self.assert_rejects(result, LINES_NOT_RECORDS.format(bad), exit_code=1)
        with open(good.tmp_path("k8sproblems.json"), encoding="utf-8") as fh:
            report = json.load(fh)
        log = good.tmp_path(self.LOG)
        self.assertEqual(report["exit"], 1)
        self.assertEqual(report["controls"], [{
            "control": "the pre-emulation audit log holds a record", "status": "FAILED",
            "detail": f"{bad} line(s) of the pre-emulation audit log {log} are not audit "
                      "events"}])
        self.assertEqual([(p["log"], p["path"], p["lines"], p["problems"], len(p["shown"]))
                          for p in report["log_problems"]], [("audit log", log, bad, bad, 10)])
        self.assertEqual(report["log_problems"][0]["shown"][0],
                         f"line {records + 1}: a JSON object that is not an audit event (an "
                         'audit event has "kind": "Event" and an apiVersion of the group '
                         "audit.k8s.io)")
        self.assertEqual(report["results"], [])

    def test_rejects_negative_control_on_a_log_that_is_a_directory(self):
        """The pre-emulation audit log is a directory (a private copy). It exists, so it
        is not a log that was not found; and it is no file to read. The validator
        names it, and the --json control of the log says FAILED. (The step with
        --json is a variant: no workflow runs it.)"""
        tree = self.tree()
        os.makedirs(tree.tmp_path(self.LOG))
        result = tree.run_step(with_options(self, self.negative_control_step(),
                                            "--json /tmp/k8sdir.json"))
        self.assertNotRegex(result.stdout, r"(?m)^(Loaded |PASS  |MISS  )|not found")
        self.assert_rejects(result, r"^ERROR: the audit log \S+/pre-emulation-audit\.log is a "
                                    r"directory, not a file\.$", exit_code=1)
        with open(tree.tmp_path("k8sdir.json"), encoding="utf-8") as fh:
            report = json.load(fh)
        self.assertEqual(report["controls"], [{
            "control": "the pre-emulation audit log holds a record", "status": "FAILED",
            "detail": f"the audit log {tree.tmp_path(self.LOG)} is a directory, not a file"}])

    def test_rejects_strict_run_on_a_log_that_is_a_directory(self):
        strict_run_on_a_directory(self)

    @staticmethod
    def configmap_create(number, key):
        """A valid audit event of a ConfigMap create at level RequestResponse, whose
        data holds one key: `key`. The requestObject is the body that the API server
        logs at that level."""
        name = f"app-settings-{number}"
        return {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "RequestResponse",
                "auditID": f"7e1c0b6a-1f2d-4c3b-9a8e-00000000000{number}",
                "stage": "ResponseComplete", "verb": "create",
                "requestURI": "/api/v1/namespaces/default/configmaps",
                "user": {"username": "kubernetes-admin",
                         "groups": ["system:masters", "system:authenticated"]},
                "objectRef": {"resource": "configmaps", "namespace": "default", "name": name,
                              "apiVersion": "v1"},
                "responseStatus": {"metadata": {}, "code": 201},
                "requestObject": {"kind": "ConfigMap", "apiVersion": "v1",
                                  "metadata": {"name": name, "namespace": "default"},
                                  "data": {key: "on"}},
                "requestReceivedTimestamp": f"2026-11-13T20:10:0{number}.000000Z",
                "stageTimestamp": f"2026-11-13T20:10:0{number}.002000Z"}

    def test_rejects_log_whose_keys_differ_only_in_letter_case(self):
        """A pre-emulation audit log of three audit events: an exec into the target
        pod, which is an emulation record (so the negative control must fail on its
        rule), and two ConfigMap creates at level RequestResponse whose data keys
        differ only in letter case (`key` and `KEY`). Each line is a record, and a
        live log at that level can hold such keys: the two keys share one column of
        the event table, and the validator judges each rule. (This was the known gap
        k8s-log-keys-differ-only-in-case: the validator ended with a ValueError of
        sigma_eval.EventTable before it judged a rule. The static pod and the API
        server validator have tests of their own on the same kind of log.)"""
        good = self.good()
        exec_record = case_events(good, self.CASES, "exec-websocket-get-procA")
        self.assertEqual(len(exec_record), 1)
        keys = [self.configmap_create(1, "key"), self.configmap_create(2, "KEY")]
        write_text_log(good, self.LOG, "".join(json.dumps(event) + "\n"
                                               for event in exec_record + keys))
        # The artifact is bad in one way: the log holds an emulation record. The same
        # log without the two ConfigMap creates fails the negative control on its
        # rule (a private copy: the step reads a fixed name in /tmp/).
        alone = self.tree()
        write_text_log(alone, self.LOG, json.dumps(exec_record[0]) + "\n")
        alone = alone.start_step(self.negative_control_step())
        result = good.run_step(self.negative_control_step())
        passed = (r"^PASS  \[A/B/C\] k8s_pod_exec_attach\.yml: 1 emulation event\(s\) match$"
                  r"[\s\S]*^NEGATIVE CONTROL FAILED: 1 rule\(s\) passed on a log captured "
                  r"before the emulation ran \(a procedure gate matched\)\.$")
        self.assert_rejects(alone.result(), passed, exit_code=1)
        # The two keys differ only in letter case, and each line is an audit event.
        flat = [set(f"requestObject.data.{key}" for key in event["requestObject"]["data"])
                for event in keys]
        self.assertEqual([name.lower() for names in flat for name in names],
                         ["requestobject.data.key"] * 2)
        # The gate read the log: the reader counts the three records.
        self.assert_saw(result, r"^Loaded 3 audit event\(s\) from \S+/pre-emulation-audit\.log$")
        self.assertNotRegex(result.stdout, r"(?m)^ERROR: the audit log ")
        self.assertNotIn("Traceback", result.output)
        self.assert_rejects(result, passed, exit_code=1)

    def test_rejects_an_audit_event_whose_keys_differ_only_in_letter_case(self):
        """One audit event whose data holds `key` and `KEY`: the API server accepts such
        a ConfigMap, but one event table cannot hold the event (two values for one
        column of SQLite). The reader names the log and the line, as it names a line
        that is not a record, and the validator judges no rule. CONTROL: the same
        event with one of the keys is a record."""
        good = self.good()
        records = write_log(good, self.LOG, self.CASES, *self.BENIGN)
        event = self.configmap_create(1, "key")
        event["requestObject"]["data"]["KEY"] = "off"
        with open(good.tmp_path(self.LOG), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(self.configmap_create(2, "key")) + "\n" + json.dumps(event) + "\n")
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {records + 1} audit event\(s\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_saw(result, LINES_NOT_RECORDS.format(1))
        self.assert_rejects(result, rf"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
                                    rf"{records + 2}: {ONE_EVENT_TABLE['audit']}"
                                    r"keys that differ only by case: requestObject\.data\.KEY / "
                                    r"requestObject\.data\.key, which SQLite reads as one column "
                                    r"name$", exit_code=1)

    def test_rejects_an_audit_event_that_sqlite_does_not_hold_as_it_is(self):
        """Four audit events of a ConfigMap create, each with one value or key that
        SQLite does not hold as it is: NaN and Infinity (json reads them; JSON has no
        such number, and SQLite stores NaN as NULL), a lone surrogate (the escape
        \\ud800: UTF-8 cannot encode it) and a key with a NUL (no column name holds
        it). The reader names the log and each line, and the validator judges no rule.
        Before roadmap item R2d the NaN was a missing value, and the other three ended
        the run with a traceback (also with --report and --expect-miss)."""
        good = self.good()
        records = write_log(good, self.LOG, self.CASES, *self.BENIGN)
        events = []
        for number, (key, value) in enumerate((("x", float("nan")), ("x", float("inf")),
                                               ("x", "on\ud800"), ("a\u0000b", "on")), 1):
            event = self.configmap_create(number, "key")
            event["requestObject"]["data"][key] = value
            events.append(json.dumps(event))
        self.assertIn('"x": NaN', events[0])
        self.assertIn('"x": "on\\ud800"', events[2])
        with open(good.tmp_path(self.LOG), "a", encoding="utf-8") as fh:
            fh.write("".join(event + "\n" for event in events))
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assertNotIn("Traceback", result.output)
        surrogate = r"which is not text of UTF-8, so SQLite cannot hold it"
        for line, problem in enumerate((
                r"the value of requestObject\.data\.x is NaN, a number that JSON does not have "
                r"\(SQLite stores it as NULL\)",
                r"the value of requestObject\.data\.x is Infinity, a number that JSON does not "
                r"have",
                rf"the value of requestObject\.data\.x holds the lone surrogate U\+D800, {surrogate}",
                r"the key 'requestObject\.data\.a\\x00b' holds U\+0000 \(NUL\), which no "
                r"column name of SQLite can hold"), records + 1):
            self.assert_rejects(result, rf"^ERROR: the audit log \S+/pre-emulation-audit\.log, "
                                        rf"line {line}: {ONE_EVENT_TABLE['audit']}{problem}$",
                                exit_code=1)
        self.assert_rejects(result, LINES_NOT_RECORDS.format(4), exit_code=1)

    def test_rejects_a_ledger_window_that_starts_after_it_ends(self):
        """The validate step of CI (a strict run with --ledger) on the records of the
        control. The row of Procedure A has the times of a row of 2026-11-13: its start
        is after its end, so no record can be in its window. Before, each gate of A
        missed its rule, and nothing said that the window was wrong. The other rows
        have a window of 2 s, and the row of E a start equal to its end, which is a
        window. Control: the same ledger with the times of A in order is read, and
        the rules are judged."""
        write_log(self.good(), "kube-apiserver-audit.log", self.CASES, *self.BENIGN)
        path, result, control = ledger_window_runs(
            self, gatelib.ci_step("validate-k8s-detections.yml", "validate", "--ledger"),
            ledger_rows("TRR9002", "ABCDEF", "A", "E"))
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assertEqual(len(re.findall(r"^ERROR", result.stdout, re.M)), 1, result.describe())
        self.assert_rejects(result, rf"^ERROR: ledger {re.escape(path)} line 1 \(TRR9002\.A\): "
                                    + LEDGER_REVERSED, exit_code=1)
        self.assertNotRegex(control.output, r"(?m)^ERROR|Traceback")
        self.assert_saw(control, r"^Loaded 6 ledger row\(s\) from \S+; TRR9002: A exit 0, ")
        self.assert_saw(control, r"^(PASS|MISS)  \[A/B/C\] k8s_pod_exec_attach\.yml: ")

    def test_rejects_a_ledger_or_a_json_report_path_that_the_run_cannot_use(self):
        """A --ledger that is a directory, a ledger line that is not UTF-8, and a --json
        path that is a directory: each is an ERROR line, not a traceback."""
        log = write_log(self.good(), "strict-ledger-paths.log", self.CASES, *self.BENIGN)
        self.assertGreater(log, 0)
        folder, ledger, at, (directory, not_utf8) = rejects_paths_that_the_run_cannot_use(
            self, "--audit-log", self.good().tmp_path("strict-ledger-paths.log"))
        self.assert_rejects(directory, rf"^ERROR: ledger {re.escape(folder)} is a directory, not "
                                       r"a file\.$", exit_code=1)
        self.assert_rejects(not_utf8, rf"^ERROR: ledger {re.escape(ledger)} line 1: bytes that "
                                      rf"are not UTF-8 \(the byte 0xe9 at character {at} of the "
                                      r"line\)$", exit_code=1)


class StaticPodValidator(gatelib.GateCase):
    """detections/validate_staticpod_detections.py (TRR9003, sigma/T1543.005/).

    --dry-run, and the negative-control step of validate-staticpod-detections.yml
    on three logs captured before the emulation (audit, CRI sensor, file sensor).
    Each rule must have its log, and each log must hold a record that its control
    needs: an audit event, an API-scheduled sandbox, a kubeadm manifest write."""

    GATE = "detections/validate_staticpod_detections.py"
    PARTS = gatelib.DETECTIONS
    FOLDER = "detections/sigma/T1543.005/"
    RULE = FOLDER + "k8s_static_pod_mirror_create.yml"
    AUDIT, CRI, FILE = "pre-emulation-audit.log", "pre-emulation-cri.jsonl", \
        "pre-emulation-file.jsonl"

    def negative_control_step(self):
        return gatelib.ci_step("validate-staticpod-detections.yml", "validate", "--expect-miss")

    def write_logs(self, tree, audit=True, cri=True):
        """Benign logs for the three sensors, from the sidecars of the three rules:
        records of the API server, an API-scheduled sandbox and a kubeadm manifest
        write (the two records that the false-positive controls need). audit=False
        or cri=False leaves that log empty. Returns the three record counts."""
        return (
            write_log(tree, self.AUDIT, *((self.FOLDER + "k8s_static_pod_mirror_create.cases.jsonl",
                                          "user-creates-pod", "scheduler-binding")
                                         if audit else ())),
            write_log(tree, self.CRI, *((self.FOLDER + "k8s_cri_static_pod_start.cases.jsonl",
                                        "api-scheduled-target-pod", "coredns-deployment-pod")
                                       if cri else ())),
            write_log(tree, self.FILE, self.FOLDER + "linux_static_pod_manifest_write.cases.jsonl",
                      "kubeadm-bootstrap-manifest", "writes-pki-not-manifests"))

    def write_cri_log_without_annotations(self, tree):
        """Write a CRI log that holds sandboxes, of which none is API-scheduled: one
        snapshot of two sandboxes that carry no annotation (a sensor that does not
        record them). Returns the number of sandboxes."""
        snapshot = {"items": [
            {"id": f"{number:064x}", "state": "SANDBOX_READY",
             "metadata": {"name": name, "namespace": "kube-system", "attempt": 0}}
            for number, name in ((1, "coredns-668d6bf9bc-7xk2p"), (2, "kube-proxy-9wz4k"))]}
        write_text_log(tree, self.CRI, json.dumps(snapshot) + "\n")
        return len(snapshot["items"])

    def test_control_dry_run_compiles_every_rule(self):
        """CONTROL: the dry run compiles the match-gated rules of MANIFEST."""
        good = self.good()
        rules = set(in_source(good, self.GATE, r'^    \("(\w+\.yml)", "(?:cri|audit|file)", '))
        self.assertIn(os.path.basename(self.RULE), rules)
        self.assert_documented(f"python3 {self.GATE} --dry-run")
        result = good.run(self.GATE, "--dry-run")
        self.assert_accepts(result, rf"^Dry run OK: {len(rules)} match-gated rule\(s\) compile "
                                    r"with pySigma\.$")
        self.assert_saw(result, r"^OK \(compile\)  k8s_static_pod_mirror_create\.yml  ")

    def test_rejects_rule_that_is_not_yaml(self):
        """The `detection:` key of a rule gets a flow sequence that never closes: the
        file is not YAML, so no backend can read the rule."""
        tree = self.tree()
        tree.replace(self.RULE, "\ndetection:\n", "\ndetection: [unclosed\n")
        result = tree.run(self.GATE, "--dry-run")
        self.assert_rejects(
            result,
            r"^ERROR compile k8s_static_pod_mirror_create\.yml: while parsing a flow sequence$",
            exit_code=1)
        self.assert_saw(result, r"^Dry run FAILED: \d+ compile error\(s\)\.$")

    def test_ci_runs_the_negative_control_on_the_three_pre_emulation_logs(self):
        self.assert_ci_runs(self.GATE, "--audit-log /tmp/pre-emulation-audit.log",
                            "--cri-log /tmp/pre-emulation-cri.jsonl",
                            "--file-log /tmp/pre-emulation-file.jsonl", "--expect-miss")

    def test_control_negative_control_holds_on_benign_logs(self):
        """CONTROL of the negative control: three logs with records, none from the
        emulation, and the records that the two false-positive controls need."""
        good = self.good()
        audit, cri, files = self.write_logs(good)
        result = good.run_step(self.negative_control_step())
        self.assert_accepts(result, r"^Negative control held: the baseline alone does not pass "
                                    r"any rule\.$")
        self.assert_saw(result, rf"^Loaded {audit} audit event\(s\) from ")
        self.assert_saw(result, rf"^Loaded {cri} pod sandbox\(es\) from ")
        self.assert_saw(result, rf"^Loaded {files} file event\(s\) from ")
        self.assert_saw(result, r"^  control held: the CRI rule matched none of the \d+ "
                                r"API-scheduled sandbox\(es\)\.$")
        self.assert_saw(result, rf"^  control held: each rule has its log, and the audit log "
                                rf"holds {audit} audit event\(s\)\.$")

    def test_rejects_pre_emulation_log_that_holds_an_emulation_record(self):
        """Definition of done 2 for Kubernetes. The audit log captured before the
        emulation already holds the mirror-pod create of Procedure A, beside the
        benign records: the audit rule passes without the emulation. The CRI log and
        the file log are the logs of the control, so this is the one defect."""
        good = self.good()
        audit, _, _ = self.write_logs(good)
        records = write_log(good, self.AUDIT,
                            self.FOLDER + "k8s_static_pod_mirror_create.cases.jsonl",
                            "user-creates-pod", "scheduler-binding", "mirror-create-procA")
        self.assertEqual(records, audit + 1)
        step = self.negative_control_step()
        # --report does not waive a rule that passed: the step with --report (a
        # variant: no workflow runs it) fails in the same way.
        for variant in (step, with_report(self, step)):
            result = good.run_step(variant)
            self.assert_rejects(
                result,
                r"^PASS  \[A/B\] k8s_static_pod_mirror_create\.yml: matched an emulation pod "
                r"[\s\S]*^NEGATIVE CONTROL FAILED: 1 rule\(s\) passed on logs captured before "
                r"the emulation ran \(a gate matched\)\.$",
                exit_code=1)
            # The three controls of the logs held: the rule that passed is the failure.
            self.assertNotRegex(result.stdout, r"(?m)^  CONTROL FAILED: ")
            self.assertEqual(len(re.findall(r"^PASS  \[", result.stdout, re.MULTILINE)), 1)
            self.assertNotIn("Negative control held", result.stdout)

    def test_rejects_negative_control_on_an_empty_cri_log(self):
        """A CRI log without one API-scheduled sandbox gives the false-positive
        control nothing to test: this validator fails it as vacuous. The line of the
        failure names the log and the number of sandboxes that it holds."""
        good = self.good()
        self.write_logs(good, cri=False)
        result = good.run_step(self.negative_control_step())
        self.assert_rejects(
            result,
            r"^  CONTROL FAILED: no API-scheduled sandbox \(config\.source=api\) in the CRI "
            r"log, so the false-positive control proves nothing",
            exit_code=1)
        self.assert_saw(result, r"^  CONTROL FAILED: no API-scheduled sandbox .* \(the CRI log "
                                r"\S+/pre-emulation-cri\.jsonl holds 0 pod sandbox\(es\)\)$")
        self.assert_saw(result, r"^FAILED: 1 control\(s\) failed\.$")

    def test_rejects_negative_control_on_a_cri_log_without_pod_annotations(self):
        """The CRI log holds sandboxes, and none is API-scheduled: one snapshot of two
        sandboxes that carry no annotation (a sensor that does not record them). The
        same control fails, and its line gives the number of sandboxes of the log."""
        good = self.good()
        self.write_logs(good)
        self.assertEqual(self.write_cri_log_without_annotations(good), 2)
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, r"^Loaded 2 pod sandbox\(es\) from ")
        self.assert_rejects(
            result,
            r"^  CONTROL FAILED: no API-scheduled sandbox \(config\.source=api\) in the CRI "
            r"log, so the false-positive control proves nothing; .* \(the CRI log "
            r"\S+/pre-emulation-cri\.jsonl holds 2 pod sandbox\(es\)\)$",
            exit_code=1)
        self.assert_saw(result, r"^FAILED: 1 control\(s\) failed\.$")

    def test_rejects_strict_run_on_a_cri_log_without_pod_annotations(self):
        """The false-positive control of the CRI rule is a control of a strict run too
        (no --expect-miss: the run on the logs of the emulation). A strict run on
        three logs, of which the CRI log holds sandboxes and no API-scheduled one,
        fails on that control. Its line names the log and the number of sandboxes
        that the log holds, as in the negative control. The verdict is the failed
        control: the run does not come to its line about the rules that missed."""
        good = self.good()
        self.write_logs(good)
        self.assertEqual(self.write_cri_log_without_annotations(good), 2)
        cri = good.tmp_path(self.CRI)
        result = good.run(self.GATE, "--audit-log", good.tmp_path(self.AUDIT),
                          "--cri-log", cri, "--file-log", good.tmp_path(self.FILE))
        self.assert_saw(result, rf"^Loaded 2 pod sandbox\(es\) from {re.escape(cri)}$")
        self.assert_rejects(
            result,
            r"^  CONTROL FAILED: no API-scheduled sandbox \(config\.source=api\) in the CRI "
            r"log, so the false-positive control proves nothing; .* \(the CRI log "
            rf"{re.escape(cri)} holds 2 pod sandbox\(es\)\)$",
            exit_code=1)
        self.assert_saw(result, r"^FAILED: 1 control\(s\) failed\.$")
        self.assertNotRegex(result.stdout, r"(?m)^FAILED: \d+ rule\(s\) ")
        # The control of the pre-emulation logs is for the negative control only.
        self.assertNotIn("Pre-emulation logs", result.stdout)
        self.assertNotIn("NEGATIVE CONTROL", result.stdout)

    def test_rejects_negative_control_on_a_file_log_without_a_kubeadm_write(self):
        """A file log without one kubeadm manifest write gives the false-positive
        control of the file rule nothing to test: the validator fails it as vacuous.
        The log holds two file events that are not such a write. The line of the
        failure names the log and the number of file events that it holds."""
        good = self.good()
        audit, cri, _ = self.write_logs(good)
        self.assertGreater(min(audit, cri), 0)
        files = write_log(good, self.FILE,
                          self.FOLDER + "linux_static_pod_manifest_write.cases.jsonl",
                          "writes-pki-not-manifests", "dpkg-writes-tmp-file")
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {files} file event\(s\) from ")
        self.assert_rejects(
            result,
            r"^  CONTROL FAILED: no /usr/bin/kubeadm write under /etc/kubernetes/manifests/ in "
            r"the file log, so the false-positive control proves nothing; .* \(the file log "
            rf"\S+/pre-emulation-file\.jsonl holds {files} file event\(s\)\)$",
            exit_code=1)
        self.assert_saw(result, r"^FAILED: 1 control\(s\) failed\.$")

    def test_rejects_negative_control_on_an_empty_audit_log(self):
        """An audit log without records fails the negative control, as an empty CRI
        log does. (This was the known gap
        staticpod-negative-control-empty-audit-log.)"""
        good = self.good()
        # The artifact is bad: the audit log holds no record. The other two logs
        # hold the records of the control, so this is the one defect.
        audit, cri, files = self.write_logs(good, audit=False)
        self.assertEqual(audit, 0)
        self.assertGreater(min(cri, files), 0)
        result = good.run_step(self.negative_control_step())
        # The gate read the three logs (the lines are printed before any verdict).
        self.assert_saw(result, r"^Loaded 0 audit event\(s\) from ")
        self.assert_saw(result, rf"^Loaded {cri} pod sandbox\(es\) from ")
        self.assert_saw(result, rf"^Loaded {files} file event\(s\) from ")
        self.assert_saw(result, r"^  CONTROL FAILED: no audit event in the pre-emulation audit "
                                r"log \S+/pre-emulation-audit\.log \(0 records read from 0 "
                                r"non-blank line\(s\)\), so the negative control proves nothing "
                                r"for the audit rule$")
        self.assert_saw(result, r"^FAILED: 1 control\(s\) failed\.$")
        self.assert_rejects(
            result,
            r"(?i)^\s*(NEGATIVE CONTROL FAILED|CONTROL FAILED|FAILED|ERROR)\b.*(\baudit\b.*"
            r"(empty|vacuous|proves nothing|no (event|record))|(no|0) audit (event|record))",
            exit_code=1)

    def test_rejects_negative_control_on_an_audit_log_of_unparsable_lines(self):
        """An audit log with bytes and without a record (two lines that are not JSON):
        the audit rule gets nothing to read, and the control of the audit log fails.
        Each of the two lines is named too: a capture can cut only the last line of a
        log, and the last line here ends with a line feed. (Before, the loader
        skipped each line that json refused, named neither, and the run ended with
        `FAILED: 1 control(s) failed.`)"""
        good = self.good()
        self.write_logs(good)
        write_text_log(good, self.AUDIT, "audit: no JSON here\n\n{\"kind\": \"Event\", \n")
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, r"^Loaded 0 audit event\(s\) from ")
        log = r"^ERROR: the audit log \S+/pre-emulation-audit\.log, line "
        self.assert_saw(result, log + r"1: not JSON \(Expecting value, at character 1\)$")
        self.assert_saw(result, log + r"3: not JSON \(Expecting property name enclosed in double "
                                      r"quotes, at character 18\); a capture can cut only the "
                                      r"last line of a log, and a cut line has no line feed$")
        self.assert_saw(
            result,
            r"^  CONTROL FAILED: no audit event in the pre-emulation audit log \S+/"
            r"pre-emulation-audit\.log \(0 records read from 2 non-blank line\(s\)\), so the "
            r"negative control proves nothing for the audit rule$")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_rejects(result, LINES_NOT_RECORDS.format(2), exit_code=1)

    def cri_join_step(self):
        """The lines of the collect step of the job validate that join the CRI sensor
        logs of the two nodes in /tmp/cri-pods.jsonl, as a step of their own: from the
        line that empties the joined log to the end of the loop after it. The other
        lines of that step need a cluster and root."""
        joined = ": > /tmp/cri-pods.jsonl"
        step = gatelib.ci_step("validate-staticpod-detections.yml", "validate", joined)
        lines = step.run.splitlines()
        start = [n for n, line in enumerate(lines) if line.strip() == joined]
        self.assertEqual(len(start), 1, f"the collect step holds `{joined}` {len(start)} time(s)")
        end = next(n for n in range(start[0], len(lines)) if lines[n].strip() == "done")
        self.assertIn("docker exec", "\n".join(lines[start[0]:end]))
        return step._replace(run="\n".join(lines[start[0]:end + 1]) + "\n")

    def test_control_the_joined_cri_log_holds_only_complete_lines(self):
        """CONTROL of the collect step: it joins the copies of the CRI sensor logs of
        the two nodes in /tmp/cri-pods.jsonl. The sensor of a node writes while `cat`
        copies its log, so a copy can end with a snapshot without its end and its
        line feed. The reader skips such a line only as the last line of its log: in
        the joined log the cut line of the first node is before the lines of the
        second node, and the run fails on it. (Before, the step joined the copies as
        they were, and the reader skipped each line that json refused: the cut line,
        which held the first snapshot of the second node, was lost without a word.)

        The lines of the step run with a stub of `docker`: the copy of the control
        plane ends with a cut snapshot, and the copy of the worker ends with a line
        feed. The joined log holds the complete snapshot of each node, one notice
        names the control plane, and the negative control reads the joined log with
        no ERROR line, counts the two sandboxes and holds."""
        good = self.good()
        sidecar = self.FOLDER + "k8s_cri_static_pod_start.cases.jsonl"
        cases = {case["name"]: case for case in good.read_jsonl(sidecar)}
        snapshots = [json.dumps({"items": [cases[name]["events"][0]]}) + "\n"
                     for name in ("api-scheduled-target-pod", "coredns-deployment-pod")]
        write_text_log(good, "node-copies/kind-control-plane", snapshots[0] + '{"items": [{"id": "')
        write_text_log(good, "node-copies/kind-worker", snapshots[1])
        stub = ('test "$1 $3 $4" = "exec cat /var/log/cri-pods.jsonl" && '
                'exec cat "$NODE_COPIES/$2"')
        joined = good.run_step(self.cri_join_step(), programs={"docker": stub},
                               env={"CLUSTER_NAME": "kind",
                                    "NODE_COPIES": good.tmp_path("node-copies")})
        self.assertEqual(joined.returncode, 0, joined.describe())
        with open(good.tmp_path("cri-pods.jsonl"), encoding="utf-8", newline="") as fh:
            self.assertEqual(fh.read(), "".join(snapshots))
        notice = ("::notice title=collect::the copy of the CRI sensor log of {} ends with a "
                  "line without a line feed")
        self.assertIn(notice.format("kind-control-plane"), joined.stdout)
        self.assertNotIn(notice.format("kind-worker"), joined.stdout)
        self.write_logs(good)
        with open(good.tmp_path("cri-pods.jsonl"), "rb") as src, \
                open(good.tmp_path(self.CRI), "wb") as dst:
            dst.write(src.read())
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, r"^Loaded 2 pod sandbox\(es\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^ERROR")
        self.assert_accepts(result, r"^Negative control held")

    def test_rejects_negative_control_on_a_missing_audit_log(self):
        """The capture left no audit log (a private copy: the shared copy keeps the
        logs of the other tests). The CRI log and the file log are there, so this is
        the one defect. Before, the audit rule was a SKIP and the control held."""
        tree = self.tree()
        self.write_logs(tree)
        os.remove(tree.tmp_path(self.AUDIT))
        result = tree.run_step(self.negative_control_step())
        self.assert_rejects(
            result,
            r"^  CONTROL FAILED: the pre-emulation audit log \S+/pre-emulation-audit\.log was "
            r"not found, so the negative control read no audit event and proves nothing for "
            r"the audit rule$",
            exit_code=1)
        self.assert_saw(result, r"^FAILED: 1 control\(s\) failed\.$")
        self.assertNotIn("Negative control held", result.stdout)

    def test_rejects_negative_control_on_empty_logs_with_report(self):
        """--report makes a rule miss non-fatal. It does not waive a failed control of
        the negative control: on three empty logs the step with --report (a variant:
        no workflow runs it) fails as the step of CI does, with the same three
        CONTROL FAILED lines and the same FAILED line."""
        good = self.good()
        # The artifact is bad: no log of the negative control holds a record.
        self.assertEqual([write_log(good, name) for name in (self.AUDIT, self.CRI, self.FILE)],
                         [0, 0, 0])
        step = self.negative_control_step()
        plain = good.run_step(step)
        result = good.run_step(with_report(self, step))
        self.assert_saw(result, r"^  CONTROL FAILED: no API-scheduled sandbox .* \(the CRI log "
                                r"\S+/pre-emulation-cri\.jsonl holds 0 pod sandbox\(es\)\)$")
        self.assert_saw(result, r"^  CONTROL FAILED: no /usr/bin/kubeadm write .* \(the file "
                                r"log \S+/pre-emulation-file\.jsonl holds 0 file event\(s\)\)$")
        self.assert_saw(result, r"^FAILED: 3 control\(s\) failed\.$")
        self.assert_rejects(
            result,
            r"^  CONTROL FAILED: no audit event in the pre-emulation audit log \S+/"
            r"pre-emulation-audit\.log \(0 records read from 0 non-blank line\(s\)\), so the "
            r"negative control proves nothing for the audit rule$",
            exit_code=1)
        self.assertNotIn("not gated (--report)", result.stdout)
        self.assertNotIn("Negative control held", result.stdout)
        # The same lines as the step of CI, which fails in the same way.
        failures = r"^  CONTROL FAILED: .*$|^FAILED: .*$"
        self.assertEqual(plain.returncode, 1, plain.describe())
        self.assertEqual(re.findall(failures, result.stdout, re.MULTILINE),
                         re.findall(failures, plain.stdout, re.MULTILINE))

    def test_json_report_says_that_the_control_of_an_empty_audit_log_failed(self):
        """The --json report holds the three controls of the pre-emulation logs. For
        logs with records each one says `held`. For an audit log without a record the
        control of the logs says `FAILED` and names the log, and the other two still
        say `held`. (The step with --json is a variant: no workflow runs it.)"""
        good = self.good()
        step = with_options(self, self.negative_control_step(), "--json /tmp/staticpodneg.json")
        inputs = "each rule has its pre-emulation log, and the audit log holds a record"

        def controls():
            result = good.run_step(step)
            with open(good.tmp_path("staticpodneg.json"), encoding="utf-8") as fh:
                report = json.load(fh)
            self.assertEqual((report["mode"], report["exit"]),
                             ("expect-miss", result.returncode), result.describe())
            self.assertEqual(len(report["controls"]), 3, report["controls"])
            self.assertEqual(report["controls"][0]["control"], inputs)
            return (result, [entry["status"] for entry in report["controls"]],
                    report["controls"][0]["detail"])

        self.write_logs(good)
        result, states, detail = controls()
        self.assertEqual((result.returncode, states, detail), (0, ["held"] * 3, ""),
                         result.describe())
        self.assertEqual(self.write_logs(good, audit=False)[0], 0)
        result, states, detail = controls()
        self.assertEqual((result.returncode, states), (1, ["FAILED", "held", "held"]),
                         result.describe())
        self.assertRegex(detail, r"^no audit event in the pre-emulation audit log \S+/"
                                 r"pre-emulation-audit\.log \(0 records read from 0 non-blank "
                                 r"line\(s\)\), so the negative control proves nothing for the "
                                 r"audit rule$")

    def rejects_without(self, option, reason, *more_variants):
        """The step without one of its three logs (a variant: CI gives each log). The
        three logs of the control are in /tmp/, so the option is the one thing that
        is missing. Before, the rule of that log was a SKIP and the control held.
        more_variants: other variants of the step that must fail in the same way
        (with_empty_value)."""
        good = self.good()
        self.write_logs(good)
        for variant in (without_option,) + more_variants:
            result = good.run_step(variant(self, self.negative_control_step(), option))
            self.assert_rejects(result, reason, exit_code=1)
            self.assert_saw(result, r"^FAILED: 1 control\(s\) failed\.$")
            self.assertNotIn("Negative control held", result.stdout)
            if option.startswith("--audit-log"):
                # Not given, or given with an empty value: no path is read.
                self.assert_saw(result, r"^No audit log given \(--audit-log\)\.$")
                self.assertNotIn("Audit log not found", result.stdout)

    def test_rejects_negative_control_without_the_audit_log(self):
        """Also with an empty value of the option (`--audit-log ''`), which counts as
        a log that is not given."""
        self.rejects_without(
            "--audit-log /tmp/pre-emulation-audit.log",
            r"^  CONTROL FAILED: no pre-emulation audit log was given \(--audit-log\), so the "
            r"negative control read no audit event and proves nothing for the audit rule$",
            with_empty_value)

    def test_rejects_negative_control_without_the_cri_log(self):
        self.rejects_without(
            "--cri-log /tmp/pre-emulation-cri.jsonl",
            r"^  CONTROL FAILED: no pre-emulation CRI log was given \(--cri-log\), so the "
            r"negative control read no record for the CRI rule and proves nothing for it$")

    def test_rejects_negative_control_without_the_file_log(self):
        self.rejects_without(
            "--file-log /tmp/pre-emulation-file.jsonl",
            r"^  CONTROL FAILED: no pre-emulation file log was given \(--file-log\), so the "
            r"negative control read no record for the file rule and proves nothing for it$")

    def test_rejects_negative_control_without_any_log(self):
        """The command names no log at all. Before, on a machine without the default
        audit log, the validator printed `SKIP: no log to validate against (exit 0).`:
        a negative control that judged nothing, and a green step."""
        good = self.good()
        self.write_logs(good)
        step = self.negative_control_step()
        for option in ("--audit-log /tmp/pre-emulation-audit.log",
                       "--cri-log /tmp/pre-emulation-cri.jsonl",
                       "--file-log /tmp/pre-emulation-file.jsonl"):
            step = without_option(self, step, option)
        result = good.run_step(step)
        self.assert_rejects(result, r"^FAILED: 3 control\(s\) failed\.$", exit_code=1)
        self.assertEqual(len(re.findall(r"^  CONTROL FAILED: no pre-emulation (audit|CRI|file) "
                                        r"log was given ", result.stdout, re.MULTILINE)), 3)
        self.assertNotIn("SKIP: no log", result.stdout)

    def test_control_strict_run_without_a_log_is_a_skip(self):
        """CONTROL of a strict run that finds no log at all: SKIP, exit 0."""
        strict_runs_without_a_log(self, r"^SKIP: no log to validate against \(exit 0\)\.$")

    def test_rejects_a_line_that_is_not_a_record_in_each_log(self):
        """A line of `[]` or of `{}` after the records of the audit log, the CRI log or
        the file log (six runs of the step, each with one bad line), and a `[]` line of
        the file log in a strict run with --report."""
        rejects_a_line_that_is_not_a_record_in_each_log(self)

    def test_rejects_a_snapshot_that_holds_no_sandbox(self):
        """After the healthy sandboxes, the CRI log holds one more snapshot (five runs):
        one whose one item is `{}` (an object without an id and a name), two whose
        "items" is not a list (`null`, `{}`), and two whose one item has an id and a
        metadata object without a name, or a name and no id. Before, the first counted
        as one sandbox (the objects without an id shared the id None), and the next two
        as snapshots without a sandbox. The API server validator has the same reader
        (class LogReaderText) and runs the first of the five."""
        rejects_lines_that_are_not_records(self, "cri", BAD_SNAPSHOTS)

    def test_rejects_a_snapshot_of_two_items_that_are_not_sandboxes_as_one_line(self):
        """After the healthy sandboxes, the CRI log holds one snapshot of two items that
        are not sandboxes (`{}`, `{}`). Each item gets its ERROR line, and the FAILED
        line counts one line of the logs: it counts lines, not problems. So does the
        --json report (`log_problems`: 1 line, 2 problems). (The step with --json is a
        variant: no workflow runs it.)"""
        good = self.good()
        _, cri, _ = self.write_logs(good)
        with open(good.tmp_path(self.CRI), "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"items": [{}, {}]}) + "\n")
        result = good.run_step(with_options(self, self.negative_control_step(),
                                            "--json /tmp/staticpoditems.json"))
        self.assert_saw(result, rf"^Loaded {cri} pod sandbox\(es\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assertEqual(re.findall(r"^ERROR: the CRI log \S+/pre-emulation-cri\.jsonl, line "
                                    r"(\d+), item (\d+) of the snapshot: "
                                    + NOT_A_RECORD["{}"]["cri"] + "$", result.stdout, re.M),
                         [(str(cri + 1), "1"), (str(cri + 1), "2")])
        self.assert_rejects(result, LINES_NOT_RECORDS.format(1), exit_code=1)
        with open(good.tmp_path("staticpoditems.json"), encoding="utf-8") as fh:
            report = json.load(fh)
        self.assertEqual([(p["log"], p["lines"], p["problems"]) for p in report["log_problems"]],
                         [("CRI log", 1, 2)])

    def test_control_a_sandbox_counts_once_at_its_first_line(self):
        """CONTROL of the count of a CRI log. The sensor writes a snapshot at each poll,
        so one sandbox is on many lines. After the healthy sandboxes, the CRI log holds
        each of them again, in one snapshot: the Loaded line counts each sandbox once,
        and the negative control holds."""
        good = self.good()
        _, cri, _ = self.write_logs(good)
        with open(good.tmp_path(self.CRI), encoding="utf-8") as fh:
            sandboxes = [json.loads(line) for line in fh]
        self.assertEqual(len({sandbox["id"] for sandbox in sandboxes}), cri)
        with open(good.tmp_path(self.CRI), "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"items": sandboxes}) + "\n")
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {cri} pod sandbox\(es\) from ")
        self.assert_accepts(result, r"^Negative control held: the baseline alone does not pass "
                                    r"any rule\.$")

    def test_rejects_a_file_log_line_with_one_field_of_a_file_event(self):
        """After the healthy file events, the file log holds one more line that has one
        of the two fields of a file event only (two runs): a TargetFilename and no
        Image, and an Image and no TargetFilename. The API server validator has the same
        reader (class LogReaderText) and the same entry of RECORDS for its file log."""
        rejects_lines_that_are_not_records(self, "file", BAD_FILE_EVENTS)

    def test_rejects_a_line_that_is_not_a_record_beside_a_log_without_a_record(self):
        """Two defects in two logs, and the run names both (two runs, each in a private
        copy, started together): the CRI log holds no record and the file log holds a
        `[]` line after its file events, and the other way round. (Each defect alone
        is rejected by another test of this class.) The bad line ends the run before
        the CRI control and the file control, so the control of the pre-emulation logs
        gives the CONTROL FAILED line of the empty log, before the FAILED line of the
        bad line. Its --json entry says FAILED and names both. (The step with --json
        is a variant: no workflow runs it.)"""
        empty_lines = {
            "cri": r"no API-scheduled sandbox \(config\.source=api\) in the CRI log, so the "
                   r"false-positive control proves nothing; does the sensor record carry the "
                   r"pod annotations\? \(the CRI log \S+/pre-emulation-cri\.jsonl holds 0 pod "
                   r"sandbox\(es\)\)",
            "file": r"no /usr/bin/kubeadm write under /etc/kubernetes/manifests/ in the file "
                    r"log, so the false-positive control proves nothing; was the watch added "
                    r"before the cluster was created\? \(the file log \S+/pre-emulation-file"
                    r"\.jsonl holds 0 file event\(s\)\)"}
        runs = []
        for empty, bad, name, log in (("cri", "file", self.FILE, "file log"),
                                      ("file", "cri", self.CRI, "CRI log")):
            tree = self.tree()
            counts = dict(zip(("audit", "cri", "file"), self.write_logs(tree)))
            counts[empty] = write_log(tree, self.CRI if empty == "cri" else self.FILE)
            self.assertEqual(counts[empty], 0)
            with open(tree.tmp_path(name), "a", encoding="utf-8") as fh:
                fh.write("[]\n")
            step = with_options(self, self.negative_control_step(),
                                "--json /tmp/staticpodbad.json")
            runs.append((empty, bad, name, log, counts, tree, tree.start_step(step)))
        for empty, bad, name, log, counts, tree, pending in runs:
            with self.subTest(empty=empty, bad=bad):
                result = pending.result()
                problem = f"line {counts[bad] + 1}: JSON that is not an object (a list)"
                self.assert_saw(result, rf"^ERROR: the {log} \S+/{re.escape(name)}, "
                                        + re.escape(problem) + "$")
                self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
                self.assertEqual(len(re.findall(r"^  CONTROL FAILED: ", result.stdout, re.M)),
                                 1, result.describe())
                self.assert_rejects(result, r"^  CONTROL FAILED: " + empty_lines[empty] + r"\n\n"
                                            + LINES_NOT_RECORDS.format(1)[1:], exit_code=1)
                with open(tree.tmp_path("staticpodbad.json"), encoding="utf-8") as fh:
                    report = json.load(fh)
                self.assertEqual([(c["control"], c["status"]) for c in report["controls"]],
                                 [("each rule has its pre-emulation log, and the audit log "
                                   "holds a record", "FAILED")])
                self.assertRegex(report["controls"][0]["detail"],
                                 "^" + empty_lines[empty] + r"; 1 line\(s\) of the "
                                 r"pre-emulation logs are not records of their log$")
                self.assertEqual([(p["log"], p["lines"], p["shown"])
                                  for p in report["log_problems"]], [(log, 1, [problem])])

    def test_rejects_a_file_log_line_that_is_not_utf8(self):
        """After the healthy file events, the file log holds one more kubeadm write with
        one byte that is not UTF-8 in its Image. A reader that replaced the byte would
        count the line as a file event. The validator names the line and the byte."""
        good = self.good()
        _, _, files = self.write_logs(good)
        event = json.dumps(case_events(good, self.FOLDER + "linux_static_pod_manifest_write"
                                             ".cases.jsonl", "kubeadm-bootstrap-manifest")[0])
        line = event.encode("ascii").replace(b'"Image": "', b'"Image": "\xe9', 1)
        self.assertNotEqual(line, event.encode("ascii"))
        at = line.index(b"\xe9") + 1      # the character of the byte, from 1
        with open(good.tmp_path(self.FILE), "ab") as fh:
            fh.write(line + b"\n")
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {files} file event\(s\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_rejects(result, rf"^ERROR: the file log \S+/pre-emulation-file\.jsonl, line "
                                    rf"{files + 1}: bytes that are not UTF-8 \(the byte 0xe9 at "
                                    rf"character {at} of the line\)$",
                            exit_code=1)

    def test_rejects_log_whose_keys_differ_only_in_letter_case(self):
        """The log of K8sValidator.test_rejects_log_whose_keys_differ_only_in_letter_case
        in the audit log of this validator: after the benign records, the mirror-pod
        create of Procedure A (an emulation record) and two ConfigMap creates whose
        data keys differ only in letter case (`key`, `KEY`). The keys share one column
        of the event table: the validator judges its rules, and the negative control
        fails on the rule that passed. (Before roadmap item R2d the validator ended
        with a ValueError of sigma_eval.EventTable.)"""
        good = self.good()
        audit, _, _ = self.write_logs(good)
        emulation = case_events(good, self.FOLDER + "k8s_static_pod_mirror_create.cases.jsonl",
                                "mirror-create-procA")
        self.assertEqual(len(emulation), 1)
        keys = [K8sValidator.configmap_create(1, "key"), K8sValidator.configmap_create(2, "KEY")]
        with open(good.tmp_path(self.AUDIT), "a", encoding="utf-8") as fh:
            fh.write("".join(json.dumps(event) + "\n" for event in emulation + keys))
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {audit + 3} audit event\(s\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^ERROR: |^  CONTROL FAILED: ")
        self.assertNotIn("Traceback", result.output)
        self.assertEqual(len(re.findall(r"^PASS  \[", result.stdout, re.MULTILINE)), 1)
        self.assert_rejects(
            result,
            r"^PASS  \[A/B\] k8s_static_pod_mirror_create\.yml: matched an emulation pod "
            r"[\s\S]*^NEGATIVE CONTROL FAILED: 1 rule\(s\) passed on logs captured before "
            r"the emulation ran \(a gate matched\)\.$",
            exit_code=1)

    def test_rejects_a_file_event_whose_keys_differ_only_in_letter_case(self):
        """One line of the file log is a file event with the keys `Image` and `image`:
        one event table cannot hold it. The reader names the log and the line, and the
        validator judges no rule."""
        good = self.good()
        _, _, files = self.write_logs(good)
        event = case_events(good, self.FOLDER + "linux_static_pod_manifest_write.cases.jsonl",
                            "kubeadm-bootstrap-manifest")[0]
        with open(good.tmp_path(self.FILE), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(dict(event, image=event["Image"])) + "\n")
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {files} file event\(s\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_saw(result, LINES_NOT_RECORDS.format(1))
        self.assert_rejects(result, rf"^ERROR: the file log \S+/pre-emulation-file\.jsonl, line "
                                    rf"{files + 1}: {ONE_EVENT_TABLE['file']}keys that differ only "
                                    r"by case: Image / image, which SQLite reads as one column "
                                    r"name$", exit_code=1)

    def test_rejects_negative_control_on_a_cri_log_that_is_a_directory(self):
        """The pre-emulation CRI log is a directory (a private copy); the audit log and
        the file log hold the records of the control. It is not a log that was not
        found, and no file to read: the validator names it."""
        tree = self.tree()
        audit, _, _ = self.write_logs(tree)
        os.remove(tree.tmp_path(self.CRI))
        os.makedirs(tree.tmp_path(self.CRI))
        result = tree.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {audit} audit event\(s\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS  |MISS  |SKIP  |Loaded \d+ pod)|not found")
        self.assert_rejects(result, r"^ERROR: the CRI log \S+/pre-emulation-cri\.jsonl is a "
                                    r"directory, not a file\.$", exit_code=1)

    def test_rejects_strict_run_on_a_log_that_is_a_directory(self):
        strict_run_on_a_directory(self)

    def test_rejects_a_ledger_window_that_starts_after_it_ends(self):
        """The validate step of CI (a strict run with --ledger) on the benign records of
        the three sensors. The row of Procedure A has the times of a row of
        2026-11-13: its start is after its end. Before, each gate of A missed its rule
        (MISS rows for the three rules). The row of GAP has a start equal to its end,
        which is a window. Control: the same ledger with the times of A in order is
        read, and the rules are judged."""
        good = self.good()
        for name, sidecar, cases in (
                ("kube-apiserver-audit.log", "k8s_static_pod_mirror_create.cases.jsonl",
                 ("user-creates-pod", "scheduler-binding")),
                ("cri-pods.jsonl", "k8s_cri_static_pod_start.cases.jsonl",
                 ("api-scheduled-target-pod", "coredns-deployment-pod")),
                ("node-file-events.jsonl", "linux_static_pod_manifest_write.cases.jsonl",
                 ("kubeadm-bootstrap-manifest", "writes-pki-not-manifests"))):
            write_log(good, name, self.FOLDER + sidecar, *cases)
        path, result, control = ledger_window_runs(
            self, gatelib.ci_step("validate-staticpod-detections.yml", "validate", "--ledger"),
            ledger_rows("TRR9003", ("A", "B", "GAP"), "A", "GAP"))
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assertEqual(len(re.findall(r"^ERROR", result.stdout, re.M)), 1, result.describe())
        self.assert_rejects(result, rf"^ERROR: ledger {re.escape(path)} line 1 \(TRR9003\.A\): "
                                    + LEDGER_REVERSED, exit_code=1)
        self.assertNotRegex(control.output, r"(?m)^ERROR|Traceback")
        self.assert_saw(control, r"^Loaded 3 ledger row\(s\) from \S+; TRR9003: A exit 0, ")
        self.assert_saw(control, r"^(PASS|MISS)  \[A/B\] k8s_static_pod_mirror_create\.yml: ")

    def test_rejects_a_ledger_or_a_json_report_path_that_the_run_cannot_use(self):
        """A --ledger that is a directory, a ledger line that is not UTF-8, and a --json
        path that is a directory: each is an ERROR line, not a traceback."""
        good = self.good()
        audit, _, _ = self.write_logs(good)
        self.assertGreater(audit, 0)
        folder, ledger, at, (directory, not_utf8) = rejects_paths_that_the_run_cannot_use(
            self, "--audit-log", good.tmp_path(self.AUDIT))
        self.assert_rejects(directory, rf"^ERROR: ledger {re.escape(folder)} is a directory, not "
                                       r"a file\.$", exit_code=1)
        self.assert_rejects(not_utf8, rf"^ERROR: ledger {re.escape(ledger)} line 1: bytes that "
                                      rf"are not UTF-8 \(the byte 0xe9 at character {at} of the "
                                      r"line\)$", exit_code=1)

    def test_control_strict_run_with_only_the_audit_log_skips_the_other_rules(self):
        """CONTROL of a strict run with one log (a local run on an audit log): the
        audit rule fires on the mirror-pod creates of the emulation, the CRI rule and
        the file rule are skipped for lack of a log, and the run exits 0. A log that
        is not given is a failed control only in the negative control."""
        good = self.good()
        log = "strict-audit.log"
        records = write_log(good, log, self.FOLDER + "k8s_static_pod_mirror_create.cases.jsonl",
                            "mirror-create-procA", "mirror-create-ghost-404",
                            "mirror-create-url-procB")
        result = good.run(self.GATE, "--audit-log", good.tmp_path(log))
        self.assert_accepts(result, r"^The rule\(s\) with a log fired on the emulated telemetry; "
                                    r"2 rule\(s\) skipped for lack of a log\.$")
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        self.assert_saw(result, r"^PASS  \[A/B\] k8s_static_pod_mirror_create\.yml: matched every "
                                r"emulation pod ")
        self.assertEqual(re.findall(r"^SKIP  \[.*\] (\w+\.yml): no (cri|file) log given$",
                                    result.stdout, re.MULTILINE),
                         [("k8s_cri_static_pod_start.yml", "cri"),
                          ("linux_static_pod_manifest_write.yml", "file")])
        self.assertNotIn("CONTROL FAILED", result.stdout)
        self.assertNotIn("Pre-emulation logs", result.stdout)


class ApiserverValidator(gatelib.GateCase):
    """detections/validate_apiserver_detections.py (TRR9004 and later).

    --dry-run, and the negative-control step of the two jobs of
    validate-apiserver-detections.yml (validate, and validate-recommended with
    --policy recommended) on the three pre-emulation logs. Each log must be given
    and must hold a record. For the file log, the capture step of the two jobs
    converts the canary read of the file sensor step; the tests run those lines
    of the step on a constructed raw audit log, in which the SYSCALL record of the
    canary event holds the audit key that the file sensor step gives to its watch
    on ca.crt."""

    GATE = "detections/validate_apiserver_detections.py"
    PARTS = gatelib.DETECTIONS
    RULE = "detections/sigma/T1098.006/k8s_rbac_write.yml"
    AUDIT, CRI, FILE = "pre-emulation-audit.log", "pre-emulation-cri.jsonl", \
        "pre-emulation-file.jsonl"

    VACUOUS = r"A negative control that read no record cannot fail, so it proves nothing\.$"
    NO_AUDIT = (r"^NEGATIVE CONTROL FAILED: the pre-emulation audit log \S+/pre-emulation-audit"
                r"\.log holds no audit event \(0 records read from 0 non-blank line\(s\)\)\. "
                + VACUOUS)
    NO_CRI = (r"^NEGATIVE CONTROL FAILED: the pre-emulation CRI log \S+/pre-emulation-cri\.jsonl "
              r"holds no pod sandbox \(0 records read from 0 non-blank line\(s\)\)\. " + VACUOUS)
    NO_FILE = (r"^NEGATIVE CONTROL FAILED: the pre-emulation file log \S+/pre-emulation-file"
               r"\.jsonl holds no file event \(0 records read from 0 non-blank line\(s\)\)\. "
               + VACUOUS)
    # The raw log of the capture step, in /tmp/: the copy of the audit log of the runner
    # that its converter lines read.
    RAW = "pre-audit-raw.log"
    # A raw audit log (/var/log/audit/audit.log of the runner) with two events, in the
    # record format of auditd. It is constructed: no kind run wrote it. The first event
    # is the canary read of the file sensor step: `cat` in the node opens the ca.crt
    # beside the watched token, and the SYSCALL record holds the key of that watch
    # ({canary}: the test takes the key from the sensor step). The second event holds
    # the key of another watch.
    RAW_AUDIT = (
        'type=SYSCALL msg=audit(1793902558.512:4711): arch=c000003e syscall=257 success=yes '
        'exit=3 a0=ffffff9c a1=7ffc8d2e4f52 a2=0 a3=0 items=1 ppid=4170 pid=4188 '
        'auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) '
        'ses=4294967295 comm="cat" exe="/usr/bin/cat" subj=unconfined key="{canary}"\n'
        'type=CWD msg=audit(1793902558.512:4711): cwd="/"\n'
        'type=PATH msg=audit(1793902558.512:4711): item=0 name="/var/lib/kubelet/pods/'
        '4f1c2d3e-6a7b-48c9-90de-1122334455aa/volumes/kubernetes.io~projected/'
        'kube-api-access-7x9kz/ca.crt" inode=57 dev=00:4c mode=0100644 ouid=0 ogid=0 '
        'rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0\n'
        'type=PROCTITLE msg=audit(1793902558.512:4711): proctitle=636174002F7661722F6C6962\n'
        'type=SYSCALL msg=audit(1793902559.101:4712): arch=c000003e syscall=257 success=yes '
        'exit=3 a0=ffffff9c a1=7ffe01b6ef60 a2=0 a3=0 items=1 ppid=1 pid=612 auid=4294967295 '
        'uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 '
        'comm="cat" exe="/usr/bin/cat" subj=unconfined key="another_watch"\n'
        'type=CWD msg=audit(1793902559.101:4712): cwd="/"\n'
        'type=PATH msg=audit(1793902559.101:4712): item=0 name="/etc/hostname" inode=12 '
        'dev=08:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 '
        'cap_fe=0 cap_fver=0 cap_frootid=0\n')

    def negative_control_step(self, job="validate"):
        return gatelib.ci_step("validate-apiserver-detections.yml", job, "--expect-miss")

    def file_capture_step(self, job="validate"):
        """The lines of the capture step of `job` that make the pre-emulation file log
        from the raw log (/tmp/ + RAW), as a step of their own. The other lines of
        that step need a cluster and root. One of them copies the audit log of the
        runner to the raw log: it must write the path that the converter lines read,
        and it must come before them. The test knows two forms of that line: a pipe
        into `sudo tee`, and a plain redirect of stdout."""
        raw = "/tmp/" + self.RAW
        step = gatelib.ci_step("validate-apiserver-detections.yml", job,
                               "> /tmp/pre-emulation-file.jsonl")
        commands = gatelib._command_lines(step.run)
        lines = [line for line in commands
                 if "/tmp/pre-emulation-file.jsonl" in line and "wc -l" not in line]
        copies = [line for line in commands if "/var/log/audit/audit.log" in line]
        self.assertEqual(len(copies), 1, f"job {job}: {len(copies)} line(s) of the capture "
                                         "step read /var/log/audit/audit.log; wanted 1")
        self.assertRegex(
            copies[0], rf"(?:\| sudo tee {re.escape(raw)} >/dev/null\b"
                       rf"|(?<![>&\d])> ?{re.escape(raw)}(?![\w.-]))",
            f"job {job}: the capture step must copy the audit log of the runner to {raw}, "
            "the raw log that its converter lines read. The test knows two forms of the "
            f"line: a pipe into `sudo tee {raw} >/dev/null`, and a plain redirect of stdout "
            f"(`> {raw}`). "
            "If the line has a new form that still writes a raw log that the runner user "
            "can read, change this pattern. If the raw log has a new name in each line of "
            "the step that names it, change ApiserverValidator.RAW.")
        self.assertGreater(len(lines), 0, f"job {job}: no line makes the file log")
        self.assertLess(commands.index(copies[0]), commands.index(lines[0]),
                        f"job {job}: the raw log must be written before it is converted")
        for line in lines:
            self.assertIn(f"auditd_file_events.py {raw} ", line,
                          f"job {job}: a converter line reads another raw log than {raw}")
        return step._replace(run="\n".join(lines) + "\n")

    def sensor_keys(self, job="validate"):
        """The audit keys of the two watches of the file sensor step of `job`, from
        its `auditctl` lines: (the key of the canary watch on ca.crt, the key of the
        watch on the token file). The file of a watch is found through the shell
        variables of the step, so a variable can get another name. That step has
        `continue-on-error`, so gatelib.ci_step() refuses it: the step comes from
        gatelib.ci_steps()."""
        watches = [(step.run, [line for line in gatelib._command_lines(step.run)
                               if line.startswith("sudo auditctl -a ")])
                   for step in gatelib.ci_steps()
                   if step.workflow == "validate-apiserver-detections.yml" and step.job == job]
        watches = [(run, lines) for run, lines in watches if lines]
        self.assertEqual(len(watches), 1, f"job {job}: {len(watches)} step(s) add an audit "
                                          "watch; wanted the file sensor step only")
        run, lines = watches[0]
        # The value that the step gives each shell variable (`NAME=...` at the start
        # of a line). A watch path names variables, and the test follows them to the
        # file: the name of a variable is not a part of the rule.
        values = dict(re.findall(r"^[ \t]*(\w+)=(.+)$", run, re.MULTILINE))

        def expanded(text):
            for _ in range(8):      # the value of a variable can name a variable
                after = re.sub(r"\$\{(\w+)\}",
                               lambda name: values.get(name.group(1), name.group(0)), text)
                if after == text:
                    break
                text = after
            return text

        keys = []
        for line, wanted in zip(lines, ("ca.crt", "token")):
            found = re.fullmatch(r"sudo auditctl -a always,exit -F path=(\S+) -F perm=r "
                                 r"-F key=([\w.-]+)", line)
            self.assertIsNotNone(found, f"job {job}: the test reads a watch in the form "
                                        "`sudo auditctl -a always,exit -F path=... -F perm=r "
                                        f"-F key=...` (a read watch with one key): {line}")
            # The first watch is the canary watch, on the ca.crt beside the token. The
            # second is the watch on the token file. The path of the canary watch is
            # made from the path of the token (`${TOKEN_FILE%/token}/ca.crt`), so
            # `/ca.crt` is the first question.
            path = expanded(found.group(1))
            file = "ca.crt" if "/ca.crt" in path else "token" if "/token" in path else None
            self.assertEqual(file, wanted,
                             f"job {job}: the first watch of the file sensor step must be "
                             "the canary watch (a path that leads to `/ca.crt`), and the "
                             "second the watch on the token file (a path that leads to "
                             f"`/token`).\n  the line: {line}\n  its path, with the values "
                             f"of the variables of the step: {path}")
            keys.append(found.group(2))
        self.assertEqual(len(lines), 2, f"job {job}: the file sensor step adds "
                                        f"{len(lines)} watch(es); wanted 2")
        return tuple(keys)

    def vacuous_lines(self, result):
        """The number of logs that the run names as a log that gave no record."""
        return len(re.findall(r"^NEGATIVE CONTROL FAILED: .* " + self.VACUOUS, result.stdout,
                              re.MULTILINE))

    def write_logs(self, tree, *more_audit_cases, empty=False):
        """Benign logs for the three sensors, from rule sidecars: RBAC reads for the
        audit log (and the cases of `more_audit_cases`), sandboxes that are not Job
        pods, and file reads that are not a token read by another process.
        empty=True writes three empty files. Returns the three record counts."""
        if empty:
            return tuple(write_log(tree, name) for name in (self.AUDIT, self.CRI, self.FILE))
        return (
            write_log(tree, self.AUDIT, "detections/sigma/T1098.006/k8s_rbac_write.cases.jsonl",
                      "crb-get-recon", "selfsubjectaccessreview-can-i", *more_audit_cases),
            write_log(tree, self.CRI, "detections/sigma/T1053.007/k8s_cri_job_pod.cases.jsonl",
                      "deployment-pod", "static-pod-no-job-label"),
            write_log(tree, self.FILE,
                      "detections/sigma/T1552.007/linux_k8s_sa_token_read.cases.jsonl",
                      "reads-ca-crt-not-token", "kubelet-writes-projected-token"))

    def test_control_dry_run_compiles_every_rule(self):
        """CONTROL: the dry run compiles every rule of MANIFEST and MISS_MANIFEST."""
        good = self.good()
        rules = set(in_source(good, self.GATE, r'^    \("(T[\d.]+)", "(\w+\.yml)", "'))
        self.assertIn(("T1098.006", "k8s_rbac_write.yml"), rules)
        self.assert_documented(f"python3 {self.GATE} --dry-run")
        result = good.run(self.GATE, "--dry-run")
        self.assert_accepts(result, rf"^Dry run OK: {len(rules)} match-gated rule\(s\) compile "
                                    r"with pySigma\.$")
        self.assert_saw(result, r"^OK \(compile\)  T1098\.006/k8s_rbac_write\.yml  ")

    def test_rejects_rule_file_with_two_rules(self):
        """A second rule document is appended to a rule file (a copy of the first).
        A rule file holds one rule: the validators run one query for each file, so
        the second rule would never be evaluated."""
        tree = self.tree()
        tree.append(self.RULE, "---\n" + tree.read(self.RULE))
        result = tree.run(self.GATE, "--dry-run")
        self.assert_rejects(
            result,
            r"^ERROR compile T1098\.006/k8s_rbac_write\.yml: expected one query from "
            r".*k8s_rbac_write\.yml, got 2$",
            exit_code=1)
        self.assert_saw(result, r"^Dry run FAILED: \d+ compile, EXPECTED_MISS or POLICY_GATES "
                                r"error\(s\)\.$")

    def test_ci_runs_the_negative_control_on_the_three_pre_emulation_logs(self):
        self.assert_ci_runs(self.GATE, "--audit-log /tmp/pre-emulation-audit.log",
                            "--cri-log /tmp/pre-emulation-cri.jsonl",
                            "--file-log /tmp/pre-emulation-file.jsonl", "--expect-miss")

    def test_control_negative_control_holds_on_benign_logs(self):
        """CONTROL of the negative control: three logs with records, none from the
        emulation."""
        good = self.good()
        audit, cri, files = self.write_logs(good)
        result = good.run_step(self.negative_control_step())
        self.assert_accepts(result, r"^Negative control held: the baseline alone does not pass "
                                    r"any rule\.$")
        self.assert_saw(result, rf"^Loaded {audit} audit event\(s\) from ")
        self.assert_saw(result, rf"^Loaded {cri} pod sandbox\(es\) from ")
        self.assert_saw(result, rf"^Loaded {files} file event\(s\) from ")

    def test_control_negative_control_of_the_recommended_job_holds_on_benign_logs(self):
        """CONTROL of the same step in the job validate-recommended, which adds
        --policy recommended: the same three logs."""
        good = self.good()
        audit, cri, files = self.write_logs(good)
        result = good.run_step(self.negative_control_step("validate-recommended"))
        self.assert_accepts(result, r"^Negative control held: the baseline alone does not pass "
                                    r"any rule\.$")
        self.assert_saw(result, r"^Audit policy: recommended\. ")
        self.assert_saw(result, rf"^Loaded {audit} audit event\(s\) from ")
        self.assert_saw(result, rf"^Loaded {cri} pod sandbox\(es\) from ")
        self.assert_saw(result, rf"^Loaded {files} file event\(s\) from ")

    def test_control_negative_control_holds_on_the_file_log_of_the_canary_read(self):
        """CONTROL of the file log, as the capture step makes it on a cluster on which
        nothing read the watched token before the emulation: the one file event is the
        canary read of ca.crt. The token rule must not match it, the validator counts
        it, and the negative control holds. The two jobs run the same lines.

        The capture step converts the two audit keys that the file sensor step gives
        to its watches (in the two jobs): a capture that converts another key than
        the key of the canary watch gets no file event on a healthy cluster. The raw
        audit log of the test holds the key of the sensor step. Each converter line
        says on stderr what it read."""
        canary, token = self.sensor_keys()
        self.assertEqual(self.sensor_keys("validate-recommended"), (canary, token))
        self.assertNotEqual(canary, token)
        capture = self.file_capture_step()
        self.assertEqual(capture.run, self.file_capture_step("validate-recommended").run)
        self.assertEqual(
            [line.split("--key ")[1] for line in capture.run.splitlines()],
            [f"{token} > /tmp/pre-emulation-file.jsonl || true",
             f"{canary} >> /tmp/pre-emulation-file.jsonl || true"])
        good = self.good()
        audit, cri, _ = self.write_logs(good)
        os.remove(good.tmp_path(self.FILE))
        write_text_log(good, self.RAW, self.RAW_AUDIT.format(canary=canary))
        captured = good.run_step(capture)
        self.assertEqual(captured.returncode, 0, captured.describe())
        read = (f"auditd_file_events: {good.tmp_path(self.RAW)}: read 7 audit "
                "record(s) of 2 event(s); ")
        self.assertEqual(captured.stderr.splitlines(), [
            read + f"0 event(s) with the key {token}; wrote 0 file event(s); skipped 0 PATH "
                   "item(s)",
            read + f"1 event(s) with the key {canary}; wrote 1 file event(s); skipped 0 PATH "
                   "item(s)"], captured.describe())
        with open(good.tmp_path(self.FILE), encoding="utf-8") as fh:
            events = [json.loads(line) for line in fh]
        self.assertEqual([(os.path.basename(event["TargetFilename"]), event["Image"])
                          for event in events], [("ca.crt", "/usr/bin/cat")])
        self.assertIn("/kubernetes.io~projected/", events[0]["TargetFilename"])
        result = good.run_step(self.negative_control_step())
        self.assert_accepts(result, r"^Negative control held: the baseline alone does not pass "
                                    r"any rule\.$")
        self.assert_saw(result, rf"^Loaded {audit} audit event\(s\) from ")
        self.assert_saw(result, rf"^Loaded {cri} pod sandbox\(es\) from ")
        self.assert_saw(result, r"^Loaded 1 file event\(s\) from ")
        self.assert_saw(result, r"^        file log: 1 file event\(s\), the rule matches 0$")

    def test_rejects_pre_emulation_log_that_holds_an_emulation_record(self):
        """Definition of done 2 for Kubernetes. The audit log captured before the
        emulation already holds the ClusterRoleBinding create of Procedure A.
        --report does not waive a rule that passed: the step with --report (a
        variant: no workflow runs it) fails in the same way."""
        good = self.good()
        self.write_logs(good, "crb-create-view-procA")
        step = self.negative_control_step()
        reported = good.start_step(with_report(self, step))
        for result in (good.run_step(step), reported.result()):
            self.assert_rejects(
                result,
                r"^PASS  \[9004 A-E,G\] k8s_rbac_write\.yml: 1 emulation record\(s\) match$"
                r"[\s\S]*^NEGATIVE CONTROL FAILED: 1 rule\(s\) passed on logs captured before "
                r"the emulation ran\.$",
                exit_code=1)
            self.assertNotIn("Negative control held", result.stdout)

    def test_rejects_negative_control_on_empty_logs(self):
        """A negative control that read no record fails as vacuous: the three logs are
        empty files, and the run names each of them. (This was the known gap
        apiserver-negative-control-empty-logs.)"""
        good = self.good()
        # The artifact is bad: no log of the negative control holds a record.
        self.assertEqual(self.write_logs(good, empty=True), (0, 0, 0))
        result = good.run_step(self.negative_control_step())
        # The gate read the three logs (the lines are printed before any verdict).
        self.assert_saw(result, r"^Loaded 0 audit event\(s\) from ")
        self.assert_saw(result, r"^Loaded 0 pod sandbox\(es\) from ")
        self.assert_saw(result, r"^Loaded 0 file event\(s\) from ")
        self.assert_saw(result, self.NO_AUDIT)
        self.assert_saw(result, self.NO_CRI)
        self.assert_saw(result, self.NO_FILE)
        self.assertEqual(self.vacuous_lines(result), 3)
        self.assert_rejects(
            result,
            r"(?i)^\s*(NEGATIVE CONTROL FAILED|CONTROL FAILED|FAILED|ERROR)\b.*\b(empty|vacuous|"
            r"proves nothing|(no|0) (audit )?(event|record))",
            exit_code=1)

    def test_rejects_negative_control_of_the_recommended_job_on_empty_logs(self):
        """The same three empty files through the step of the job validate-recommended:
        --policy recommended takes the same path."""
        good = self.good()
        self.assertEqual(self.write_logs(good, empty=True), (0, 0, 0))
        result = good.run_step(self.negative_control_step("validate-recommended"))
        self.assert_saw(result, r"^Audit policy: recommended\. ")
        self.assert_saw(result, self.NO_CRI)
        self.assert_saw(result, self.NO_FILE)
        self.assert_rejects(result, self.NO_AUDIT, exit_code=1)

    def test_rejects_negative_control_on_empty_logs_with_report(self):
        """--report makes a rule miss non-fatal. It does not waive a negative control
        that read no record: on three empty logs the step with --report (a variant:
        no workflow runs it) fails as the step of CI does, with the same three
        NEGATIVE CONTROL FAILED lines."""
        good = self.good()
        # The artifact is bad: no log of the negative control holds a record.
        self.assertEqual(self.write_logs(good, empty=True), (0, 0, 0))
        step = self.negative_control_step()
        plain = good.start_step(step)
        result = good.run_step(with_report(self, step))
        plain = plain.result()
        self.assert_saw(result, self.NO_CRI)
        self.assert_saw(result, self.NO_FILE)
        self.assert_rejects(result, self.NO_AUDIT, exit_code=1)
        self.assertEqual(self.vacuous_lines(result), 3)
        self.assertNotIn("not gated (--report)", result.stdout)
        self.assertNotIn("Negative control held", result.stdout)
        # The same lines as the step of CI, which fails in the same way.
        failures = r"^NEGATIVE CONTROL FAILED: .*$"
        self.assertEqual(plain.returncode, 1, plain.describe())
        self.assertEqual(re.findall(failures, result.stdout, re.MULTILINE),
                         re.findall(failures, plain.stdout, re.MULTILINE))

    def test_rejects_negative_control_on_an_empty_audit_log(self):
        """One defect: only the audit log holds no record."""
        good = self.good()
        _, cri, files = self.write_logs(good)
        self.assertEqual(write_log(good, self.AUDIT), 0)
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {cri} pod sandbox\(es\) from ")
        self.assert_saw(result, rf"^Loaded {files} file event\(s\) from ")
        self.assert_rejects(result, self.NO_AUDIT, exit_code=1)
        self.assertEqual(self.vacuous_lines(result), 1)

    def test_rejects_negative_control_on_a_cri_log_of_one_blank_line(self):
        """One defect: only the CRI log holds no sandbox. One blank line is what the
        sensor writes when crictl fails (cri-pod-sensor.sh ends each snapshot with an
        `echo`): 0 records from 0 lines."""
        good = self.good()
        audit, _, files = self.write_logs(good)
        write_text_log(good, self.CRI, "\n")
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {audit} audit event\(s\) from ")
        self.assert_saw(result, r"^Loaded 0 pod sandbox\(es\) from ")
        self.assert_rejects(result, self.NO_CRI, exit_code=1)
        self.assertEqual(self.vacuous_lines(result), 1)

    def test_rejects_negative_control_on_a_cri_log_of_a_snapshot_without_a_sandbox(self):
        """One defect: the CRI log is one snapshot that parsed and holds no sandbox
        (`{"items": []}`). A record of this log is a sandbox, not a line: the message
        gives 0 records and 1 line."""
        good = self.good()
        audit, _, files = self.write_logs(good)
        write_text_log(good, self.CRI, '{"items": []}\n')
        with open(good.tmp_path(self.CRI), encoding="utf-8") as fh:
            self.assertEqual([json.loads(line) for line in fh], [{"items": []}])
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {audit} audit event\(s\) from ")
        self.assert_saw(result, r"^Loaded 0 pod sandbox\(es\) from ")
        self.assert_saw(result, rf"^Loaded {files} file event\(s\) from ")
        self.assert_rejects(
            result,
            r"^NEGATIVE CONTROL FAILED: the pre-emulation CRI log \S+/pre-emulation-cri\.jsonl "
            r"holds no pod sandbox \(0 records read from 1 non-blank line\(s\)\)\. "
            + self.VACUOUS,
            exit_code=1)
        self.assertEqual(self.vacuous_lines(result), 1)

    def test_rejects_negative_control_on_an_empty_file_log(self):
        """One defect: only the file log holds no file event. That is what the capture
        step leaves when auditd recorded no read under the two watch keys (a file
        sensor that did not start). Before, the control held on it."""
        good = self.good()
        audit, cri, _ = self.write_logs(good)
        self.assertEqual(write_log(good, self.FILE), 0)
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {audit} audit event\(s\) from ")
        self.assert_saw(result, rf"^Loaded {cri} pod sandbox\(es\) from ")
        self.assert_saw(result, r"^Loaded 0 file event\(s\) from ")
        self.assert_rejects(result, self.NO_FILE, exit_code=1)
        self.assertEqual(self.vacuous_lines(result), 1)

    def test_rejects_negative_control_on_a_missing_audit_log(self):
        """The capture left no audit log (a private copy: the shared copy keeps the
        logs of the other tests). Before, each audit rule was a SKIP and the control
        held."""
        tree = self.tree()
        self.write_logs(tree)
        os.remove(tree.tmp_path(self.AUDIT))
        result = tree.run_step(self.negative_control_step())
        self.assert_rejects(
            result,
            r"^NEGATIVE CONTROL FAILED: the pre-emulation audit log \S+/pre-emulation-audit\.log "
            r"was not found\. " + self.VACUOUS,
            exit_code=1)
        self.assertEqual(self.vacuous_lines(result), 1)
        self.assertNotIn("Negative control held", result.stdout)

    def rejects_without(self, option, name, *more_variants):
        """The step without one of its three logs (a variant: CI gives each log). The
        three logs of the control are in /tmp/, so the option is the one thing that
        is missing. Before, the rules of that log were a SKIP and the control held.
        more_variants: other variants of the step that must fail in the same way
        (with_empty_value)."""
        good = self.good()
        self.write_logs(good)
        runs = [good.start_step(variant(self, self.negative_control_step(), option))
                for variant in (without_option,) + more_variants]
        for result in [run.result() for run in runs]:
            self.assert_rejects(
                result,
                rf"^NEGATIVE CONTROL FAILED: no pre-emulation {name} was given "
                rf"\({re.escape(option.split()[0])}\)\. " + self.VACUOUS,
                exit_code=1)
            self.assertEqual(self.vacuous_lines(result), 1)
            self.assertNotIn("Negative control held", result.stdout)
            if option.startswith("--audit-log"):
                # Not given, or given with an empty value: no path is read.
                self.assert_saw(result, r"^No audit log given \(--audit-log\)\.$")
                self.assertNotIn("Audit log not found", result.stdout)

    def test_rejects_negative_control_without_the_audit_log(self):
        """Also with an empty value of the option (`--audit-log ''`), which counts as
        a log that is not given."""
        self.rejects_without("--audit-log /tmp/pre-emulation-audit.log", "audit log",
                             with_empty_value)

    def test_rejects_negative_control_without_the_cri_log(self):
        self.rejects_without("--cri-log /tmp/pre-emulation-cri.jsonl", "CRI log")

    def test_rejects_negative_control_without_the_file_log(self):
        self.rejects_without("--file-log /tmp/pre-emulation-file.jsonl", "file log")

    def test_rejects_negative_control_without_any_log(self):
        """The command names no log at all. Before, on a machine without the default
        audit log, the validator printed `SKIP: no log to validate against (exit 0).`:
        a negative control that judged nothing, and a green step."""
        good = self.good()
        self.write_logs(good)
        step = self.negative_control_step()
        for option in ("--audit-log /tmp/pre-emulation-audit.log",
                       "--cri-log /tmp/pre-emulation-cri.jsonl",
                       "--file-log /tmp/pre-emulation-file.jsonl"):
            step = without_option(self, step, option)
        result = good.run_step(step)
        self.assert_rejects(
            result,
            r"^NEGATIVE CONTROL FAILED: no pre-emulation audit log was given \(--audit-log\)\. "
            + self.VACUOUS,
            exit_code=1)
        self.assertEqual(self.vacuous_lines(result), 3)
        self.assertNotIn("SKIP: no log", result.stdout)

    def test_json_report_gives_the_records_of_each_log_and_says_that_an_empty_log_failed(self):
        """The --json report holds the control of the pre-emulation logs, with the
        number of records of each log. For logs with records it says `held`; for a
        file log without a file event it says `FAILED` and names the log. (The step
        with --json is a variant: no workflow runs it.)"""
        good = self.good()
        step = with_options(self, self.negative_control_step(), "--json /tmp/apiserverneg.json")

        def control():
            result = good.run_step(step)
            with open(good.tmp_path("apiserverneg.json"), encoding="utf-8") as fh:
                report = json.load(fh)
            self.assertEqual((report["mode"], report["exit"]),
                             ("expect-miss", result.returncode), result.describe())
            found = [entry for entry in report["controls"]
                     if entry["control"] == "each pre-emulation log is given and holds a record"]
            self.assertEqual(len(found), 1, report["controls"])
            return result, found[0]

        # Each log gets a number of records of its own, so that the report cannot give
        # the number of one log for another: one more near-miss in the audit log, and
        # one file event.
        audit, cri, _ = self.write_logs(good, "serviceaccount-create-procA-setup")
        files = write_log(good, self.FILE,
                          "detections/sigma/T1552.007/linux_k8s_sa_token_read.cases.jsonl",
                          "reads-ca-crt-not-token")
        self.assertEqual(len({audit, cri, files, 0}), 4, (audit, cri, files))
        result, entry = control()
        self.assertEqual((result.returncode, entry["status"], entry["records"], entry["detail"]),
                         (0, "held", {"audit": audit, "cri": cri, "file": files}, ""),
                         result.describe())
        self.assertEqual(write_log(good, self.FILE), 0)
        result, entry = control()
        self.assertEqual((result.returncode, entry["status"], entry["records"]),
                         (1, "FAILED", {"audit": audit, "cri": cri, "file": 0}),
                         result.describe())
        self.assertRegex(entry["detail"],
                         r"^the pre-emulation file log \S+/pre-emulation-file\.jsonl holds no "
                         r"file event \(0 records read from 0 non-blank line\(s\)\)$")

    def test_control_strict_run_without_a_log_is_a_skip(self):
        """CONTROL of a strict run that finds no log at all: SKIP, exit 0."""
        strict_runs_without_a_log(self, r"^SKIP: no log to validate against \(exit 0\)\.$")

    def test_rejects_a_line_that_is_not_a_record_in_each_log(self):
        """A line of `[]` or of `{}` after the records of the audit log, the CRI log or
        the file log (six runs of the step, each with one bad line), and a `[]` line of
        the file log in a strict run with --report."""
        rejects_a_line_that_is_not_a_record_in_each_log(self)

    def test_rejects_a_snapshot_item_that_is_not_a_sandbox(self):
        """After the healthy sandboxes, the CRI log holds one snapshot whose one item is
        `{}`: an object without an id and a name. Before, it counted as one sandbox (the
        objects without an id shared the id None). StaticPodValidator runs the other
        snapshots of BAD_SNAPSHOTS and the lines of BAD_FILE_EVENTS too: the reader is
        one text, and so is each entry of its table of records (class LogReaderText)."""
        rejects_lines_that_are_not_records(self, "cri", list(BAD_SNAPSHOTS)[:1])

    def test_rejects_a_cri_log_line_that_is_not_utf8(self):
        """After the healthy sandboxes, the CRI log holds one more sandbox with one byte
        that is not UTF-8 in its name. A reader that replaced the byte would count the
        line as a sandbox. The validator names the line and the byte."""
        good = self.good()
        _, cri, _ = self.write_logs(good)
        sandbox = {"id": "0" * 63 + "1", "state": "SANDBOX_READY",
                   "metadata": {"name": "utf8-test-pod", "namespace": "default", "attempt": 0}}
        line = json.dumps(sandbox).encode("ascii").replace(b"utf8-test", b"utf8-\xe9test", 1)
        at = line.index(b"\xe9") + 1      # the character of the byte, from 1
        with open(good.tmp_path(self.CRI), "ab") as fh:
            fh.write(line + b"\n")
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {cri} pod sandbox\(es\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_rejects(result, rf"^ERROR: the CRI log \S+/pre-emulation-cri\.jsonl, line "
                                    rf"{cri + 1}: bytes that are not UTF-8 \(the byte 0xe9 at "
                                    rf"character {at} of the line\)$",
                            exit_code=1)

    def test_rejects_log_whose_keys_differ_only_in_letter_case(self):
        """The log of K8sValidator.test_rejects_log_whose_keys_differ_only_in_letter_case
        in the audit log of this validator: after the benign records, the
        ClusterRoleBinding create of Procedure A of TRR9004 (an emulation record) and
        two ConfigMap creates whose data keys differ only in letter case (`key`,
        `KEY`). The keys share one column of the event table: the validator judges
        its rules, and the negative control fails on the rule that passed. (Before
        roadmap item R2d the validator ended with a ValueError of
        sigma_eval.EventTable.)"""
        good = self.good()
        audit, _, _ = self.write_logs(good, "crb-create-view-procA")
        keys = [K8sValidator.configmap_create(1, "key"), K8sValidator.configmap_create(2, "KEY")]
        with open(good.tmp_path(self.AUDIT), "a", encoding="utf-8") as fh:
            fh.write("".join(json.dumps(event) + "\n" for event in keys))
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {audit + 2} audit event\(s\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^ERROR: ")
        self.assertNotIn("Traceback", result.output)
        self.assert_rejects(
            result,
            r"^PASS  \[9004 A-E,G\] k8s_rbac_write\.yml: 1 emulation record\(s\) match$"
            r"[\s\S]*^NEGATIVE CONTROL FAILED: 1 rule\(s\) passed on logs captured before "
            r"the emulation ran\.$",
            exit_code=1)

    def test_rejects_a_sandbox_whose_keys_differ_only_in_letter_case(self):
        """One snapshot of the CRI log holds a sandbox whose metadata has the keys
        `name` and `Name`: one event table cannot hold it. The reader names the log,
        the line and the item, and the validator judges no rule."""
        good = self.good()
        _, cri, _ = self.write_logs(good)
        sandbox = {"id": "0" * 63 + "2", "state": "SANDBOX_READY",
                   "metadata": {"name": "case-test-pod", "Name": "case-test-pod",
                                "namespace": "default", "attempt": 0}}
        with open(good.tmp_path(self.CRI), "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"items": [sandbox]}) + "\n")
        result = good.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {cri} pod sandbox\(es\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_saw(result, LINES_NOT_RECORDS.format(1))
        self.assert_rejects(result, rf"^ERROR: the CRI log \S+/pre-emulation-cri\.jsonl, line "
                                    rf"{cri + 1}, item 1 of the snapshot: {ONE_EVENT_TABLE['cri']}"
                                    r"keys that differ only by case: metadata\.Name / "
                                    r"metadata\.name, which SQLite reads as one column name$",
                            exit_code=1)

    def test_rejects_a_line_that_is_not_a_record_beside_a_log_without_a_record(self):
        """Two defects in two logs, and the run names both: the audit log holds no
        record, and the CRI log holds a `[]` line after its sandboxes. (Each defect
        alone is rejected by another test of this class.) The NEGATIVE CONTROL FAILED
        line of the empty log comes before the FAILED line of the bad line, and the
        --json control of the pre-emulation logs says FAILED and names both. (The
        step with --json is a variant: no workflow runs it.)"""
        good = self.good()
        _, cri, files = self.write_logs(good)
        self.assertEqual(write_log(good, self.AUDIT), 0)
        with open(good.tmp_path(self.CRI), "a", encoding="utf-8") as fh:
            fh.write("[]\n")
        result = good.run_step(with_options(self, self.negative_control_step(),
                                            "--json /tmp/apiserverbad.json"))
        self.assert_saw(result, r"^Loaded 0 audit event\(s\) from ")
        self.assert_saw(result, rf"^ERROR: the CRI log \S+/pre-emulation-cri\.jsonl, line "
                                rf"{cri + 1}: JSON that is not an object \(a list\)$")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assert_rejects(result, self.NO_AUDIT + r"\n\n" + LINES_NOT_RECORDS.format(1)[1:],
                            exit_code=1)
        self.assertEqual(self.vacuous_lines(result), 1)
        with open(good.tmp_path("apiserverbad.json"), encoding="utf-8") as fh:
            report = json.load(fh)
        entry, = [c for c in report["controls"]
                  if c["control"] == "each pre-emulation log is given and holds a record"]
        self.assertEqual((entry["status"], entry["records"]),
                         ("FAILED", {"audit": 0, "cri": cri, "file": files}))
        self.assertRegex(entry["detail"], r"^the pre-emulation audit log \S+/pre-emulation-audit"
                                          r"\.log holds no audit event \(0 records read from 0 "
                                          r"non-blank line\(s\)\); 1 line\(s\) of the "
                                          r"pre-emulation logs are not records of their log$")
        self.assertEqual([(p["log"], p["lines"], p["shown"]) for p in report["log_problems"]],
                         [("CRI log", 1, [f"line {cri + 1}: JSON that is not an object (a "
                                          "list)"])])

    def test_rejects_negative_control_on_a_file_log_that_is_a_directory(self):
        """The pre-emulation file log is a directory (a private copy); the audit log and
        the CRI log hold the records of the control. It is not a log that was not
        found, and no file to read: the validator names it."""
        tree = self.tree()
        audit, cri, _ = self.write_logs(tree)
        os.remove(tree.tmp_path(self.FILE))
        os.makedirs(tree.tmp_path(self.FILE))
        result = tree.run_step(self.negative_control_step())
        self.assert_saw(result, rf"^Loaded {audit} audit event\(s\) from ")
        self.assert_saw(result, rf"^Loaded {cri} pod sandbox\(es\) from ")
        self.assertNotRegex(result.stdout, r"(?m)^(PASS  |MISS  |SKIP  |Loaded \d+ file)|not found")
        self.assert_rejects(result, r"^ERROR: the file log \S+/pre-emulation-file\.jsonl is a "
                                    r"directory, not a file\.$", exit_code=1)

    def test_rejects_strict_run_on_a_log_that_is_a_directory(self):
        strict_run_on_a_directory(self)

    def test_rejects_a_ledger_window_that_starts_after_it_ends(self):
        """The validate step of CI (a strict run with --ledger) on the benign records of
        the three sensors. The row of 9004.b (line 2) has the times of a row of
        2026-11-13: its start is after its end. Before, the gates of 9004 B missed
        their rule (`a procedure has no record of its own`), and the run judged each
        rule before it failed on the ledger. Now it judges no rule. The row of 9004.c
        has a start equal to its end, which is a window. Control: the same ledger with
        the times of 9004.b in order is read, and the rules are judged."""
        good = self.good()
        for name, sidecar, cases in (
                ("kube-apiserver-audit.log", "T1098.006/k8s_rbac_write.cases.jsonl",
                 ("crb-get-recon", "selfsubjectaccessreview-can-i")),
                ("cri-pods.jsonl", "T1053.007/k8s_cri_job_pod.cases.jsonl",
                 ("deployment-pod", "static-pod-no-job-label")),
                ("node-file-events.jsonl", "T1552.007/linux_k8s_sa_token_read.cases.jsonl",
                 ("reads-ca-crt-not-token", "kubelet-writes-projected-token"))):
            write_log(good, name, "detections/sigma/" + sidecar, *cases)
        path, result, control = ledger_window_runs(
            self, gatelib.ci_step("validate-apiserver-detections.yml", "validate", "--ledger"),
            ledger_rows("TRR9004", "abc", "b", "c"))
        self.assertNotRegex(result.stdout, r"(?m)^(PASS|MISS)  \[")
        self.assertEqual(len(re.findall(r"^  \[ledger\] PROBLEM: ", result.stdout, re.M)), 1,
                         result.describe())
        self.assert_saw(result, r"^  \[ledger\] PROBLEM: line 2 \(9004\.b\): " + LEDGER_REVERSED)
        self.assert_rejects(result, r"^FAILED: the emulation ledger has 1 line\(s\) that are not a "
                                    r"usable ledger row \(see \[ledger\] PROBLEM above\); a "
                                    r"corrupt ledger proves nothing, so no rule is judged\.$",
                            exit_code=1)
        self.assertNotRegex(control.output, r"(?m)PROBLEM|^ERROR|Traceback")
        self.assert_saw(control, rf"^Loaded 3 procedure window\(s\) from the emulation ledger "
                                 r"\S+/ledger-in-order\.jsonl$")
        self.assert_saw(control, r"^(PASS|MISS)  \[9004 A-E,G\] k8s_rbac_write\.yml: ")
        self.assertNotIn(path, control.output)

    def test_rejects_a_ledger_or_a_json_report_path_that_the_run_cannot_use(self):
        """A --ledger that is a directory, a ledger line that is not UTF-8 (before, the
        byte became U+FFFD and the row was the row of no procedure), and a --json path
        that is a directory: each is a line that names the path, not a traceback."""
        good = self.good()
        audit, _, _ = self.write_logs(good)
        self.assertGreater(audit, 0)
        folder, ledger, at, (directory, not_utf8) = rejects_paths_that_the_run_cannot_use(
            self, "--audit-log", good.tmp_path(self.AUDIT))
        self.assert_rejects(directory, rf"^ERROR: the emulation ledger {re.escape(folder)} is a "
                                       r"directory, not a file\.$", exit_code=1)
        self.assert_saw(not_utf8, r"^  \[ledger\] PROBLEM: line 1: bytes that are not UTF-8 \(the "
                                  rf"byte 0xe9 at character {at} of the line\)$")
        self.assert_rejects(not_utf8, r"^FAILED: the emulation ledger has 1 line\(s\) that are "
                                      r"not a usable ledger row ", exit_code=1)

    # The rule files of the entries of TRR9026 and TRR9033, whose positive cases pass
    # their MANIFEST gates without a ledger (test_verdict_names_each_trr_that_manifest_grades).
    VERDICT_RULES = ("T1572/k8s_pod_portforward", "T1572/k8s_node_proxy_portforward",
                     "T1133/k8s_service_exposed_nodeport_loadbalancer")

    def test_verdict_names_each_trr_that_manifest_grades(self):
        """The verdict line of a strict run names the TRRs that MANIFEST grades, taken
        from MANIFEST: a hand-written line named TRRs that a run did not grade, and
        left out 9039, which it graded. In a private copy, MANIFEST holds only the
        entries of TRR9026 and TRR9033 (a line before `if __name__ == "__main__":` of
        the validator cuts it), and the audit log holds the positive cases of their
        three rules: the run grades those two TRRs and no other. The description of
        --help names the same TRRs; in the good copy it names the TRRs of the labels
        of MANIFEST, as this test counts them."""
        good = self.good()
        labels = in_source(good, self.GATE, r'^    \("T[\d.]+", "\w+\.yml", "\w+",\s+"(\d+) ')
        numbers = sorted({int(number) for number in labels})
        ranges, start = [], numbers[0]
        for low, high in zip(numbers, numbers[1:] + [None]):
            if high != low + 1:
                ranges.append(f"{start}-{low}" if low > start else f"{start}")
                start = high
        self.assertIn(9039, numbers)
        tree = self.tree()
        tree.replace(self.GATE, '\nif __name__ == "__main__":',
                     '\nMANIFEST[:] = [entry for entry in MANIFEST '
                     'if entry[3].split()[0] in ("9026", "9033")]\n\nif __name__ == "__main__":')
        log = "verdict-audit.log"
        events = [event for rule in self.VERDICT_RULES
                  for case in tree.read_jsonl(f"detections/sigma/{rule}.cases.jsonl")
                  if case["kind"] == "positive" for event in case["events"]]
        write_text_log(tree, log, "".join(json.dumps(event) + "\n" for event in events))
        runs = [tree.start(self.GATE, "--audit-log", tree.tmp_path(log)),
                tree.start(self.GATE, "--help"), good.start(self.GATE, "--help")]
        result, cut, full = [run.result() for run in runs]
        self.assertEqual(re.findall(r"^PASS  \[(\d+) ", result.stdout, re.MULTILINE),
                         ["9026", "9026", "9033"], result.describe())
        self.assert_accepts(result, r"^All TRR9026, 9033 match-gated detections fired on the "
                                    r"emulated telemetry\.$")
        self.assert_accepts(cut, r"Validate\s+TRR9026,\s+9033\s+K8s\s+detections\.")
        self.assert_accepts(full, r"Validate\s+TRR" + r",\s+".join(ranges)
                            + r"\s+K8s\s+detections\.")

    def test_control_strict_run_with_only_the_audit_log_gets_no_negative_control(self):
        """CONTROL of a strict run with one log (a local run on an audit log), with
        --report: the rules of the CRI log and of the file log are skipped, the misses
        are reported, and the run exits 0. A log that is not given fails only the
        negative control: a strict run prints no line of that check."""
        good = self.good()
        log = "strict-audit.log"
        records = write_log(good, log, "detections/sigma/T1098.006/k8s_rbac_write.cases.jsonl",
                            "crb-get-recon", "selfsubjectaccessreview-can-i")
        result = good.run(self.GATE, "--audit-log", good.tmp_path(log), "--report")
        self.assert_accepts(result, r"^Reported \d+ miss\(es\); not gated \(--report\)\.$")
        self.assert_saw(result, rf"^Loaded {records} audit event\(s\) from ")
        self.assert_saw(result, r"^SKIP  \[9006 E\] linux_k8s_sa_token_read\.yml: no file log "
                                r"given$")
        self.assert_saw(result, r"^SKIP  \[.*\] k8s_cri_job_pod\.yml: no cri log given$")
        self.assertNotIn("NEGATIVE CONTROL", result.stdout)
        self.assertNotRegex(result.stdout, r"(?m)^Loaded \d+ (pod sandbox|file event)")


class LogReaderText(unittest.TestCase):
    """The log reader of the three Kubernetes validators (read_log(), record_problem(),
    LogError, and the lines that show the problems) is one text. Each validator stays
    standalone, so the text has three copies, and the tests of each validator pin
    what it does. Only the table RECORDS above the reader differs: it holds the logs
    of the validator, and an entry that two validators hold is one text. To change
    the reader, change the three copies in the same change. This class reads the
    files of the repository, and it runs no gate."""

    maxDiff = None
    VALIDATORS = {"detections/validate_k8s_detections.py": ["audit"],
                  "detections/validate_staticpod_detections.py": ["audit", "cri", "file"],
                  "detections/validate_apiserver_detections.py": ["audit", "cri", "file"]}
    # The three marker lines: the table starts at the first, the reader at the second,
    # and the reader ends with the third.
    MARKS = ("# ---- what a record of each log is ", "# ---- the log reader ",
             "# ---- end of the log reader ")

    @classmethod
    def blocks(cls, rel):
        """(table, reader): the text of a validator from the first marker line to the
        second, and from the second to the end of the third."""
        with open(os.path.join(gatelib.REPO, rel), encoding="utf-8") as fh:
            text = fh.read()
        found = [re.findall(rf"(?m)^{re.escape(mark)}", text) for mark in cls.MARKS]
        if [len(f) for f in found] != [1, 1, 1]:
            raise AssertionError(f"{rel}: each of the lines {cls.MARKS} must be in the file one "
                                 "time, at the start of a line")
        starts = [text.index("\n" + mark) + 1 for mark in cls.MARKS]
        if starts != sorted(starts):
            raise AssertionError(f"{rel}: the marker lines are not in the order {cls.MARKS}")
        end = text.index("\n", starts[2])
        return text[starts[0]:starts[1]], text[starts[1]:end]

    @staticmethod
    def entries(table):
        """{source: text} of the entries of RECORDS in a table block."""
        return dict(re.findall(r'(?ms)^    "(\w+)": \{\n(.*?)\},$', table))

    def test_the_reader_is_one_text_in_the_three_validators(self):
        (first, _), *others = self.VALIDATORS.items()
        reader = self.blocks(first)[1]
        self.assertIn("def read_log(path, source):", reader)
        self.assertIn("def record_problem(source, doc):", reader)
        self.assertIn("class LogError(Exception):", reader)
        for rel, _ in others:
            self.assertEqual(self.blocks(rel)[1], reader,
                             f"the log reader of {rel} is not the text of {first}: change the "
                             "three copies in the same change")

    def test_an_entry_of_the_table_is_one_text_in_each_validator(self):
        """Each table holds the sources of its validator (the logs of its MANIFEST),
        and the entry of a source is the same text in each table that holds it. The
        tables of the static pod and API server validators are one text."""
        tables = {rel: self.blocks(rel)[0] for rel in self.VALIDATORS}
        seen = {}
        for rel, sources in self.VALIDATORS.items():
            entries = self.entries(tables[rel])
            self.assertEqual(list(entries), sources, f"{rel}: the entries of RECORDS")
            for source, text in entries.items():
                first = seen.setdefault(source, (rel, text))
                self.assertEqual(text, first[1], f"the entry {source!r} of RECORDS in {rel} is "
                                                 f"not the text of {first[0]}")
        self.assertEqual(tables["detections/validate_apiserver_detections.py"],
                         tables["detections/validate_staticpod_detections.py"])


# sigma_eval.cut_json() and sigma_eval.utf8_cut() on fixed texts and on the prefixes
# of fixed records and of records of a fixed seed. The snippet prints the answers as
# JSON (class CutJson).
CUT_JSON_PROBES = r"""
import json, random, sys, threading
sys.path.insert(0, "detections")
import sigma_eval

RECORDS = [
    {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "requestURI": "/api/v1/x?a=1&b=<2>",
     "user": {"username": "system:admin", "groups": ["a", "b"]}, "n": -12.5, "e": 1e-7,
     "big": 12345678901234567890, "t": True, "f": False, "z": None,
     "s": "caf\u00e9 \U0001F600 \"q\" \\ / \n\t", "empty": {}, "list": [],
     "nested": [[1, [2, {"k": [None]}]], {"a": {"b": {"c": "d"}}}]},
    {"items": [{"id": "abc", "metadata": {"name": "p", "uid": "u"}, "annotations": {}}]},
]
texts = []
for record in RECORDS:
    texts += [json.dumps(record), json.dumps(record, ensure_ascii=False),
              json.dumps(record, separators=(",", ":")),
              # Go writes &, < and > in an audit event as \u0026, \u003c and \u003e.
              json.dumps(record).replace("&", "\\u0026").replace("<", "\\u003c")
              .replace(">", "\\u003e"),
              # A tab is a blank of JSON too: the blanks of the text are tabs.
              json.dumps(record, indent="\t").replace("\n", "\t")]
texts.append('{\t"a":\t1,\t"b":\t[\t]\t}')
# Escapes of a surrogate pair and of each kind, numbers with an exponent, the literals.
texts.append('{"a": -1.5E+10, "b": 2e-3, "c": -0, "d": 0.5, "s": "\\ud83d\\ude00 \\u00e9 '
             '\\n \\t \\" \\\\ \\/ \\b \\f \\r", "l": [true, false, null, {}, []]}')
rnd = random.Random(20261116)

def value(depth=0):
    kind = rnd.randrange(9 if depth < 4 else 6)
    if kind == 0:
        return rnd.choice([0, -1, 12, -3.5, 1e21, 2.5e-7, 10 ** 20, -0.0])
    if kind == 1:
        return rnd.choice([True, False, None])
    if kind < 6:
        return "".join(rnd.choice('ab"\\/\n\t\u00e9\U0001F600&<> x0')
                       for _ in range(rnd.randrange(6)))
    if kind < 8:
        return {"".join(rnd.choice('k"\\\u00e9') for _ in range(rnd.randrange(4))):
                value(depth + 1) for _ in range(rnd.randrange(4))}
    return [value(depth + 1) for _ in range(rnd.randrange(4))]

for _ in range(30):
    record = {"kind": "Event", "x": value(), "y": value(), "z": value()}
    texts += [json.dumps(record), json.dumps(record, ensure_ascii=False),
              json.dumps(record, separators=(",", ":"))]
missed, prefixes = [], 0
for text in texts:
    for end in range(1, len(text)):
        prefixes += 1
        if not sigma_eval.cut_json(text[:end]):
            missed.append(text[:end])
JUNK = ["x", "{", " {", "\x00", "\u200b", "t", '"', "1", "}", ",", "]"]
REFUSED = ['{"a": 1 "b', '{\u200b"kind"', '{"a":1,}', '{"a": "x\\q', '{"a": "x\x01',
           '{"a": "\\uZZZZ", "b', '{"a": 01', '{"a": tru e', '[{"a": 1', '"text',
           '', '   ',
           # NaN, Infinity and -Infinity are not JSON (Python's json reads them), also
           # where the cut is after the word or inside it.
           '{"a":NaN,"b":', '{"a":NaN', '{"a":Infinity', '{"a":-Infinity,"b":', '{"a":Na',
           '{"a":Infin',
           # A word or a number before a blank, an escape that JSON does not have before
           # a blank, and a raw VT in a string: no cut ends so.
           '{"a": tru ', '{"a": 1. ', '{"a": "x\\ ', '{"a": "x\x0b']
# JSON too deep for json: the test that json reads the closed text ends with a
# RecursionError, and the cut is refused. A thread with a stack of 16 MiB: the depth
# that json reads does not then depend on the stack of the process (Python 3.14).
DEEP = {"lists": '{"a":' + "[" * 2000000, "a string in lists": '{"a":' + "[" * 2000000 + '"x'}
deep = {}

def deep_cuts():
    for name, text in DEEP.items():
        try:
            deep[name] = sigma_eval.cut_json(text)
        except BaseException as e:  # noqa: BLE001 - an error is an answer of the probe
            deep[name] = f"{type(e).__name__}: {str(e)[:80]}"

threading.stack_size(16 << 20)
thread = threading.Thread(target=deep_cuts)
thread.start()
thread.join()
UTF8 = {"\u00e9": b"a\xc3", "\u20ac": b"a\xe2\x82", "U+1F600": b"a\xf0\x9f\x98",
        "ED 9F": b"a\xed\x9f", "FF": b"a\xff", "E0 80": b"a\xe0\x80", "ED A0": b"a\xed\xa0",
        "F4 90": b"a\xf4\x90", "80": b"a\x80", "C1": b"a\xc1", "F5": b"a\xf5",
        "C3 before the end": b"a\xc3b\xc3", "UTF-8": "a\u00e9".encode()}
print(json.dumps({
    "texts": len(texts), "prefixes": prefixes, "missed": missed[:5],
    "complete": [text for text in texts if sigma_eval.cut_json(text)],
    "junk": [text[-12:] + junk for text in texts for junk in JUNK
             if sigma_eval.cut_json(text + junk)],
    "refused": {text: sigma_eval.cut_json(text) for text in REFUSED},
    "deep": deep,
    "utf8": {name: sigma_eval.utf8_cut(data.decode("utf-8", "surrogateescape"))
             for name, data in UTF8.items()}}))
"""


class CutJson(gatelib.GateCase):
    """sigma_eval.cut_json(): the test of the readers of the Kubernetes validators and
    of score_benign.py --extra-slice for the last line of a log, which a capture can
    cut (roadmap item R2d). A cut keeps the start of one JSON object; the test
    closes the open string, number, literal and containers, and json must then read
    one object. sigma_eval.utf8_cut() gives the part of a cut that splits a character
    of UTF-8. The tests run a snippet in the copy (CUT_JSON_PROBES)."""

    PARTS = gatelib.DETECTIONS

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        result = cls.good().run_python(CUT_JSON_PROBES)
        if result.returncode:
            raise AssertionError(result.describe())
        cls.probes = json.loads(result.stdout)

    def test_each_proper_prefix_of_a_record_is_cut(self):
        """Each proper prefix of the fixed records and of 30 records of a fixed seed,
        in four forms of their text and more (also with the escapes \\u0026, \\u003c and
        \\u003e of Go, tabs as the blanks of JSON, a surrogate pair, text that is not
        ASCII, numbers with an exponent, the literals, nested objects and lists), is cut
        JSON: a capture can cut there."""
        self.assertGreater(self.probes["prefixes"], 5000)
        self.assertEqual(self.probes["missed"], [])

    def test_complete_json_is_not_cut(self):
        """A complete record is not cut: json reads it."""
        self.assertGreater(self.probes["texts"], 90)
        self.assertEqual(self.probes["complete"], [])

    def test_complete_json_with_more_text_is_not_cut(self):
        """A complete record followed by more text on its line is not cut, whatever
        the text: a cut keeps a start of one record (`{...}{`, `{...}x`, `{...}` and a
        NUL or U+200B, ...). A reader that skipped such a line hid the record."""
        self.assertEqual(self.probes["junk"], [])

    def test_text_that_no_record_starts_with_is_not_cut(self):
        """Text that no JSON object starts with is not cut: a value without its comma,
        U+200B after the brace, a comma before the brace, an escape that JSON does not
        have (also \\u with letters that are not hex), a control character in a
        string, a number with a leading zero, a literal with a blank in it, the start
        of a list or of a string, and no text at all. json, not the scan, refuses the
        escapes and the control character: the scan alone closes them. NaN, Infinity
        and -Infinity are not JSON, after the word and inside it; and no cut ends with
        a word or a number before a blank (`tru `, `1. `), an escape before a blank, or
        a raw VT in a string."""
        self.assertEqual(len(self.probes["refused"]), 22)
        self.assertEqual(self.probes["refused"],
                         {text: False for text in self.probes["refused"]})

    def test_json_too_deep_for_json_is_not_cut(self):
        """A cut 2,000,000 lists deep: the test that json reads the closed text ends with
        a RecursionError, and cut_json() gives False, with no error (a list at the end
        of the text, and a string in it)."""
        self.assertEqual(self.probes["deep"], {"lists": False, "a string in lists": False})

    def test_utf8_cut_drops_only_the_start_of_a_character_at_the_end(self):
        """sigma_eval.utf8_cut(): the start of a character of 2, 3 and 4 bytes at the
        end of a text is dropped (also ED 9F, the start of a character before the
        surrogates). Each other byte that is not UTF-8 gives None: FF, E0 80, ED A0
        (a surrogate), F4 90 (above U+10FFFF), a lone continuation byte, C1, F5, and
        the start of a character before the end. Text of UTF-8 is kept."""
        self.assertEqual(self.probes["utf8"], {
            "\u00e9": "a", "\u20ac": "a", "U+1F600": "a", "ED 9F": "a", "FF": None,
            "E0 80": None, "ED A0": None, "F4 90": None, "80": None, "C1": None, "F5": None,
            "C3 before the end": None, "UTF-8": "a\u00e9"})


class FileEventConverter(gatelib.GateCase):
    """detections/k8s/auditd_file_events.py: the converter that the capture steps and
    the collect steps of validate-apiserver-detections.yml and
    validate-staticpod-detections.yml run on the raw audit log of the runner.

    It is no gate: it exits 0 for each log that it can read. A capture step that
    wrote no file event must show the cause in its log, so each run says on stderr
    what it read, in one summary line, and stdout holds only the JSON lines (the
    file log). The tests run the converter on constructed audit records."""

    GATE = "detections/k8s/auditd_file_events.py"
    PARTS = (GATE,)
    KEY = "k8s_node_canary"
    CA_CRT = ("/var/lib/kubelet/pods/4f1c2d3e-6a7b-48c9-90de-1122334455aa/volumes/"
              "kubernetes.io~projected/kube-api-access-7x9kz/ca.crt")
    SKIPPED = ("auditd_file_events: skipped 1 PATH item(s) whose relative name is relative to "
               "a directory fd (not placeable)")

    @staticmethod
    def event(serial, key, name, dirfd="ffffff9c"):
        """The four records of one `openat` event of a raw audit log (SYSCALL, CWD,
        PATH, PROCTITLE), in the record format of auditd: `cat` opens `name`, and
        the SYSCALL record holds the audit key `key`. dirfd is the first argument
        of the call: AT_FDCWD (the default), or a directory fd."""
        msg = f"msg=audit(1793902558.512:{serial}):"
        return (
            f'type=SYSCALL {msg} arch=c000003e syscall=257 success=yes exit=3 a0={dirfd} '
            'a1=7ffc8d2e4f52 a2=0 a3=0 items=1 ppid=4170 pid=4188 auid=4294967295 uid=0 gid=0 '
            'euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="cat" '
            f'exe="/usr/bin/cat" subj=unconfined key="{key}"\n'
            f'type=CWD {msg} cwd="/"\n'
            f'type=PATH {msg} item=0 name="{name}" inode=57 dev=00:4c mode=0100644 ouid=0 '
            'ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 '
            'cap_frootid=0\n'
            f'type=PROCTITLE {msg} proctitle=636174002F7661722F6C6962\n')

    def converted(self, raw_text, *arguments):
        """Run the converter on a raw audit log with the text `raw_text`. Returns
        (the result, the JSON objects of stdout, the lines of stderr, the start of
        the summary line, which names the log)."""
        tree = self.tree()
        raw = tree.tmp_path("pre-audit-raw.log")
        write_text_log(tree, "pre-audit-raw.log", raw_text)
        result = tree.run(self.GATE, raw, *arguments)
        self.assertEqual(result.returncode, 0, result.describe())
        return (result, [json.loads(line) for line in result.stdout.splitlines()],
                result.stderr.splitlines(), f"auditd_file_events: {raw}: read ")

    def test_ci_steps_write_only_stdout_to_the_file_log(self):
        """Each workflow command that runs the converter sends stdout to the file log
        and leaves stderr in the log of the step. A command that merges stderr into
        the file log (`2>&1`) puts the summary line in the file log: the step would
        count it as a file event."""
        commands = gatelib.ci_commands(self.GATE)
        self.assertGreater(len(commands), 0, "no workflow runs the converter")
        for command in commands:
            self.assertRegex(
                command,
                r"^python3 detections/k8s/auditd_file_events\.py /tmp/[\w-]+\.log "
                r"--key [\w.-]+ >>? /tmp/[\w-]+\.jsonl \|\| true$",
                "the command must send only stdout to the file log. The test knows one "
                "form of the command: a raw log in /tmp/, one --key, one redirect of "
                "stdout to a .jsonl file in /tmp/, and `|| true`. If the command has a "
                "new form that still keeps stderr out of the file log, change this "
                "pattern.")
        # The commands were read (not vacuous): the two forms of the capture steps.
        for redirect in (" > /tmp/pre-emulation-file.jsonl ", " >> /tmp/pre-emulation-file.jsonl "):
            self.assertTrue(any(redirect in command for command in commands),
                            f"no workflow command holds `{redirect.strip()}`")

    # Two events of a raw audit log that are not a file syscall, each with a serial of
    # its own. The first is one record of a type that the converter does not read
    # (most records of a runner's audit.log are of such a type). The second is a CWD
    # record whose SYSCALL record is not in the log. Each is a record and an event
    # of the summary line, and none is an event with a SYSCALL record.
    OTHER_EVENTS = (
        "type=USER_CMD msg=audit(1793902558.512:4713): pid=4201 uid=1001 auid=1001 ses=3 "
        "subj=unconfined msg='cwd=\"/home/runner\" cmd=617564697463746C202D6C "
        "exe=\"/usr/bin/sudo\" terminal=? res=success'\n"
        'type=CWD msg=audit(1793902558.512:4714): cwd="/"\n')
    # Two lines of a raw audit log that are no record: a blank line, and a line
    # without an audit message id (the last line of a copy that was cut off in the
    # message id). The summary line does not count them.
    NOT_RECORDS = "\n" + "type=SYSCALL msg=audit(1793902560.\n"

    def test_control_summary_of_a_run_that_writes_one_file_event(self):
        """CONTROL: one event holds the key and an absolute PATH name, and one event
        holds another key, a longer one that starts with the first key: a key is
        compared as a whole. Two more events are not a file syscall (OTHER_EVENTS):
        the summary line counts their records and their events, and it does not
        count them as events with a SYSCALL record. The log ends with two lines
        that hold no audit message id (NOT_RECORDS): the summary line does not
        count them as records. stdout holds the one file event, and stderr holds
        only the summary line. Without --key the run converts the two events that
        hold a SYSCALL record."""
        raw = (self.event(4711, self.KEY, self.CA_CRT)
               + self.event(4712, self.KEY + "_2", "/etc/hostname") + self.OTHER_EVENTS
               + self.NOT_RECORDS)
        # 12 lines, of which 10 hold an audit message id.
        self.assertEqual(len(raw.splitlines()), 12)
        self.assertEqual(len(re.findall(r"^.*msg=audit\(\d+\.\d+:\d+\):", raw, re.MULTILINE)), 10)
        result, events, stderr, read = self.converted(raw, "--key", self.KEY)
        self.assertEqual([(event["TargetFilename"], event["Image"], event["EventType"])
                          for event in events], [(self.CA_CRT, "/usr/bin/cat", "open")])
        self.assertEqual(stderr, [
            read + f"10 audit record(s) of 4 event(s); 1 event(s) with the key {self.KEY}; "
                   "wrote 1 file event(s); skipped 0 PATH item(s)"], result.describe())
        result, events, stderr, read = self.converted(raw)
        self.assertEqual([event["TargetFilename"] for event in events],
                         [self.CA_CRT, "/etc/hostname"])
        self.assertEqual(stderr, [
            read + "10 audit record(s) of 4 event(s); 2 event(s) with a SYSCALL record "
                   "(no --key); wrote 2 file event(s); skipped 0 PATH item(s)"],
            result.describe())

    def test_summary_of_a_log_without_the_key(self):
        """No event of the log holds the key (the sensor set another key, or its watch
        recorded nothing): stdout is empty, and the summary line says that the run
        read the records and found 0 events with the key."""
        result, events, stderr, read = self.converted(
            self.event(4712, "another_watch", self.CA_CRT), "--key", self.KEY)
        self.assertEqual((result.stdout, events), ("", []))
        self.assertEqual(stderr, [
            read + f"4 audit record(s) of 1 event(s); 0 event(s) with the key {self.KEY}; "
                   "wrote 0 file event(s); skipped 0 PATH item(s)"], result.describe())

    def test_summary_of_a_log_whose_keyed_path_item_is_skipped(self):
        """The event holds the key, and its PATH name is relative to a directory fd,
        which the record does not name: the converter skips the item. stdout is
        empty, the message about the skipped item is the same as before, and the
        summary line gives 1 event with the key, 0 file events and 1 skipped item."""
        result, events, stderr, read = self.converted(
            self.event(4711, self.KEY, "ca.crt", dirfd="5"), "--key", self.KEY)
        self.assertEqual((result.stdout, events), ("", []))
        self.assertEqual(stderr, [
            self.SKIPPED,
            read + f"4 audit record(s) of 1 event(s); 1 event(s) with the key {self.KEY}; "
                   "wrote 0 file event(s); skipped 1 PATH item(s)"], result.describe())

    def test_summary_of_an_empty_log(self):
        """The raw log holds no record (auditd did not run, or the step could not read
        its log): the summary line says 0 records."""
        result, events, stderr, read = self.converted("", "--key", self.KEY)
        self.assertEqual((result.stdout, events), ("", []))
        self.assertEqual(stderr, [
            read + f"0 audit record(s) of 0 event(s); 0 event(s) with the key {self.KEY}; "
                   "wrote 0 file event(s); skipped 0 PATH item(s)"], result.describe())


class TrrLint(gatelib.GateCase):
    """.github/scripts/trr_lint.py, and the `Lint TRRs` step of lint-trr.yml."""

    GATE = ".github/scripts/trr_lint.py"
    PARTS = (".github", "research")
    REPORT = "research/trr9012/aws/README.md"

    def step(self):
        return gatelib.ci_step("lint-trr.yml", "trr-lint", self.GATE)

    def reports(self, tree):
        reports = tree.glob("research/trr*/*/README.md")
        self.assertIn(self.REPORT, reports)
        return reports

    def without_a_required_section(self):
        """A copy in which one report has no `## Technical Background` section (the
        heading is renamed `## Background`): the TRR format requires that section."""
        tree = self.tree()
        tree.replace(self.REPORT, "\n## Technical Background\n", "\n## Background\n")
        return tree

    def test_ci_runs_the_lint_without_arguments(self):
        self.assertEqual(gatelib.ci_commands(self.GATE),
                         ["python3 .github/scripts/trr_lint.py | tee /tmp/trr-lint.out"])

    def test_control_good_tree_is_accepted(self):
        """CONTROL: every report of the copy conforms. With no report the lint
        exits 0 too, so the proof is the number of reports."""
        good = self.good()
        self.assert_accepts(
            good.run(self.GATE),
            rf"^TRR lint passed: {len(self.reports(good))} report\(s\) conform\.$")

    def test_rejects_report_without_a_required_section(self):
        tree = self.without_a_required_section()
        result = tree.run(self.GATE)
        self.assert_rejects(
            result,
            r"^FAIL  research/trr9012/aws/README\.md  \(1 issue\(s\)\)\n"
            r"    - missing required section: ## Technical Background$",
            exit_code=1)
        self.assertIn(f"\nTRR lint failed: 1 issue(s) across {len(self.reports(tree))} "
                      "report(s).\n", result.stdout)

    def test_control_ci_step_passes_on_the_good_tree(self):
        """CONTROL of the workflow step: the good copy through the `Lint TRRs` step."""
        good = self.good()
        self.assert_accepts(
            good.run_step(self.step()),
            rf"^TRR lint passed: {len(self.reports(good))} report\(s\) conform\.$")

    def test_ci_step_fails_when_the_lint_fails(self):
        """The step pipes the lint into `tee`. Run it as GitHub Actions does: the exit
        code of the lint must reach the step. The step sets `shell: bash`, which
        enables pipefail; without it the step takes the exit code of `tee`, and a
        failed lint leaves the job green. (This was the known gap
        trr-ci-exit-code-masked until the step got `shell: bash`.)"""
        tree = self.without_a_required_section()
        result = tree.run_step(self.step())
        # The lint ran in the step and named the planted defect.
        self.assert_saw(result, r"^    - missing required section: ## Technical Background$")
        self.assert_rejects(result, r"^TRR lint failed: 1 issue\(s\) across \d+ report\(s\)\.$",
                            exit_code=1)


class MarkdownLinks(gatelib.GateCase):
    """.github/scripts/check_md_links.py: every relative link of every .md file of
    the checkout names a file or a directory that exists."""

    GATE = ".github/scripts/check_md_links.py"
    PARTS = gatelib.ALL             # the gate walks the whole checkout
    PAGE = "docs/planted.md"

    def links(self, result):
        """The number of relative links that the gate checked on a tree it accepts."""
        self.assert_accepts(result, r"^OK: \d+ relative links across the repo all resolve\.$")
        return int(re.search(r"^OK: (\d+) relative links", result.stdout, re.MULTILINE).group(1))

    def test_ci_runs_the_gate_without_arguments(self):
        self.assertEqual(gatelib.ci_commands(self.GATE),
                         ["python3 .github/scripts/check_md_links.py"])

    def test_control_good_tree_is_accepted_and_a_new_page_is_read(self):
        """CONTROL: the good copy passes, and one more page with one link that
        resolves makes the count one higher: the gate reads a page at this path."""
        good = self.good()
        self.assertFalse(good.exists(self.PAGE))
        before = self.links(good.run(self.GATE))
        self.assertGreater(before, len(good.glob("**/README.md")))  # several links a page
        tree = self.tree()
        tree.write(self.PAGE, "# Planted page\n\nSee [the agent guide](../AGENTS.md).\n")
        self.assertEqual(self.links(tree.run(self.GATE)), before + 1)

    def test_rejects_link_to_a_file_that_does_not_exist(self):
        tree = self.tree()
        tree.plant("validators/broken_link.md.txt", self.PAGE)
        result = tree.run(self.GATE)
        self.assert_rejects(
            result,
            r"^Broken relative links \(1\):\n\n"
            r"  docs/planted\.md\n"
            r"      link:    \]\(no-such-file\.md\)\n"
            r"      missing: docs/no-such-file\.md$",
            exit_code=1)
        self.assert_saw(result, r"^Checked \d+ relative links; 1 broken\.$")


class SigmaRegexLint(gatelib.GateCase):
    """.github/scripts/check_sigma_regex.py: every `|re` value of the rules stays in
    the regex subset that all the backends read the same way.

    The sigma-lint job passes --require-re2, and google-re2 is not in
    detections/requirements.txt. With the re2 module the tests pass the argument of
    CI; without it they run the default path. One test proves that the argument of
    CI fails closed: it hides the module from the gate, so it runs with and
    without google-re2."""

    GATE = ".github/scripts/check_sigma_regex.py"
    PARTS = (".github", "detections/sigma")
    RULE = "detections/sigma/T1078.004/aws_leaked_access_key_recon.yml"
    RE2 = importlib.util.find_spec("re2") is not None
    ARGS = ("--require-re2",) if RE2 else ()
    ENGINE = r"Python re \+ RE2" if RE2 else r"Python re only \(RE2 not installed\)"

    def test_ci_runs_the_lint_with_require_re2(self):
        self.assert_ci_runs(self.GATE, "--require-re2")

    def test_control_good_tree_is_accepted(self):
        """CONTROL: the default path (detections/sigma/) holds every rule file of the
        copy. A directory without rules passes with `0 rule file(s)`."""
        good = self.good()
        rules = good.glob("detections/sigma/**/*.yml")
        self.assertIn(self.RULE, rules)
        result = good.run(self.GATE, *self.ARGS)
        self.assert_accepts(
            result,
            rf"^check_sigma_regex: OK, \d+ \|re value\(s\) across {len(rules)} rule file\(s\) "
            rf"are portable; compiled with {self.ENGINE}$")
        self.assertNotIn("OK, 0 |re value(s)", result.stdout)

    def test_rejects_inline_flag_in_a_regex(self):
        """The `endswith` filter of a rule is rewritten as a regular expression with
        the inline flag (?i). Not every backend reads an inline flag: the portable
        form is the |re|i sub-modifier."""
        tree = self.tree()
        tree.replace(self.RULE, "sourceIPAddress|endswith: '.amazonaws.com'",
                     r"sourceIPAddress|re: '(?i)\.amazonaws\.com$'")
        result = tree.run(self.GATE, *self.ARGS)
        self.assert_rejects(
            result,
            r"^FAIL detections/sigma/T1078\.004/aws_leaked_access_key_recon\.yml: "
            r"detection\.filter_service_source\.sourceIPAddress\|re: inline flags \(\?i\) ",
            exit_code=1)
        self.assert_saw(result, r"^check_sigma_regex: 1 problem\(s\) in \d+ \|re value\(s\) ")

    def test_rejects_hidden_rule_file(self):
        """A rule in a dotfile and a rule in a dot directory under detections/sigma/T<id>/.
        The globs of the gates skip such a name, and the import guard of sigma_eval.py
        refuses it (SigmaEvalImportGuard): the lint refuses each name too, and does not
        read it as a rule."""
        tree = self.tree()
        rules = len(tree.glob("detections/sigma/**/*.yml"))
        tree.plant("sufficiency/hidden_rule/hidden.yml", "detections/sigma/T1040/.hidden.yml")
        tree.plant("sufficiency/hidden_rule/hidden.yml", "detections/sigma/T1040/.old/hidden.yml")
        result = tree.run(self.GATE, *self.ARGS)
        dot = (r": a name that starts with a dot is no rule material: the gates skip it, and the "
               r"import guard of detections/sigma_eval\.py refuses it; move or delete it$")
        self.assert_rejects(result, r"^FAIL detections/sigma/T1040/\.hidden\.yml" + dot,
                            exit_code=1)
        self.assertRegex(result.stdout, re.compile(r"^FAIL detections/sigma/T1040/\.old/" + dot,
                                                   re.MULTILINE))
        self.assertRegex(result.stdout, re.compile(
            rf"^check_sigma_regex: 2 problem\(s\) in \d+ \|re value\(s\) across {rules} rule "
            rf"file\(s\); compiled with {self.ENGINE}$", re.MULTILINE))

    def test_rejects_require_re2_without_the_re2_module(self):
        """The argument of CI fails closed when the second engine is missing: the
        lint does not pass on Python `re` alone.

        A module `re2` that cannot be imported is planted beside the gate. Python
        looks in the directory of the script first, so the gate gets an ImportError
        for `import re2`, as on a machine without google-re2, also when the tests'
        Python has the package."""
        tree = self.tree()
        self.assertFalse(tree.exists(".github/scripts/re2.py"))
        tree.write(".github/scripts/re2.py",
                   "raise ImportError('PLANTED by detections/tests: no module named re2')\n")
        result = tree.run(self.GATE, "--require-re2")
        self.assert_rejects(
            result, r"^ERROR: --require-re2 given but the re2 module is missing", exit_code=1)
        self.assertNotIn("check_sigma_regex: OK", result.stdout)
        # CONTROL of the planted module: without the argument of CI the same copy
        # passes on Python `re` alone, so the argument is what rejects.
        self.assert_accepts(
            tree.run(self.GATE),
            r"^check_sigma_regex: OK, \d+ \|re value\(s\) across \d+ rule file\(s\) are "
            r"portable; compiled with Python re only \(RE2 not installed\)$")


class ScheduleFreshness(gatelib.GateCase):
    """.github/scripts/check_schedule_freshness.py: the scheduled workflows still run.

    The check reads the GitHub API. The tests never do: every graded run gets
    --fixtures (recorded answers), --now, --repo and --workflows-dir. The recorded
    answers (known_bad/validators/stale_schedule/) hold one workflow with a weekly
    schedule, whose newest successful scheduled run is of 2026-10-05T06:17:00Z.
    The value of --now is the one thing that differs between control and defect."""

    GATE = ".github/scripts/check_schedule_freshness.py"
    PARTS = (".github",)
    RUN = "2026-10-05T06:17:00Z"        # created_at of the run in answers.json

    def graded(self, tree, now):
        """The check on the recorded answers, with the thresholds of the CI step."""
        tree.plant("validators/stale_schedule", "planted_schedule")
        self.assertIn(self.RUN, tree.read("planted_schedule/answers.json"))
        return tree.run(self.GATE, "--repo", "example/det-eng",
                        "--fixtures", tree.path("planted_schedule/answers.json"),
                        "--workflows-dir", tree.path("planted_schedule/workflows"),
                        "--warn-days", "8", "--fail-days", "15", "--now", now)

    def test_ci_runs_the_self_test_and_the_check_with_these_thresholds(self):
        self.assert_ci_runs(self.GATE, "--self-test")
        step = gatelib.ci_step("detection-quality.yml", "schedule-freshness",
                               'check_schedule_freshness.py "${args[@]}"')
        self.assertIn("args=(--warn-days 8 --fail-days 15 ", step.run)

    def test_control_self_test_passes(self):
        """CONTROL: the grading on the script's own constructed API answers."""
        result = self.good().run(self.GATE, "--self-test")
        self.assert_accepts(result, r"^schedule-freshness self-test: (\d+) of \1 passed$")
        self.assertNotIn("  FAIL  ", result.stdout)
        self.assertGreater(len(re.findall(r"^  PASS  ", result.stdout, re.MULTILINE)), 50)

    def test_control_fresh_run_is_accepted(self):
        """CONTROL: graded one day after the run, the same answers pass."""
        result = self.graded(self.tree(), "2026-10-06T06:17:00Z")
        self.assert_accepts(result, r"^schedule-freshness: 1 checked: 1 ok, 0 warn, 0 fail, "
                                    r"0 error\(s\)$")
        self.assert_saw(result, r"^  OK     weekly-validation\.yml +17 6 \* \* 1 +the newest "
                                r"successful scheduled run: 2026-10-05T06:17:00Z \(1\.00 days ago")

    def test_rejects_newest_successful_run_16_days_old(self):
        """Graded sixteen days after the run: a weekly schedule has missed two runs,
        so the weekly regression of that workflow does not run any more."""
        result = self.graded(self.tree(), "2026-10-21T06:17:00Z")
        self.assert_rejects(
            result,
            r"^  FAIL   weekly-validation\.yml +17 6 \* \* 1 +the newest successful scheduled "
            r"run is more than 15 days old: 2026-10-05T06:17:00Z \(16\.00 days ago",
            exit_code=1)
        self.assert_saw(result, r"^schedule-freshness: 1 checked: 0 ok, 0 warn, 1 fail, "
                                r"0 error\(s\)$")


if __name__ == "__main__":
    unittest.main()
