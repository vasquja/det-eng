#!/usr/bin/env python3
"""Plant bad changes, and run the benign gate here and the benign gate of detproof on each.

The shadow run (detproof_view.py --compare) compares the two on the rules as they are.
Those rules are good, so it shows that the two PASS the same things. This script shows
what the two REJECT. The benign gate is the first gate that goes (docs/ROADMAP.md, T9
step 3), so the plants are for that gate. Each plant is made in a temporary copy. The
script reads this repository, writes nothing in it, and decides nothing.

  variants   for each item of each rule, the rule with that item matching any value; for
             each `not` of a condition, the rule without that `not`. All of them are scored
             in one run of each side, with the budget of their rule. The verdict AND the
             number of benign hits must be the same.
  plants     one wrong change each: a noisy rule, a budget that does not hold, a stale
             snapshot, a changed corpus. "here" is `rejects` when one of the commands of
             CI rejects the copy: score_benign.py --check --enforce, score_benign.py
             --baseline-scores (the base is this repository) or detproof_view.py
             --check-proofs. "detproof" is `rejects` when `detproof check --base-ref`
             fails on the view of the copy, as the shadow run of a pull request makes it
             (only the benign gate is on; the base is this repository).

A plant that this repository rejects and detproof accepts is a check that is lost when
the gate here goes. Each one that is known is in OPEN, with its cause. The script exits
1 when a variant or a plant gives a result that is not the declared one, also when an
entry of OPEN is closed: then remove the entry.

Usage (needs detections/requirements.txt and detections/requirements-detproof.txt):
    python3 detections/detproof_planted.py
"""

import argparse
import concurrent.futures
import copy
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SCORES = "detections/benign/scores.json"
BUDGETED = "T1040/afinet_raw_socket"        # a rule with benign hits and room in its budget
QUIET = "T1036.005/k8s_pod_controller_name_mimicry"     # a rule with no hit and no budget
NOISY = "detections/tests/known_bad/quality/over_budget/k8s_any_get.yml"
OTHER_GATES = ("cases", "sufficiency", "evidence", "regex_lint", "variants", "null_safety")

# {plant: why detproof accepts what this repository rejects}
OPEN = {
    "budget_raised_with_the_noise": "the ratchet here fails each rise, so that a person merges "
                                    "by hand; detproof takes a budget change in the same "
                                    "change as the acceptance",
    "expired_budget_of_a_quiet_rule": "detproof warns: the rule passes with no budget",
    "stale_unscored": "detproof warns: the rule is scored, and it is within its budget",
    "budget_reason_without_a_class": "the two classes of a reason are a convention of this "
                                     "repository",
    "budget_reason_cites_no_defect": "RULE_DEFECTS.md is a file of this repository",
}


class Copy:
    """A copy of detections/ (and of the lint scripts that detproof_view.py imports)."""

    def __init__(self, root):
        self.root = root
        shutil.copytree(HERE, self.path("detections"),
                        ignore=shutil.ignore_patterns("__pycache__", "external"))
        shutil.copytree(os.path.join(REPO, ".github", "scripts"), self.path(".github/scripts"),
                        ignore=shutil.ignore_patterns("__pycache__"))

    def path(self, relative):
        return os.path.join(self.root, relative)

    def read(self, relative):
        with open(self.path(relative), encoding="utf-8") as fh:
            return fh.read()

    def write(self, relative, text):
        os.makedirs(os.path.dirname(self.path(relative)), exist_ok=True)
        with open(self.path(relative), "w", encoding="utf-8") as fh:
            fh.write(text)

    def replace(self, relative, old, new):
        text = self.read(relative)
        if text.count(old) != 1:
            raise SystemExit(f"ERROR {relative}: {old!r} is there {text.count(old)} time(s), so "
                             "the plant cannot be made: change the plant")
        self.write(relative, text.replace(old, new))

    def budget(self, rule, **changes):
        """Change keys of the budget of a rule. A value of None removes the key."""
        name = f"detections/proof/{rule}.proof.yml"
        proof = yaml.safe_load(self.read(name)) if os.path.exists(self.path(name)) else {}
        budget = proof.setdefault("budget", {"mode": "enforce", "max_hits": 5, "owner": "@x",
                                             "why": "documented noise: x", "expires": "2999-01-01"})
        for key, value in changes.items():
            budget[key] = value
            if value is None:
                del budget[key]
        self.write(name, yaml.safe_dump(proof, sort_keys=False))

    def run(self, *command):
        return subprocess.run(command, cwd=self.root, capture_output=True, text=True, check=False)

    def python(self, script, *args):
        return self.run(sys.executable, "-B", script, *args)

    def update_snapshot(self):
        done = self.python("detections/score_benign.py", "--update", "--examples", "0")
        if done.returncode:
            raise SystemExit(f"ERROR the snapshot of a plant cannot be written:\n{done.stdout}")

    def detproof(self, base=None):
        """The result of `detproof check` on the view, with only the benign gate on. With
        `base`, a view that base_view() made, detproof also compares the two."""
        built = self.python("detections/detproof_view.py", "--out", "view")
        if built.returncode:
            raise SystemExit(f"ERROR the view of a plant cannot be built:\n{built.stderr}")
        config = self.read("view/detproof.toml")
        for gate in OTHER_GATES:
            config = config.replace(f"\n{gate} = true", f"\n{gate} = false")
        self.write("view/detproof.toml", config)
        if base:
            shutil.copytree(os.path.join(base, ".git"), self.path("view/.git"))
        done = self.run("detproof", "check", "--config", "view/detproof.toml",
                        "--report-json", "report.json",
                        *(("--base-ref", "HEAD") if base else ()))
        if "Traceback" in done.stderr:
            raise SystemExit(f"ERROR detproof stopped:\n{done.stderr}")
        return done


# ---- the variants of each rule ----------------------------------------------------------


def variants(docs):
    """[(what is wrong, the documents of the rule with that one change)]"""
    out = []
    for n, doc in enumerate(docs):
        detection = doc.get("detection") or {}
        for block, value in detection.items():
            for i, items in enumerate(value if isinstance(value, list) else [value]):
                if block == "condition" or not isinstance(items, dict):
                    continue
                for key in items:
                    bad = copy.deepcopy(docs)
                    target = bad[n]["detection"][block]
                    target = target[i] if isinstance(value, list) else target
                    del target[key]
                    target[key.split("|")[0] + "|exists"] = True
                    out.append((f"{block}.{key} matches any value", bad))
        condition = detection.get("condition")
        for found in re.finditer(r"\bnot ", condition if isinstance(condition, str) else ""):
            bad = copy.deepcopy(docs)
            bad[n]["detection"]["condition"] = condition[:found.start()] + condition[found.end():]
            out.append((f"`not` at character {found.start()} is gone", bad))
    return out


def run_variants(root):
    """(the number of variants, the number that both reject, [a line for each difference])"""
    tree, what = Copy(root), {}
    for path in sorted(glob.glob(os.path.join(HERE, "sigma", "*", "*.yml"))):
        rule = os.path.relpath(path, os.path.join(HERE, "sigma"))[:-len(".yml")]
        with open(path, encoding="utf-8") as fh:
            docs = list(yaml.safe_load_all(fh))
        sidecar = f"detections/proof/{rule}.proof.yml"
        proof = yaml.safe_load(tree.read(sidecar)) if os.path.exists(tree.path(sidecar)) else {}
        for i, (name, bad) in enumerate(variants(docs)):
            what[f"{rule}__bad{i}.yml"] = f"{rule}.yml: {name}"
            tree.write(f"detections/sigma/{rule}__bad{i}.yml",
                       yaml.safe_dump_all(bad, sort_keys=False, allow_unicode=True))
            if "budget" in proof:
                tree.write(f"detections/proof/{rule}__bad{i}.proof.yml",
                           yaml.safe_dump({"budget": proof["budget"]}, sort_keys=False))
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        own = pool.submit(tree.python, "detections/score_benign.py", "--check", "--enforce",
                          "--examples", "0", "--json", "own.json")
        theirs = pool.submit(tree.detproof).result()
        own = own.result()
    if not os.path.exists(tree.path("own.json")) or not os.path.exists(tree.path("report.json")):
        raise SystemExit(f"ERROR a side wrote no report:\n{own.stdout[-2000:]}{own.stderr[-2000:]}"
                         f"{theirs.stdout[-2000:]}{theirs.stderr[-2000:]}")
    doc = json.loads(tree.read("own.json"))
    rejected = set(doc["over_budget"]["enforce"]) | set(doc["unscored_not_exempt"])
    prefix = "detections/sigma/"
    status = {r["file"][len(prefix):]: r["status"]
              for r in json.loads(tree.read("report.json"))["results"] if r["gate"] == "benign"}
    hits = {m[1]: int(m[2]) for m in re.finditer(
        rf"(?m)^\w+ +{prefix}(\S+): (\d+) hit\(s\) on ", theirs.stdout)}
    differences, both = [], 0
    for key, name in what.items():
        here = ("rejects" if key in rejected else "accepts",
                doc["snapshot"]["rules"].get(key, {}).get("hits"))
        there = ({"fail": "rejects", "pass": "accepts"}.get(status.get(key), status.get(key)),
                 hits.get(key))
        both += here == there and here[0] == "rejects"
        if here != there:
            differences.append(f"{name}: here {here[0]} with {here[1]} hit(s); detproof "
                               f"{there[0]} with {there[1]} hit(s)")
    return len(what), both, differences


# ---- the plants: each function makes one wrong change, and its name says what is wrong --


def broaden(tree):
    """The raw-socket rule also fires on ordinary UDP sockets: more hits, inside its budget
    (the plant of broaden_raw_socket_rule() of tests/test_quality.py)."""
    tree.replace(f"detections/sigma/{BUDGETED}.yml", "    a1:\n      - '3' ",
                 "    a1:\n      - '2'\n      - '3' ")


def nothing_is_wrong(tree):
    """The control: both accept it."""


def new_rule_over_budget(tree):
    tree.write("detections/sigma/T9999/k8s_any_get.yml", tree.read(NOISY))
    tree.update_snapshot()


def noisier_than_its_budget(tree):
    broaden(tree)
    tree.budget(BUDGETED, max_hits=6)
    tree.update_snapshot()


def noisier_inside_its_budget(tree):
    broaden(tree)
    tree.update_snapshot()


def noisier_and_snapshot_not_updated(tree):
    broaden(tree)


def budget_raised_with_the_noise(tree):
    broaden(tree)
    tree.budget(BUDGETED, max_hits=300)
    tree.update_snapshot()


def snapshot_edited_by_hand(tree):
    scores = json.loads(tree.read(SCORES))
    scores["rules"][BUDGETED + ".yml"]["hits"] = 0
    tree.write(SCORES, json.dumps(scores, indent=2, sort_keys=True) + "\n")


def corpus_slice_removed(tree):
    os.remove(sorted(glob.glob(tree.path("detections/benign/slices/**/*.json"),
                               recursive=True))[0])


def log_source_that_no_slice_reads(tree):
    name = f"detections/sigma/{BUDGETED}.yml"
    text, n = re.subn(r"(?m)^(  service: ).*$", r"\1unread", tree.read(name))
    if n != 1:
        raise SystemExit(f"ERROR {name}: {n} `service` line(s): change the plant")
    tree.write(name, text)
    tree.update_snapshot()


def budget_without_an_owner(tree):
    tree.budget(BUDGETED, owner=None)


def budget_without_a_date(tree):
    tree.budget(BUDGETED, expires=None)


def expired_budget_of_a_noisy_rule(tree):
    tree.budget(BUDGETED, expires="2026-01-31")


def expired_budget_of_a_quiet_rule(tree):
    tree.budget(QUIET, expires="2026-01-31")


def stale_unscored(tree):
    tree.budget(QUIET, unscored="no records", mode=None, max_hits=None, why=None)


def budget_below_zero(tree):
    tree.budget(BUDGETED, max_hits=-1)


def budget_with_an_unknown_mode(tree):
    tree.budget(BUDGETED, mode="off")


def budget_reason_without_a_class(tree):
    tree.budget(BUDGETED, why="raised so CI is green")


def budget_reason_cites_no_defect(tree):
    tree.budget(BUDGETED, why="rule defect, tracked in detections/RULE_DEFECTS.md Z99: x")


CONTROL = nothing_is_wrong
PLANTS = (new_rule_over_budget, noisier_than_its_budget, noisier_inside_its_budget,
          noisier_and_snapshot_not_updated, budget_raised_with_the_noise,
          snapshot_edited_by_hand, corpus_slice_removed, log_source_that_no_slice_reads,
          budget_without_an_owner, budget_without_a_date, expired_budget_of_a_noisy_rule,
          expired_budget_of_a_quiet_rule, stale_unscored, budget_below_zero,
          budget_with_an_unknown_mode, budget_reason_without_a_class,
          budget_reason_cites_no_defect)


def base_view(out):
    """The view of this repository with this repository as its base: its commit HEAD is the
    base of each plant. Made one time, because each plant has the same base."""
    subprocess.run([sys.executable, "-B", os.path.join(HERE, "detproof_view.py"), "--out", out,
                    "--base", REPO], check=True, stdout=subprocess.DEVNULL)
    return out


def run_plant(plant, base):
    """(does this repository reject the plant?, does detproof?)"""
    with tempfile.TemporaryDirectory() as root:
        tree = Copy(root)
        plant(tree)
        own = [tree.python("detections/score_benign.py", "--check", "--enforce", "--examples", "0"),
               tree.python("detections/score_benign.py", "--examples", "0", "--baseline-scores",
                           os.path.join(REPO, SCORES)),
               tree.python("detections/detproof_view.py", "--check-proofs")]
        for done in own:
            if "Traceback" in done.stderr:
                raise SystemExit(f"ERROR {plant.__name__}: a gate stopped:\n{done.stderr}")
        return any(done.returncode for done in own), tree.detproof(base).returncode != 0


def main():
    argparse.ArgumentParser(description=__doc__.split("\n\n")[0]).parse_args()
    unknown = set(OPEN) - {p.__name__ for p in PLANTS}
    if unknown:
        raise SystemExit(f"ERROR OPEN names no plant: {', '.join(sorted(unknown))}")
    wrong = 0
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool, \
            tempfile.TemporaryDirectory() as root:
        scored = pool.submit(run_variants, os.path.join(root, "variants"))
        base = base_view(os.path.join(root, "base"))
        results = {p.__name__: r for p, r in zip(
            (CONTROL, *PLANTS), pool.map(lambda p: run_plant(p, base), (CONTROL, *PLANTS)))}
        count, both, differences = scored.result()

    print(f"{count} bad variant(s) of the rules: {both} rejected by both, "
          f"{count - both - len(differences)} accepted by both (no hit over the budget), "
          f"{len(differences)} different")
    for line in differences:
        print(f"  DIFF  {line}")
    if not both:
        print("  WRONG no variant is rejected: the comparison proves nothing")
    wrong += len(differences) + (not both)

    print(f"\n{'plant':<36} {'here':<8} detproof")
    for name, (here, there) in results.items():
        want = (False, False) if name == CONTROL.__name__ else (True, name not in OPEN)
        words = ["rejects" if r else "accepts" for r in (here, there)]
        note = "" if (here, there) == want else "  WRONG: not the declared result"
        wrong += (here, there) != want
        print(f"{name:<36} {words[0]:<8} {words[1]}{note}")
    print(f"\nOPEN: {len(OPEN)} plant(s) that this repository rejects and detproof accepts:")
    for name, why in OPEN.items():
        print(f"  {name}: {why}")
    if wrong:
        print(f"\nFAILED: {wrong} result(s) are not the declared ones.")
        return 1
    print("\nOK: each other plant is rejected by both, and each result is the declared one.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
