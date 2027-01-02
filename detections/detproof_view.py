#!/usr/bin/env python3
"""Build a detproof project from this repository, and compare the two sets of results.

detproof (https://github.com/vasquja/detproof) is the public harness that holds the
offline gates of this repository without its content. This script lets the same rules,
cases, fixtures and corpus run through detproof, so that CI can show that the two give
the same results. It is a SHADOW: the gates of this repository decide, and this script
decides nothing.

detproof reads the decisions of a person (a waiver, a budget, an expected difference,
the evidence of a rule) from a proof sidecar for each rule, `<stem>.proof.yml`. They are
committed in detections/proof/<T>/<stem>.proof.yml (not beside the rule: each gate of
this repository reads every `*.yml` of detections/sigma as a rule). A sidecar holds the
waivers, the budget and the expected differences of its rule, with the `owner` of each
waiver, of each budget that accepts noise and of each expected difference, and the
`expires` date of each waiver and each such budget. The owner and the dates are
decisions of a person (AGENTS.md).

A sidecar is the source of what it holds (roadmap item T9, step 2b):
detections/check_sufficiency.py reads the waivers, detections/score_benign.py the
budget, detections/check_variants.py the expected differences, and
detections/validate_cloud_detections.py the evidence of a cloud rule. No registry is
left. An expected difference can hold `defect`, the entry of RULE_DEFECTS.md that tracks
it; detproof prints it and does not judge it. An entry of `evidence` holds three keys of
this repository that detproof does not know (`trr`, `provider`, `note`): `--out` leaves
them out of the view.

    --check-proofs   exit 1 when a sidecar is there for no rule, when an owner or a date
                     is missing, or when the cloud validator cannot read an entry of
                     `evidence`

`--out DIR` writes a project that detproof can read:

    DIR/detproof.toml                           the config
    DIR/detections/sigma/<T>/<stem>.yml         each rule file (a copy)
    DIR/detections/sigma/<T>/<stem>.cases.jsonl its cases (a copy)
    DIR/detections/sigma/<T>/<stem>.proof.yml   its committed proof sidecar (a copy)
    DIR/detections/cloud/fixtures/...           the cloud fixtures (a copy)
    DIR/benign/<slice id>.json, .slice.yml      the expanded benign corpus
    DIR/benign/scores.json                      detections/benign/scores.json in the
                                                format of detproof

The paths of the rules are the paths of this repository, so a line of detproof names
the file that a person opens here.

`--out DIR --base TREE` also makes DIR a repository of git whose commit HEAD is the view of
TREE, a checkout of the base branch (the view that the script of TREE writes). Then
`detproof check --base-ref HEAD` compares the two, as it does for a pull request.

`--compare REPORT` reads the JSON report of `detproof check --report-json` on the view
and runs the gates of this repository in this process. It prints each rule and gate on
which the two disagree (pass, warn or fail), and exits 1 when one disagrees. The benign
gate holds two checks beside the budgets: the score snapshot is current (one result for
the whole project), and, with `--base TREE`, no rule raises more hits than on the base.

Usage:
    python3 detections/detproof_view.py --check-proofs
    python3 detections/detproof_view.py --out /tmp/view
    detproof check --config /tmp/view/detproof.toml --report-json /tmp/detproof.json
    python3 detections/detproof_view.py --compare /tmp/detproof.json

    # as a pull request, with a checkout of its base branch:
    python3 detections/detproof_view.py --out /tmp/view --base /tmp/base-tree
    detproof check --config /tmp/view/detproof.toml --base-ref HEAD --report-json /tmp/detproof.json
    python3 detections/detproof_view.py --compare /tmp/detproof.json --base /tmp/base-tree
"""

import argparse
import contextlib
import glob
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, ".github", "scripts"))

import benign_corpus  # noqa: E402
import check_sufficiency  # noqa: E402
import score_benign  # noqa: E402
import validate_cloud_detections as cloud  # noqa: E402

SIGMA = os.path.join(HERE, "sigma")
RULES = "detections/sigma"
FIXTURES = "detections/cloud/fixtures"

PROOF = os.path.join(HERE, "proof")
# The keys of an entry of `evidence` that detproof knows. The others (trr, provider, note)
# are keys of this repository: validate_cloud_detections.py reads them.
DETPROOF_EVIDENCE = ("attack", "benign", "marker")

# The waiver kinds that detproof knows. `compile_only` is a kind of this repository only.
DETPROOF_WAIVERS = ("chokepoint", "presence", "naming")
# The literal starts of check_sufficiency.EMULATION_NAME (trr9\d{3}|deteng_).
EMULATION_NAMES = ["trr9", "deteng_"]
SCORES = os.path.join("detections", "benign", "scores.json")
# The snapshot in the view, and the name of its one result in the comparison.
VIEW_SCORES = "benign/scores.json"
# The first line of a snapshot of detproof, which compares the whole text.
SCORES_DOC = "Written by `detproof scores --write`. Do not edit by hand."
GATES = ("cases", "sufficiency", "evidence", "benign", "regex_lint", "variants", "null_safety")


def rule_keys():
    """Each rule file by its key: '<technique>/<file>.yml'."""
    return sorted(os.path.relpath(p, SIGMA).replace(os.sep, "/")
                  for p in glob.glob(os.path.join(SIGMA, "*", "*.yml")))


# ---- the committed sidecars -------------------------------------------------------------


def _accepts_noise(budget):
    return (budget.get("max_hits", 0) > 0 or budget.get("mode", "enforce") != "enforce"
            or "unscored" in budget)


def _decisions(proof):
    """[(label, entry, needs a date)] for each entry of a sidecar that a person owns."""
    out = [(f"waiver {w.get('check')}" + (f" base {w['base']}" if w.get("base") else ""), w, True)
           for w in proof.get("waivers", [])]
    if "budget" in proof and _accepts_noise(proof["budget"]):
        out.append(("budget", proof["budget"], True))
    out += [(f"expected difference {e.get('variant')} {e.get('source')} {e.get('name')}", e, False)
            for e in proof.get("expected_differences", [])]
    return out


def proof_path(key):
    return os.path.join(PROOF, key[:-len(".yml")] + ".proof.yml")


def committed():
    """{rule key: sidecar} of detections/proof."""
    out = {}
    for path in sorted(glob.glob(os.path.join(PROOF, "*", "*.proof.yml"))):
        key = os.path.relpath(path, PROOF).replace(os.sep, "/")[:-len(".proof.yml")] + ".yml"
        with open(path, encoding="utf-8") as fh:
            out[key] = yaml.safe_load(fh) or {}
    return out


def check_proofs():
    """The problems of the committed sidecars, as lines."""
    have, keys = committed(), set(rule_keys())
    problems = list(cloud.MANIFEST_PROBLEMS)
    for key in sorted(have):
        name = "detections/proof/" + key[:-len(".yml")] + ".proof.yml"
        if key not in keys:
            problems.append(f"{name}: no rule file detections/sigma/{key}")
            continue
        for label, entry, dated in _decisions(have[key]):
            missing = [f for f in (("owner", "expires") if dated else ("owner",))
                       if not entry.get(f)]
            if missing:
                problems.append(f"{name}: {label}: no {' and no '.join(missing)}")
    return problems


def _toml(value):
    return json.dumps(value, ensure_ascii=False)      # a JSON string or list is TOML too


def _logsource(key):
    """The logsource of a rule file: that of its first document that has one (the
    correlation document of a correlation file has none). None: the file has none, and
    detproof and the gates here report it."""
    try:
        with open(os.path.join(SIGMA, key), encoding="utf-8") as fh:
            docs = list(yaml.safe_load_all(fh))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return None
    return next((d["logsource"] for d in docs
                 if isinstance(d, dict) and isinstance(d.get("logsource"), dict)), None)


def config():
    surface = sorted(check_sufficiency.SURFACE_FIELDS)
    constants = [c.value for c in check_sufficiency.FIXTURE_CONSTANTS]
    lines = [
        "# Written by detections/detproof_view.py. Do not edit: change this repository.",
        f'rules = ["{RULES}/*/*.yml"]',
        'benign_corpus = "benign"',
        f'benign_scores = "{VIEW_SCORES}"',
        # With a base, detproof also compares the checks and the logic of each rule. The
        # comparison does not read these two: check_sufficiency.py --baseline and
        # check_mutants.py decide them here.
        'sufficiency_ratchet = "report"',
        'change_proof = "report"',
        f"surface_fields = {_toml(surface)}",
        f"emulation_names = {_toml(EMULATION_NAMES)}",
        f"environment_constants = {_toml(constants)}",
        'null_safety_untested = "off"',
        "",
        "[gates]",
    ] + [f"{gate} = true" for gate in GATES]
    return "\n".join(lines) + "\n"


def detproof_scores(old, slices, keys):
    """The committed snapshot `old` (detections/benign/scores.json) in the format of
    detproof. It holds what is COMMITTED, not what is true now, so that detproof finds a
    stale snapshot by itself. The digest of a slice has another form there: an entry that
    is the slice as it is now gets the digest of detproof, and each other entry keeps the
    digest of this repository, which detproof does not find. `keys` are the rules of the
    view: detproof lists a rule that no slice reads, and the snapshot of this repository
    does not."""
    now = score_benign.snapshot({}, slices)
    by_id = {s.id: s for s in slices}
    out = {"_doc": SCORES_DOC, "schema": 1, "slices": {}, "rules": {}}
    for name, entry in old.get("slices", {}).items():
        current = (entry == now["slices"].get(name)
                   and old.get("corpus_digest") == now["corpus_digest"])
        out["slices"][name] = {
            "records": entry.get("events"), "logsource": entry.get("logsource"),
            "sha256": (_detproof_digest(by_id[name].events) if current
                       else entry.get("digest"))}
    for key, entry in old.get("rules", {}).items():
        out["rules"][f"{RULES}/{key}"] = {
            "records": entry.get("events"), "hits": entry.get("hits"),
            "rate_per_10k": entry.get("rate_per_10k"), "slices": entry.get("slices")}
    for key in sorted(set(keys) - set(old.get("rules", {}))):
        logsource = _logsource(key)
        if logsource and not any(score_benign.reads(s.logsource, logsource) for s in slices):
            out["rules"][f"{RULES}/{key}"] = {"scored": False}
    return out


def _detproof_digest(events):
    """The digest of the records of a slice, as detproof makes it (scores.py)."""
    text = json.dumps(events, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _committed_scores(tree):
    """detections/benign/scores.json of a tree; {} when it cannot be read, as
    score_benign.py --check reads it: then the snapshot is stale."""
    try:
        with open(os.path.join(tree, SCORES), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _write_scores(out, tree, slices, keys=()):
    old = _committed_scores(tree)
    with open(os.path.join(out, VIEW_SCORES), "w", encoding="utf-8") as fh:
        json.dump(detproof_scores(old, slices, keys), fh, indent=2, sort_keys=True,
                  ensure_ascii=False)
        fh.write("\n")


def build_base(out, tree):
    """Make `out` a repository of git whose one commit is the view of the base `tree`. The
    script of the base writes that view; its snapshot is written here, because the script
    of an older base does not write one."""
    script = os.path.join(tree, "detections", "detproof_view.py")
    made = subprocess.run([sys.executable, "-B", script, "--out", out], capture_output=True,
                          text=True, check=False)
    if made.returncode:
        raise SystemExit(f"ERROR the view of the base {tree} cannot be written:\n"
                         f"{made.stdout}{made.stderr}")
    _write_scores(out, tree, benign_corpus.load_corpus())
    for command in (["init", "--quiet"], ["add", "--all", "--force"],
                    ["-c", "user.name=view", "-c", "user.email=view@example.com", "-c",
                     "commit.gpgsign=false", "commit", "--quiet", "--message", "base"]):
        subprocess.run(["git", "-C", out, *command], check=True)
    for name in os.listdir(out):
        if name != ".git":
            path = os.path.join(out, name)
            shutil.rmtree(path) if os.path.isdir(path) else os.remove(path)


def build(out, base=None):
    """Write the view to the folder `out` (made new). Returns (rules, sidecars, slices)."""
    if os.path.exists(out):
        if os.listdir(out):
            raise SystemExit(f"ERROR {out} is not empty: give a new folder")
    os.makedirs(out, exist_ok=True)
    if base:
        build_base(out, base)
    keys = rule_keys()
    found = committed()
    unknown = sorted(set(found) - set(keys))
    if unknown:
        raise SystemExit("ERROR detections/proof holds a sidecar for a rule file that is not "
                         f"in detections/sigma: {', '.join(unknown)}")
    for key, proof in found.items():
        other = sorted({str(w.get("check")) for w in proof.get("waivers") or []
                        if isinstance(w, dict)} - set(DETPROOF_WAIVERS))
        if other:
            raise SystemExit(f"ERROR {key}: its sidecar holds a waiver of the kind "
                             f"{', '.join(other)}, and detproof has no waiver of that kind: "
                             "the view cannot hold it")
    for key in keys:
        source = os.path.join(SIGMA, key)
        target = os.path.join(out, RULES, key)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copyfile(source, target)
        cases = source[:-len(".yml")] + ".cases.jsonl"
        if os.path.exists(cases):
            shutil.copyfile(cases, target[:-len(".yml")] + ".cases.jsonl")
        if key in found:
            proof = dict(found[key])
            if "evidence" in proof:
                proof["evidence"] = [{k: e[k] for k in DETPROOF_EVIDENCE if k in e}
                                     for e in proof["evidence"]]
            with open(target[:-len(".yml")] + ".proof.yml", "w", encoding="utf-8") as fh:
                yaml.safe_dump(proof, fh, sort_keys=False, allow_unicode=True, width=100)
    shutil.copytree(cloud.FIX, os.path.join(out, FIXTURES))
    slices = benign_corpus.load_corpus()
    os.makedirs(os.path.join(out, "benign"))
    for s in slices:
        with open(os.path.join(out, "benign", f"{s.id}.json"), "w", encoding="utf-8") as fh:
            json.dump(s.raw, fh)
        with open(os.path.join(out, "benign", f"{s.id}.slice.yml"), "w", encoding="utf-8") as fh:
            yaml.safe_dump({"id": s.id, "logsource": s.logsource, "records": f"{s.id}.json"},
                           fh, sort_keys=False)
    _write_scores(out, REPO, slices, keys)
    with open(os.path.join(out, "detproof.toml"), "w", encoding="utf-8") as fh:
        fh.write(config())
    return len(keys), len(found), len(slices)


# ---- compare ---------------------------------------------------------------------------


def _quiet(function, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()):
        return function(*args, **kwargs)


def _json_of(module, argv):
    """Run the main() of a gate script with --json and return the parsed file."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "out.json")
        old = sys.argv
        sys.argv = [module.__name__, *argv, "--json", path]
        try:
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                try:
                    module.main()
                except SystemExit:
                    pass
        finally:
            sys.argv = old
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)


def _rule_of(entry):
    """The rule key of an entry of a gate's JSON: the key itself or its `rule`."""
    return entry if isinstance(entry, str) else entry.get("rule")


def own_results(base=None):
    """{gate: {rule key: 'pass' | 'warn' | 'fail'}} from the gates of this repository. The
    benign gate also holds the result of the score snapshot, by its name in the view. With
    `base`, a rule that raises more benign hits than in the snapshot of that tree fails."""
    import check_null_safety
    import check_sigma_regex
    import check_variants
    import rule_cases

    keys = rule_keys()
    out = {gate: {} for gate in GATES}

    for key in keys:
        path = os.path.join(SIGMA, key)
        if os.path.exists(rule_cases.cases_path(path)):
            _rule, results, errors = rule_cases.run_rule(path)
            out["cases"][key] = "fail" if errors or any(not r.ok for r in results) else "pass"

    doc = _json_of(check_sufficiency, [])
    for entry in doc["rules"]:
        out["sufficiency"][entry["rule"]] = entry["status"].lower()

    doc = _json_of(cloud, [])
    for entry in doc["results"]:
        status = "pass" if entry["status"] == "PASS" else "fail"
        if out["evidence"].get(entry["rule"]) != "fail":
            out["evidence"][entry["rule"]] = status

    doc = _json_of(score_benign, ["--check", "--enforce"])
    over = {mode: {_rule_of(e) for e in doc["over_budget"].get(mode, [])}
            for mode in ("enforce", "shadow")}
    exempt = {_rule_of(e) for e in doc["unscored"]}
    not_exempt = {_rule_of(e) for e in doc["unscored_not_exempt"]}
    for key in keys:
        out["benign"][key] = ("fail" if key in over["enforce"] or key in not_exempt
                              else "warn" if key in over["shadow"] else "pass")
    del exempt      # a rule that is unscored with a reason passes in both
    stale = score_benign.diff_snapshots(_committed_scores(REPO), doc["snapshot"])
    out["benign"][VIEW_SCORES] = "fail" if stale else "pass"
    if base:
        before = score_benign.load_baseline(os.path.join(base, SCORES))
        for key, _old, _new in score_benign.baseline_rises(before, doc["snapshot"]["rules"]):
            out["benign"][key] = "fail"

    for key in keys:
        code = _quiet(check_sigma_regex.main, [os.path.join(SIGMA, key)])
        out["regex_lint"][key] = "fail" if code else "pass"

    doc = _json_of(check_variants, [])
    bad = {_rule_of(e) for e in doc["problems"]} | {_rule_of(e) for e in doc["weakened"]}
    bad |= {e["rule"] for e in doc["differences"] if e.get("status") != "expected"}
    for key in keys:
        out["variants"][key] = "fail" if key in bad else "pass"

    doc = _json_of(check_null_safety, [])
    for entry in doc["rules"]:
        out["null_safety"][entry["rule"]] = "fail" if entry["problems"] else "pass"
    return out


def detproof_results(report):
    """{gate: {rule key: status}} from the JSON report of detproof. A rule that a gate
    skips (no cases, no evidence) is left out, as in own_results()."""
    out = {gate: {} for gate in GATES}
    # detproof reports the snapshot only when it is stale.
    out["benign"][VIEW_SCORES] = "pass"
    prefix = RULES + "/"
    for result in report["results"]:
        gate, name, status = result["gate"], result["file"], result["status"]
        snapshot = gate == "benign" and name == VIEW_SCORES
        if gate not in out or status == "skip" or not (snapshot or name.startswith(prefix)):
            continue
        key = name if snapshot else name[len(prefix):]
        order = ("pass", "warn", "fail")
        if order.index(status) > order.index(out[gate].get(key, "pass")):
            out[gate][key] = status
        else:
            out[gate].setdefault(key, status)
    return out


def compare(report_path, base=None):
    with open(report_path, encoding="utf-8") as fh:
        report = json.load(fh)
    theirs, ours = detproof_results(report), own_results(base)
    differences = 0
    for gate in GATES:
        keys = sorted(set(ours[gate]) | set(theirs[gate]))
        same = sum(1 for k in keys if ours[gate].get(k) == theirs[gate].get(k))
        print(f"{gate:<12} {same}/{len(keys)} result(s) are the same")
        for key in keys:
            a, b = ours[gate].get(key, "not judged"), theirs[gate].get(key, "not judged")
            if a != b:
                differences += 1
                print(f"  DIFF  {key}: this repository: {a}; detproof: {b}")
    print()
    if differences:
        print(f"DIFFERENT: {differences} result(s). The gates of this repository decide; read "
              "each line, and report a fault of detproof at "
              "https://github.com/vasquja/detproof/issues")
        return 1
    print(f"SAME: detproof {report.get('detproof', '?')} and the gates of this repository give "
          "the same result for each rule and gate.")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--out", metavar="DIR", help="write the detproof project to this new folder")
    group.add_argument("--compare", metavar="REPORT",
                       help="compare the JSON report of detproof with the gates of this repository")
    group.add_argument("--check-proofs", action="store_true",
                       help="exit 1 when a sidecar of detections/proof is for no rule or "
                            "holds a decision without its owner or its date")
    ap.add_argument("--base", metavar="TREE",
                    help="a checkout of the base branch: with --out, the view of it is the "
                         "commit HEAD of the project; with --compare, a rule that raises more "
                         "benign hits than there fails here")
    args = ap.parse_args()
    if args.base and args.check_proofs:
        ap.error("--base goes with --out or --compare")
    if args.check_proofs:
        problems = check_proofs()
        for line in problems:
            print(f"FAIL  {line}")
        if problems:
            print(f"\nFAILED: {len(problems)} problem(s). A person names the owner and the "
                  "date of an entry.")
            return 1
        print(f"OK: {len(committed())} proof sidecar(s): each one is for a rule, and each "
              "decision has its owner and its date.")
        return 0
    if args.out:
        rules, sidecars, slices = build(os.path.abspath(args.out),
                                        args.base and os.path.abspath(args.base))
        print(f"Wrote {args.out}: {rules} rule(s), {sidecars} proof sidecar(s), {slices} benign "
              "slice(s).")
        return 0
    return compare(args.compare, args.base)


if __name__ == "__main__":
    sys.exit(main())
