#!/usr/bin/env python3
"""Build a detproof project from this repository, and compare the two sets of results.

detproof (https://github.com/vasquja/detproof) is the public harness that holds the
offline gates of this repository without its content. This script lets the same rules,
cases, fixtures and corpus run through detproof, so that CI can show that the two give
the same results. It is a SHADOW: the gates of this repository decide, and this script
decides nothing.

detproof reads the decisions of a person (a waiver, a budget, an expected difference,
the evidence of a rule) from a proof sidecar beside each rule, `<stem>.proof.yml`. This
repository keeps them in registries: the tables of check_sufficiency.py, the MANIFEST
of validate_cloud_detections.py, detections/benign/budgets.json and
detections/variants/expected.json. `--out DIR` writes a project that detproof can read:

    DIR/detproof.toml                           the config
    DIR/detections/sigma/<T>/<stem>.yml         each rule file (a copy)
    DIR/detections/sigma/<T>/<stem>.cases.jsonl its cases (a copy)
    DIR/detections/sigma/<T>/<stem>.proof.yml   written from the registries
    DIR/detections/cloud/fixtures/...           the cloud fixtures (a copy)
    DIR/benign/<slice id>.json, .slice.yml      the expanded benign corpus

The paths of the rules are the paths of this repository, so a line of detproof names
the file that a person opens here.

detproof wants an owner on each waiver, on each budget that accepts noise and on each
expected difference, and an expiry date on each waiver. The registries of this
repository hold none. The view writes OWNER and EXPIRES below, which name nobody and
never expire: a real move to proof sidecars needs a person to name the owners and the
dates (a human decision, see AGENTS.md).

`--compare REPORT` reads the JSON report of `detproof check --report-json` on the view
and runs the gates of this repository in this process. It prints each rule and gate on
which the two disagree (pass, warn or fail), and exits 1 when one disagrees.

Usage:
    python3 detections/detproof_view.py --out /tmp/view
    detproof check --config /tmp/view/detproof.toml --report-json /tmp/detproof.json
    python3 detections/detproof_view.py --compare /tmp/detproof.json
"""

import argparse
import contextlib
import glob
import io
import json
import os
import shutil
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, ".github", "scripts"))

import benign_corpus  # noqa: E402
import check_sufficiency  # noqa: E402
import validate_cloud_detections as cloud  # noqa: E402

SIGMA = os.path.join(HERE, "sigma")
RULES = "detections/sigma"
FIXTURES = "detections/cloud/fixtures"
BUDGETS = os.path.join(HERE, "benign", "budgets.json")
EXPECTED = os.path.join(HERE, "variants", "expected.json")

# The view names nobody and no date: see the docstring.
OWNER = "unassigned (generated view)"
EXPIRES = "2999-12-31"

# How detproof names a table of check_sufficiency.py.
WAIVER_CHECKS = {"CHOKEPOINT": "chokepoint", "PRESENCE": "presence",
                 "PLATFORM_NAMING": "naming"}
# The literal starts of check_sufficiency.EMULATION_NAME (trr9\d{3}|deteng_).
EMULATION_NAMES = ["trr9", "deteng_"]
GATES = ("cases", "sufficiency", "evidence", "benign", "regex_lint", "variants", "null_safety")


def rule_keys():
    """Each rule file as the registries name it: '<technique>/<file>.yml'."""
    return sorted(os.path.relpath(p, SIGMA).replace(os.sep, "/")
                  for p in glob.glob(os.path.join(SIGMA, "*", "*.yml")))


def proofs():
    """{rule key: proof sidecar as a dict} from the registries. A rule with no entry in
    any registry has no sidecar."""
    out = {}

    def proof(key):
        return out.setdefault(key, {})

    for _trr, folder, fname, attack, benign, _provider, _note, gate in cloud.MANIFEST:
        up = "../../cloud/fixtures/"
        proof(f"{folder}/{fname}").setdefault("evidence", []).append(
            {"attack": up + attack, "benign": up + benign,
             "marker": {"value": gate.substr, "fields": list(gate.fields)}})

    with open(BUDGETS, encoding="utf-8") as fh:
        budgets = json.load(fh)
    for key, entry in budgets["rules"].items():
        budget = {"max_hits": entry["max_hits"], "mode": entry["mode"]}
        if entry.get("why"):
            budget["why"] = entry["why"]
        if entry["max_hits"] > 0 or entry["mode"] != "enforce":
            budget["owner"] = OWNER
        proof(key)["budget"] = budget
    for key, why in dict(budgets.get("unscored") or {}).items():
        proof(key)["budget"] = {"unscored": why, "owner": OWNER}

    for name, table in check_sufficiency.WAIVERS:
        if table and name not in WAIVER_CHECKS:
            raise SystemExit(f"ERROR the table {name} of check_sufficiency.py has entries, and "
                             "detproof has no waiver of that kind: the view cannot hold them")
        for key, waiver in table.items():
            rule, base = check_sufficiency.waiver_rule(key)
            entry = {"check": WAIVER_CHECKS[name], "owner": OWNER, "reason": waiver.why,
                     "expires": EXPIRES, "digest": waiver.digest}
            if base:
                entry["base"] = base
            if getattr(waiver, "keep", None):
                entry["keep"] = list(waiver.keep)
            proof(rule).setdefault("waivers", []).append(entry)

    with open(EXPECTED, encoding="utf-8") as fh:
        expected = json.load(fh)["expected"]
    for entry in expected:
        name = entry["name"]
        if entry["source"] != "case":       # a fixture: detproof names it from the view root
            name = f"{FIXTURES}/{name}"
        proof(entry["rule"]).setdefault("expected_differences", []).append(
            {"variant": entry["variant"], "source": "case" if entry["source"] == "case"
             else "evidence", "name": name, "fault": entry["fault"], "lost": entry["lost"],
             "gained": entry["gained"], "items": entry["items"], "reason": entry["reason"],
             "why": entry["why"], "owner": OWNER})
    return out


def _toml(value):
    return json.dumps(value, ensure_ascii=False)      # a JSON string or list is TOML too


def config():
    surface = sorted(check_sufficiency.SURFACE_FIELDS)
    constants = [c.value for c in check_sufficiency.FIXTURE_CONSTANTS]
    lines = [
        "# Written by detections/detproof_view.py. Do not edit: change the registries.",
        f'rules = ["{RULES}/*/*.yml"]',
        'benign_corpus = "benign"',
        f"surface_fields = {_toml(surface)}",
        f"emulation_names = {_toml(EMULATION_NAMES)}",
        f"environment_constants = {_toml(constants)}",
        'budget_expiry = "optional"',
        'null_safety_untested = "off"',
        "",
        "[gates]",
    ] + [f"{gate} = true" for gate in GATES]
    return "\n".join(lines) + "\n"


def build(out):
    """Write the view to the folder `out` (made new). Returns (rules, sidecars, slices)."""
    if os.path.exists(out):
        if os.listdir(out):
            raise SystemExit(f"ERROR {out} is not empty: give a new folder")
    os.makedirs(out, exist_ok=True)
    keys = rule_keys()
    found = proofs()
    unknown = sorted(set(found) - set(keys))
    if unknown:
        raise SystemExit("ERROR a registry names a rule file that is not in "
                         f"detections/sigma: {', '.join(unknown)}")
    for key in keys:
        source = os.path.join(SIGMA, key)
        target = os.path.join(out, RULES, key)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copyfile(source, target)
        cases = source[:-len(".yml")] + ".cases.jsonl"
        if os.path.exists(cases):
            shutil.copyfile(cases, target[:-len(".yml")] + ".cases.jsonl")
        if key in found:
            with open(target[:-len(".yml")] + ".proof.yml", "w", encoding="utf-8") as fh:
                fh.write("# Written by detections/detproof_view.py from the registries of "
                         "this repository.\n")
                yaml.safe_dump(found[key], fh, sort_keys=False, allow_unicode=True, width=100)
    shutil.copytree(cloud.FIX, os.path.join(out, FIXTURES))
    slices = benign_corpus.load_corpus()
    os.makedirs(os.path.join(out, "benign"))
    for s in slices:
        with open(os.path.join(out, "benign", f"{s.id}.json"), "w", encoding="utf-8") as fh:
            json.dump(s.raw, fh)
        with open(os.path.join(out, "benign", f"{s.id}.slice.yml"), "w", encoding="utf-8") as fh:
            yaml.safe_dump({"id": s.id, "logsource": s.logsource, "records": f"{s.id}.json"},
                           fh, sort_keys=False)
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


def own_results():
    """{gate: {rule key: 'pass' | 'warn' | 'fail'}} from the gates of this repository."""
    import check_null_safety
    import check_sigma_regex
    import check_variants
    import rule_cases
    import score_benign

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
    prefix = RULES + "/"
    for result in report["results"]:
        gate, name, status = result["gate"], result["file"], result["status"]
        if gate not in out or status == "skip" or not name.startswith(prefix):
            continue
        key = name[len(prefix):]
        order = ("pass", "warn", "fail")
        if order.index(status) > order.index(out[gate].get(key, "pass")):
            out[gate][key] = status
        else:
            out[gate].setdefault(key, status)
    return out


def compare(report_path):
    with open(report_path, encoding="utf-8") as fh:
        report = json.load(fh)
    theirs, ours = detproof_results(report), own_results()
    differences = 0
    for gate in GATES:
        keys = sorted(set(ours[gate]) | set(theirs[gate]))
        same = sum(1 for k in keys if ours[gate].get(k) == theirs[gate].get(k))
        print(f"{gate:<12} {same}/{len(keys)} rule(s) with the same result")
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
    args = ap.parse_args()
    if args.out:
        rules, sidecars, slices = build(os.path.abspath(args.out))
        print(f"Wrote {args.out}: {rules} rule(s), {sidecars} proof sidecar(s), {slices} benign "
              "slice(s).")
        return 0
    return compare(args.compare)


if __name__ == "__main__":
    sys.exit(main())
