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
this repository reads every `*.yml` of detections/sigma as a rule). A sidecar holds what
the registries hold (the tables of check_sufficiency.py, the MANIFEST of
validate_cloud_detections.py), and two things that the registries do not hold: the
`owner` of each waiver, of each budget that accepts noise and of each expected
difference, and the `expires` date of each waiver and each such budget. The owner and
the dates are decisions of a person (AGENTS.md).

The budget and the expected differences of a rule have no registry:
detections/score_benign.py and detections/check_variants.py read them from the
sidecar, which is their source (roadmap item T9, step 2b). An expected difference
can hold `defect`, the entry of RULE_DEFECTS.md that tracks it; detproof does not
know that key, so `--out` leaves it out of the view. For the rest, while the gates
of this repository read the registries, both must say the same:

    --check-proofs   exit 1 when a sidecar and the registries disagree, when an owner or
                     a date is missing, or when a sidecar is there for no rule
    --write-proofs   write the sidecars from the registries. An entry that is there
                     keeps its owner and its date. A new entry gets --owner and
                     --expires, which a person names.

`--out DIR` writes a project that detproof can read:

    DIR/detproof.toml                           the config
    DIR/detections/sigma/<T>/<stem>.yml         each rule file (a copy)
    DIR/detections/sigma/<T>/<stem>.cases.jsonl its cases (a copy)
    DIR/detections/sigma/<T>/<stem>.proof.yml   its committed proof sidecar (a copy)
    DIR/detections/cloud/fixtures/...           the cloud fixtures (a copy)
    DIR/benign/<slice id>.json, .slice.yml      the expanded benign corpus

The paths of the rules are the paths of this repository, so a line of detproof names
the file that a person opens here.

`--compare REPORT` reads the JSON report of `detproof check --report-json` on the view
and runs the gates of this repository in this process. It prints each rule and gate on
which the two disagree (pass, warn or fail), and exits 1 when one disagrees.

Usage:
    python3 detections/detproof_view.py --check-proofs
    python3 detections/detproof_view.py --write-proofs --owner @login --expires 2027-12-31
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
import re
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

PROOF = os.path.join(HERE, "proof")
HEADER = ("# The proof sidecar of detproof for this rule. `owner` and `expires` are decisions of "
          "a person.\n# The rest must say what the registries say: "
          "python3 detections/detproof_view.py --check-proofs\n")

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
    """{rule key: proof sidecar as a dict} from the registries, without an owner and a
    date. A rule with no entry in any registry has no sidecar."""
    out = {}

    def proof(key):
        return out.setdefault(key, {})

    for _trr, folder, fname, attack, benign, _provider, _note, gate in cloud.MANIFEST:
        up = "../../cloud/fixtures/"
        proof(f"{folder}/{fname}").setdefault("evidence", []).append(
            {"attack": up + attack, "benign": up + benign,
             "marker": {"value": gate.substr, "fields": list(gate.fields)}})

    # A budget has no registry: the sidecar is its source (score_benign.py reads it).
    # The loop comes before the waivers, so that a sidecar keeps the order of its keys.
    for key, sidecar in committed().items():
        if "budget" in sidecar:
            proof(key)["budget"] = _facts({"budget": sidecar["budget"]})["budget"]

    for name, table in check_sufficiency.WAIVERS:
        if table and name not in WAIVER_CHECKS:
            raise SystemExit(f"ERROR the table {name} of check_sufficiency.py has entries, and "
                             "detproof has no waiver of that kind: the view cannot hold them")
        for key, waiver in table.items():
            rule, base = check_sufficiency.waiver_rule(key)
            entry = {"check": WAIVER_CHECKS[name], "reason": waiver.why, "digest": waiver.digest}
            if base:
                entry["base"] = base
            if getattr(waiver, "keep", None):
                entry["keep"] = list(waiver.keep)
            proof(rule).setdefault("waivers", []).append(entry)

    # An expected difference has no registry either (check_variants.py reads it).
    for key, sidecar in committed().items():
        if "expected_differences" in sidecar:
            proof(key)["expected_differences"] = _facts(
                {"expected_differences": sidecar["expected_differences"]})["expected_differences"]
    return out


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


def _facts(proof):
    """The sidecar without its owners and dates (a deep copy)."""
    proof = json.loads(json.dumps(proof))
    for _label, entry, _dated in _decisions(proof):
        entry.pop("owner", None)
        entry.pop("expires", None)
    return proof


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
    want, have, keys = proofs(), committed(), set(rule_keys())
    problems = []
    for key in sorted(set(want) | set(have)):
        name = "detections/proof/" + key[:-len(".yml")] + ".proof.yml"
        if key not in keys:
            problems.append(f"{name}: no rule file detections/sigma/{key}")
        elif key not in have:
            problems.append(f"{name}: the registries hold entries for the rule, and the "
                            "sidecar is missing")
        elif key not in want:
            problems.append(f"{name}: the registries hold no entry for the rule")
        else:
            if _facts(have[key]) != want[key]:
                parts = sorted(k for k in set(want[key]) | set(have[key])
                               if _facts(have[key]).get(k) != want[key].get(k))
                problems.append(f"{name}: {', '.join(parts)} and the registries disagree")
            for label, entry, dated in _decisions(have[key]):
                missing = [f for f in (("owner", "expires") if dated else ("owner",))
                           if not entry.get(f)]
                if missing:
                    problems.append(f"{name}: {label}: no {' and no '.join(missing)}")
    return problems


def write_proofs(owner, expires):
    """Write the sidecars from the registries. An entry keeps the owner and the date
    that its sidecar holds; a new entry gets `owner` and `expires`. Returns (files
    written, files removed, new entries)."""
    want, have = proofs(), committed()
    new = 0
    for key, proof in want.items():
        old = {label: entry for label, entry, _ in _decisions(have.get(key, {}))}
        for label, entry, dated in _decisions(proof):
            kept = old.get(label, {})
            if not kept.get("owner") or (dated and not kept.get("expires")):
                new += 1
                if not owner or (dated and not expires):
                    raise SystemExit(f"ERROR {key}: {label} is new: a person names its owner and "
                                     "its date. Give --owner and --expires")
            entry["owner"] = kept.get("owner") or owner
            if dated:
                entry["expires"] = str(kept.get("expires") or expires)
    removed = 0
    for key in set(have) - set(want):
        os.remove(proof_path(key))
        removed += 1
    for key, proof in want.items():
        os.makedirs(os.path.dirname(proof_path(key)), exist_ok=True)
        with open(proof_path(key), "w", encoding="utf-8") as fh:
            fh.write(HEADER)
            yaml.safe_dump(proof, fh, sort_keys=False, allow_unicode=True, width=100)
    return len(want), removed, new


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
    found = committed()
    unknown = sorted(set(found) - set(keys))
    if unknown:
        raise SystemExit("ERROR detections/proof holds a sidecar for a rule file that is not "
                         f"in detections/sigma: {', '.join(unknown)}")
    for key in keys:
        source = os.path.join(SIGMA, key)
        target = os.path.join(out, RULES, key)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copyfile(source, target)
        cases = source[:-len(".yml")] + ".cases.jsonl"
        if os.path.exists(cases):
            shutil.copyfile(cases, target[:-len(".yml")] + ".cases.jsonl")
        if key in found:
            # `defect` of an expected difference names an entry of RULE_DEFECTS.md. It
            # is a key of this repository (check_variants.py reads it), and detproof
            # refuses a key that it does not know: the view leaves it out.
            proof = json.loads(json.dumps(found[key]))
            for entry in proof.get("expected_differences") or []:
                if isinstance(entry, dict):
                    entry.pop("defect", None)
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
    group.add_argument("--check-proofs", action="store_true",
                       help="exit 1 when detections/proof and the registries disagree")
    group.add_argument("--write-proofs", action="store_true",
                       help="write detections/proof from the registries")
    ap.add_argument("--owner", help="with --write-proofs: the owner of each new entry")
    ap.add_argument("--expires", metavar="YYYY-MM-DD",
                    help="with --write-proofs: the last day of each new waiver and budget")
    args = ap.parse_args()
    if args.check_proofs:
        problems = check_proofs()
        for line in problems:
            print(f"FAIL  {line}")
        if problems:
            print(f"\nFAILED: {len(problems)} problem(s). For a change of a registry, run "
                  "--write-proofs; a person names the owner and the date of a new entry.")
            return 1
        print(f"OK: {len(committed())} proof sidecar(s) say what the registries say, and each "
              "decision has its owner and its date.")
        return 0
    if args.write_proofs:
        if args.expires and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.expires):
            ap.error("--expires is a date as YYYY-MM-DD")
        written, removed, new = write_proofs(args.owner, args.expires)
        print(f"Wrote {written} proof sidecar(s) to detections/proof ({new} new entries, "
              f"{removed} sidecar(s) removed).")
        return 0
    if args.out:
        rules, sidecars, slices = build(os.path.abspath(args.out))
        print(f"Wrote {args.out}: {rules} rule(s), {sidecars} proof sidecar(s), {slices} benign "
              "slice(s).")
        return 0
    return compare(args.compare)


if __name__ == "__main__":
    sys.exit(main())
