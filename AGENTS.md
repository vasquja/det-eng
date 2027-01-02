# AGENTS.md

Operating guide for AI agents in this repository. Humans: see [`README.md`](README.md).

## Ownership

This codebase is yours to own and maintain. What it is and how far it is built are
your call. You will keep building on it, so take responsibility for its direction,
architecture, implementation, and long-term maintenance.

The direction is in [`docs/ROADMAP.md`](docs/ROADMAP.md). When you have no other
task from a person, take the next item there. Keep that file current: it is how one
session tells the next what to build and why.

## Purpose

Detection engineering at scale. Turn one ATT&CK technique on one platform into
Sigma detections that CI **proves** work. Validation, not your judgment of the
rule, decides what is done.

## Definition of done

A detection change is done only when CI shows all of these:

1. **Fires.** The rule matches telemetry produced by its own emulation (the
   atomic's process tree, or a record carrying the emulation's marker), not
   just any matching event in the log. It also fires on a pinned attack record of
   each external dataset of its technique and log source
   (`check_external_records.py --enforce`, the job `external-records`), unless a
   declaration of `detections/external/expectations.json` says why not.
2. **Stays quiet.** The rule matches nothing in its controls:
   - Linux (auditd): the no-op baseline, and for each rule a live negative
     control: a wrong-argument mutant, another mutant, or a re-run under an
     allowlisted process name. Each one must be held by the item that it declares
     (`CONTROLS` in `detections/validate_detections.py`).
   - Kubernetes: the logs captured before the emulation (`--expect-miss`). Each
     log must be given and must hold a record.
   - Cloud: a hard benign baseline that differs from the attack only in the
     discriminating field. It must hold a record.
3. **Has sufficient checks.** The rule's sidecar
   `detections/sigma/<ATT&CK-ID>/<stem>.cases.jsonl` holds a positive and at least
   one near-miss: a variant that shares the chokepoint but breaks one required
   field (declared in `breaks`), which `rule_cases.py` proves is the single flip
   that would fire the rule. `check_sufficiency.py` fails a rule with no verified
   near-miss or filtered negative, or one that keys on the emulation's names. A
   waiver of that gate is an entry of `waivers` in the proof sidecar of the rule
   (`detections/proof/`), with an owner and a date that has not passed.
   In CI, `check_mutants.py` fails a change to a rule's logic that no case, fixture
   or corpus record tells apart from the base rule.
4. **Stays within its benign budget.** `score_benign.py --check --enforce` passes:
   the rule's hits on the benign corpus (`detections/benign/`) are within its
   budget (0 for a new rule; the `budget` of its proof sidecar in `detections/proof/`,
   which has an owner and a date that has not passed), and `scores.json` is current.
5. **Holds in each representation.** `check_variants.py` passes: the rule gives the
   same hits on its cases and fixtures when a list is JSON text without blanks, with
   sorted keys, or one value for each element, when `LIKE` is case-sensitive, and when
   `|re` runs with RE2. A difference that the rule cannot remove now is an entry of
   `expected_differences` in the proof sidecar of the rule (`detections/proof/`), with
   its `owner`. Its reason names the cause of the variant.
   Its `why`, which a person judges, says what in the rule makes the difference, and
   its `defect` names the entry of `detections/RULE_DEFECTS.md` when a correction is
   open. The gate refuses a reason of another variant and proves a `KEY_ORDER` reason
   against the compact text. The variants `compact` and `re2` have no reason: correct a
   difference there in the rule.
6. **Lints clean.** `trr_lint.py`, `check_md_links.py`, `check_sigma_regex.py` (every
   `|re` value stays in the portable regex subset) and `sigma check` pass.

Never skip, disable, or loosen a control, a test, a case, or a benign baseline to
get green, and never edit the corpus to silence a rule. Fix the rule, or record the
defect in [`detections/RULE_DEFECTS.md`](detections/RULE_DEFECTS.md). A failure
message names the event, the item and the value that failed; read it before you
change anything.

## Workflow

For any TRR or new detection, load the `trr` skill first:
[`.claude/skills/trr/SKILL.md`](.claude/skills/trr/SKILL.md). Order:

1. **Select and novelty-vet** (GO/NO-GO gate) before building anything.
2. **Research.** Pin exact telemetry field names and types from primary sources. Read
   [`detections/SEMANTICS.md`](detections/SEMANTICS.md) before you write an item that
   depends on letter case, on the text of a list, on a missing field, on a type or on
   a regular expression.
3. **Build** the artifacts below.
4. **Prove** with the validators.
5. **Review adversarially.** Reproduce every finding with `detections/sigma_eval.py`.
6. Open the PR and drive it to green.

## Artifacts per technique

| Artifact | Path |
|----------|------|
| TRR | `research/trrNNNN/<platform>/README.md`, copied from `research/templates/TRR-TEMPLATE.md` |
| DDMs | `research/trrNNNN/<platform>/ddms/*.json`, rendered to PNG with `python3 research/tools/render_ddm.py <json...>` |
| Index | Entry in `research/index.json` and a row in the table in `research/README.md` |
| Coverage report | Regenerate with `python3 research/tools/coverage_report.py` (updates `research/COVERAGE.md` and the README chart) |
| Emulation | `atomics/<ATT&CK-ID>/` |
| Sigma rule | `detections/sigma/<ATT&CK-ID>/*.yml`, `status: experimental` |
| Rule cases | `detections/sigma/<ATT&CK-ID>/<stem>.cases.jsonl`: positive, near-miss, filtered, confounder and benign cases |
| Cloud fixtures | `detections/cloud/fixtures/<trr>/`: attack + benign |
| Validator entry | The `MANIFEST` list in the matching `detections/validate_*.py`. Cloud: the list is the `evidence` of the proof sidecars, so the entry (`trr`, `provider`, `note`, `attack`, `benign`, `marker`) goes in `detections/proof/<ATT&CK-ID>/<stem>.proof.yml`; add it in the change that adds its rule and its two fixtures; when the rule file is in the tree, a missing fixture fails the run. |
| CI wiring | In the matching `.github/workflows/validate-*.yml`, add the new `detections/sigma/<ATT&CK-ID>/` and `atomics/<ATT&CK-ID>/` paths to both the `push: paths:` list and the `changes`-job pattern list. Keep the two in sync, or the PR skips behavioral validation. In `validate-apiserver-detections.yml` the `changes` job has a third list, step `r` (it gates `validate-apiserver-recommended`): add the two prefixes there too, and add the new emulate step to `validate-recommended` as an alias (`*apiserver-emulate-NNNN`). The gate test `test_suite.ValidatorSelection` checks that the lists agree; that they hold each rule file of the validator's `MANIFEST` and `MISS_MANIFEST` with its atomics folder, each local module that a script of the job imports, each path under `detections/`, `atomics/` or `.github/` that a step names or a kind config mounts, and the workflow; that each `git diff` of a `changes` job passes `--no-renames`; and that a validator job runs when its `changes` job fails. Its class docstring says what the test does not see (for example the files that a soft shadow step reads, and the names that the import guard of `sigma_eval.py` lists). |

## Conventions

- **IDs.** Local TRR IDs use the `TRR9000+` band. Procedure IDs are
  `TRRID.PLATFORM.LETTER` (e.g. `TRR9001.LIN.A`). A procedure is a distinct
  execution path, not a tool.
- **Platform codes.** `lin`, `k8s`, `aws`, `azr`, `gcp` (tired-labs `platforms.json`).
- **Chokepoint first.** One rule at the invariant chokepoint that covers the most
  procedures; per-procedure rules only for what it misses.
- **ATT&CK version.** Enterprise v20 IDs and tactic names (see `research/README.md`).
- **Prose.** Simplified Technical English (ASD-STE100) where practical.
- **Safe fixture markers only.** RFC 5737 IPs, `example.com`, AWS account
  `123456789012`, `trr90NN-` resource names.
- **Emulations stop before harm.** Live cloud emulations are gated by
  `TRR90NN_LIVE=1` and never run in CI.

## Commands

```bash
pip install -r detections/requirements.txt

# Cloud (AWS / Azure / GCP): recorded attack + benign fixtures, pure Python
python3 detections/validate_cloud_detections.py
python3 -B -m unittest discover -s atomics/tests   # cloud emulation scripts: dry mode, live sequence and undo, with stub CLIs

# Linux (auditd): compile only; a real run needs root + auditd
python3 detections/validate_detections.py --dry-run
sudo python3 detections/validate_detections.py

# Kubernetes: compile only; a real run needs an audit log from a kind cluster
python3 detections/validate_k8s_detections.py --dry-run
python3 detections/validate_staticpod_detections.py --dry-run
python3 detections/validate_apiserver_detections.py --dry-run

# Rule cases, the sufficiency gate and the benign corpus (offline)
python3 detections/rule_cases.py
python3 detections/check_sufficiency.py
python3 detections/check_mutants.py --base-tree <base checkout>   # each change to a rule's logic is proven by a case
python3 detections/score_benign.py --check --enforce

# Null safety: every rule gives the same hits in two- and three-valued logic
python3 detections/check_null_safety.py

# Representation variants: every rule gives the same hits when a list is stored, or a
# value is matched, in another way (CI adds --require-re2; --propose prints the list)
python3 detections/check_variants.py
python3 detections/check_variants.py --check-doc   # the probe table of detections/SEMANTICS.md is current
python3 detections/check_variants.py --write-doc   # after a change to the golden probes of the gate

# External records (splunk/attack_data, pinned by sha256): each rule on the datasets of
# its technique. CI runs --enforce: a MISS without a declaration, a hit on no pinned attack
# record and a declaration that does not hold fail it, and so does a structural fault.
python3 detections/check_external_records.py --lint             # offline: SOURCES.json, expectations.json, the syscall table
python3 detections/check_external_records.py --lint --enforce   # also exit 1 on a stale declaration
python3 detections/check_external_records.py                    # the report (cache: ~/.cache/det-eng/external)
python3 detections/check_external_records.py --enforce          # exit 1 on a MISS or a declaration that fails
python3 detections/check_external_records.py --base-report BASE.json   # exit 1 on a pair that the base report read and this tree does not (CI: sufficiency-ratchet)

python3 -B detections/tests/gatelib.py --run   # gate tests: each gate rejects its planted bad artifacts

# The proof sidecars of detproof (detections/proof/), written by hand: the evidence of a cloud
# rule, and the decisions of a person with owners and dates. They are the only source:
# validate_cloud_detections.py reads the evidence, and check_sufficiency.py, score_benign.py and
# check_variants.py read the waivers, the budget and the expected differences, with the owner
# (and the expires date of a waiver and of a budget)
python3 detections/detproof_view.py --check-proofs   # CI: proof-sidecars (a hard gate)

# The detproof shadow run (report only; needs detections/requirements-detproof.txt)
python3 detections/detproof_view.py --out /tmp/view   # a detproof project of this repository
detproof check --config /tmp/view/detproof.toml --report-json /tmp/detproof.json
python3 detections/detproof_view.py --compare /tmp/detproof.json   # exit 1 when a result differs
# As a pull request: --base <base checkout> with --out and --compare, and `detproof check --base-ref HEAD`
python3 detections/detproof_planted.py   # bad changes: what the benign gate here and that of detproof reject

# Kubernetes platforms (offline): audit-policy simulator and provider field mappings.
# After a Kubernetes rule, case, lab policy or MANIFEST change: --update / --write.
python3 detections/k8s_policy_coverage.py --check
python3 detections/check_provider_mappings.py --check
python3 detections/k8s_platforms_md.py --write      # after the two above; CI runs --check

# Procedure coverage report (README chart + research/COVERAGE.md); --check in CI
python3 research/tools/coverage_report.py

# Lint
python3 .github/scripts/trr_lint.py
python3 .github/scripts/check_md_links.py
python3 detections/k8s_platforms_md.py --anchors   # anchors of links into detections/k8s/PLATFORMS.md
python3 .github/scripts/check_sigma_regex.py   # portable |re subset; --require-re2 with google-re2
sigma check -x attacktag -x d3_fendtag -x cartag detections/sigma/
```

Each validator's details are in [`detections/README.md`](detections/README.md).

## Boundaries

- **Not production.** Rules ship `status: experimental`.
- **Novelty claims need evidence.** Never write "first" or "only" without vetting
  prior art (Stratus Red Team, Atomic Red Team, SigmaHQ, Elastic, Splunk, Panther).
  Name the nearest existing rule.
- **Upstream filing is a human step.** Prepare artifacts per
  [`UPSTREAM.md`](UPSTREAM.md); do not open PRs against tired-labs, Atomic Red
  Team, or SigmaHQ.
- **Pin bumps** of `detections/external/SOURCES.json` and the declarations of
  `detections/external/expectations.json` are human decisions: propose them in the
  pull request.
- **Merging is a human decision.** A human merges, or adds the `automerge` label.
  With the label, the `automerge` workflow turns on GitHub's native auto-merge only
  while its rails hold: a pull request that changes anything but content (rules,
  cases, fixtures, docs) also needs an approval on its head commit from an
  independent human. With one maintainer, who authors your pull requests, that
  approval cannot exist, so such a pull request waits for the maintainer to merge it
  by hand. Do not add that label yourself. Budgets, corpus slices, check waivers
  and expected differences (in the proof sidecars, `detections/proof/`) are human decisions
  too: propose them in the pull request. So are the `owner` and the `expires` date of
  an entry of a proof sidecar (`detections/proof/`).
