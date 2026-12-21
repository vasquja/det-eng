# Build & prove mechanics

Read this once you have a GO and the pinned telemetry. It is the how-to for turning a
vetted technique into green, reviewed detection artifacts. Everything here is enforced by
the repo's CI, so following it is what makes a PR mergeable.

## Contents
- [The proof contract](#the-proof-contract)
- [What a sufficient check looks like](#what-a-sufficient-check-looks-like)
- [Reading a red run](#reading-a-red-run)
- [The benign corpus (scored false positives)](#the-benign-corpus-scored-false-positives)
- [The pySigma backend and its gotchas](#the-pysigma-backend-and-its-gotchas)
- [Reusable rule patterns](#reusable-rule-patterns)
- [Fixtures and the validator MANIFEST](#fixtures-and-the-validator-manifest)
- [TRR README + DDMs (trr_lint)](#trr-readme--ddms-trr_lint)
- [Atomics](#atomics)
- [CI wiring](#ci-wiring)
- [Adversarial review](#adversarial-review)
- [Environment](#environment)

## The proof contract

For each rule, `detections/validate_cloud_detections.py` asserts, over committed fixtures:

> the recorded **attack** fixture makes the rule fire **and** the firing record carries the
> emulation **marker**; AND the **benign** baseline makes the rule fire on **nothing**.

Both fixtures must exist, and the benign baseline must hold a record. A missing fixture is
an `ERROR` row, and a baseline without a record is a `FAIL` row with
`NEGATIVE CONTROL VACUOUS`. Each fails the run, also with `--report`.

The benign baseline must be **hard**: same log source / method / structural fields as the
attack, differing only on the discriminating field (the off-instance source IP, the
identity type, the public-vs-scoped principal, the `oidc.eks` provenance, etc.). A pass
then proves the rule keys on the technique's chokepoint and not on the fixture's shape or
marker. Add **provenance confounders** — look-alikes that must NOT fire (e.g. an EKS Pod
Identity call with empty `webIdFederationData`, a GitHub-OIDC exchange with a non-`oidc.eks`
provider) — to prove the discriminator, not just the IP.

Kubernetes/auditd TRRs use sibling validators (`validate_apiserver_detections.py`,
`validate_detections.py`) that run the real emulation on a live kind cluster / auditd VM in
CI rather than recorded fixtures.

## What a sufficient check looks like

You write the checks as well as the rule, so "a check that currently passes" is not the
bar. A check is sufficient only if it would **fail for a plausible wrong rule**. The
`check-sufficiency` gate (`detections/check_sufficiency.py`) enforces the minimum, and
`detections/sigma_explain.py` grades every negative against the rule's condition:

| Grade | Meaning | Counts toward sufficiency |
|-------|---------|---------------------------|
| `near-miss` | some positive **item** holds, and flipping one item (`selection.a1`, `sel_pod.verb`) alone fires the rule through a branch the event already shares | yes |
| `filtered` | every selection holds; one `not <filter>` item alone suppresses it | yes |
| `distant` | some positive item holds, but no single flip fires the rule (two or more flips away) | no |
| `trivial` | no positive item holds (a no-op, an unrelated event), however few flips away | no |

An atom is one detection item (`<block>.<field>`, or `<block>.<field>|<modifiers>`
when a block has several items on one field), not a whole block. A near-miss
therefore means "one field condition away from firing, through a branch the event
shares"; under an OR condition, several positive items of other branches may be
false. List a rule's atoms with `python3 detections/rule_cases.py --atoms <rule>`.

**A new rule ships with, next to it, in `detections/sigma/<T>/<stem>.cases.jsonl`:**

1. **≥1 `positive`.** The telemetry the repo's own emulation produces, in the real log
   shape: same field names, casing, nesting and encoding (auditd hex args, nested
   `audit.k8s.io/v1` Events, CloudTrail lowerCamelCase). Add a second positive for each
   procedure variant the rule claims to cover, such as a second verb or transport, a
   flag combination, or IPv6.
2. **≥1 verified `near-miss`**: same chokepoint, one required item broken, with
   `breaks: ["<block>.<field>"]`. The runner fails the case unless that item really is
   the single flip, so a no-op cannot be passed off as a near-miss. Aim to cover **every
   discriminating item**, not one.
3. **A `filtered` case for every `not <filter>` block**: an allowlisted look-alike that
   the filter alone suppresses. This proves each filter does work and is not dead code.
   Model a real allowlisted process doing the real call; a filtered case for a process
   that never makes the call proves nothing (and the filter entry is then an evasion).
   When a real record can lack the filter's field (a delete with no body, a call with
   no `errorCode`), make the negation null-safe (below) and add a positive without the
   field: `check_null_safety.py` tests null safety only on the records the cases hold.
4. **`confounder` cases** for realistic legitimate look-alikes, which must share the
   rule's surface (the runner rejects a trivial confounder).

Cloud rules may instead get their near-misses from their hard benign fixture, and
some older cloud rules have no sidecar yet. The gate grades fixture records the same
way. A rule with one positive item and no filter cannot have a near-miss at all
(a `presence` waiver, below), and a rule with one selection item can have only filtered and
benign negatives.

Model every event on the telemetry the pipeline really produces: a syscall that
`detections/audit/atomic.rules` audits, an audit level and `requestObject` that the
audit policy really logs, the comm and exe the real process has. An event that cannot
occur proves nothing.

**Templates for the negative that matters most**, per platform:

- **auditd syscall rule**: same `syscall`, one argument wrong (`SOCK_STREAM` for
  `SOCK_RAW`, a `bpf` command other than `BPF_PROG_LOAD`). Also the allowlisted `comm`
  doing the exact positive call.
- **auditd correlation**: *half a correlation* (`breaks: ["base:<name>"]`): only one of
  the base events. Also *different group* (`breaks: ["group-by"]`): both halves, in
  different pids (the `memfd_fexecve_in_child` mutant offline). The gate also checks
  each base on its own: a base with an argument needs a set in which the other base
  holds and this base's event keeps its surface but breaks that argument, in the
  right group and window (`ip netns add` then a `NETLINK_ROUTE` socket breaks the
  `NETLINK_XFRM` base's `a2`).
- **auditd, the live control** (every rule of the `MANIFEST` of
  `detections/validate_detections.py` needs one; the no-op baseline does not
  count). Bring a small C program in `detections/controls/` and a row in the
  `CONTROLS` table that declares the ONE thing the program breaks:
  - the atomic's own call with one argument wrong, declared as the item of the
    rule (`afxdp_socket.a0`) or, for a correlation, as the item of one base
    (`base:<name>/<item>`). The program makes the other calls that the rule
    reads, and the kernel must accept every call;
  - both halves of a correlation in different pids, declared `group-by`;
  - only for a rule that reads no argument: the rule's own syscall with arguments
    that the kernel rejects, declared `success`. That control tests the success
    gate of the validator and no item of the rule. Say so in the header of the
    program.

  A plain rule with a `not <allowlist>` block that holds only `comm` gets a re-run
  of its atomic under an allowlisted name without a row. The validator grades each
  control on every CI run. The run fails when a control is not held by what it
  declares, when a control makes no audited syscall (vacuous), and when a rule has
  no built control. For a mutant that declares an item or `group-by`, the sidecar
  needs a `near-miss` case with the same `breaks` (for `base:<name>/<item>`:
  `breaks: ["base:<name>"]`): the gate tests run the validator on the events of
  that case in the place of the program. The program must stop
  before harm and leave nothing on the machine. Its header says what the program
  does, which ONE thing it breaks, and what its exit code means (the validator
  reads the audit records, not the exit code). Compile it with
  `python3 detections/validate_detections.py --dry-run`, and run it under
  `strace -f` to see its calls; only the CI job `validate` shows the audit records.

  The validator checks the `CONTROLS` table before it compiles, also in
  `--dry-run`: a row needs five fields, a rule of the `MANIFEST`, a source that
  exists and a non-empty list of declared items. One case is not applicable and
  not a failure: every emulation of the rule is a SKIP on the host (its
  kernel-feature probe), the mutant is not held as declared, and the kernel
  rejected one or more of the mutant's calls that the rule reads. CI has no such
  SKIP today, so in CI each control must be held as declared.
- **Kubernetes audit**: same `verb` + `objectRef.resource`, with the dangerous
  `requestObject` field absent or safe (`hostPID: false`, `privileged: false`). Also a
  system controller identity the filter excludes, and a Request-level grader's input
  with an in-cluster `service` instead of an off-cluster `url`.
- **Cloud audit log**: same `eventSource`/`eventName`, one discriminator flipped: a
  specific principal instead of `*`, a pinned OIDC `sub`, an allowlisted egress IP, a
  failed call (`errorCode`). Also a provenance confounder (e.g. Pod Identity's empty
  `webIdFederationData`).

**What the gate rejects** (each fails `check-sufficiency`):

- A rule with no registered positive in any validator `MANIFEST`. A documented
  telemetry gap gets a `compile_only` waiver with a reason (human-approved) and still needs
  a sidecar positive. A registered rule must also declare the log source its
  validator proves it on (`linux/auditd`, `kubernetes/audit` or `kubernetes/cri`,
  `linux/file_event` for a `file` entry, the cloud provider): the benign corpus scores
  a rule only on its log source.
- A rule with no verified negative that breaks a **discriminating** item or a
  filter. Trivial and distant negatives don't count: no-op runs, unrelated events, a
  pre-emulation baseline, or a record where *no* positive item holds (an `{"x": 1}`
  grades trivial for every rule). Neither does a near-miss that breaks only the
  surface (`syscall`, `verb`, `eventName`), because it would pass just as well for the
  rule with its argument deleted. A near-miss must share the branch it nearly fires.
- A rule that keys on the emulation's naming. The rename test renames every
  emulation identity (`trr9NNN` or `deteng_` or the gate marker, plus the rest of its
  token, so `deteng_afxdp_socket_behavioral` and `trr9026-target` go whole) in every
  positive unit: each passing sidecar positive; for an auditd rule, a copy of each
  with the `exe` and `comm` that the validator's run of each of the rule's atomics
  writes (`/tmp/deteng_val_<random>/deteng_<atomic stem>`), if that copy fires; and
  for a cloud rule, each attack record that fires and carries the marker. Each unit
  is renamed twice, with replacements drawn at random for each run: same-shape (every
  letter and digit becomes another of its class) and neutral (random lowercase
  letters, 3 to 8 longer). The rule must still fire after both, so it may key on
  neither the name nor its shape. A rule that names an emulation literally, has no
  positive unit, or has no unit that carries an identity (the test renamed nothing;
  a rule with a `compile_only` waiver is excused) fails too. A
  cloud rule's validator gate must be a `marker(...)` on a name only the emulation
  uses (`trr90NN-...`), never on a string the rule itself matches. A gate of
  `Unauth` on a rule that keys on Cognito's `...Unauth_Role` naming proved
  nothing. Source IPs, account ids and the part of a token before the name are not
  renamed: do not key a rule on them. Outside the auditd rules the units are your
  sidecar and fixtures as written, so give each positive the emulation's real names
  in the fields the rule reads; a positive whose name sits only in a field the rule
  does not read proves nothing, and the gate does not notice.
- Any failing sidecar case; any file under `detections/sigma/` other than `T<id>/`
  rule files, `.cases.jsonl` sidecars and `.md`; and anything in `detections/` named
  `sigma.*` or a compiled module (`.pyc`, `.so`) directly in `detections/`, which
  would replace pySigma, PyYAML or a standard-library module in every gate.

A human-approved waiver is an entry of `waivers` in the proof sidecar of the rule
(`detections/proof/<ATT&CK-ID>/<stem>.proof.yml`), with its `check`, `reason`,
`digest`, `owner` and `expires` date. Never add an entry yourself, and never choose
an owner or a date; propose the waiver in the PR with the reason. Each entry carries
the digest of the rule content a human approved (its `name`, `id`, `logsource`,
`detection` and `correlation`), so editing any of those in a waived rule fails the
gate until a human re-approves the new digest, which the gate prints (`level`,
`status`, `description` and tags are not covered). A waiver whose date has passed
fails the run. The four values of `check`:

- `compile_only` (R1): CI collects no telemetry for the rule; it still needs a
  sidecar positive.
- `chokepoint` (R2): the record kind itself is the technique, so every positive item
  is a surface field (`base: <name>` for one base of a correlation).
- `presence` (R2): one positive item, no filter. No negative can be one flip away, so
  the positive and the benign-corpus budget are the proof.
- `naming` (R4): the rule keys on a platform naming template that follows
  the emulation's name; the rename keeps the substrings of `keep`.

Correlation atoms (`base:<name>`, `group-by`, `timespan`, `order`, `threshold`) are
verified by construction: the grader repairs the named atom (unifies the pid,
re-stamps into the window) and requires the repaired set to fire the compiled rule.
Every event needs a parseable timestamp and a value for every group-by field, or the
correlation never sees it. A set with such an event is never a near-miss: it grades
distant, or trivial if no base is visible.

It **warns** (never fails) on *thin* checks: a rule whose exercised-atom ratio is
below half its platform's median, or whose negatives exercise only filters (or only
surface items and filters) and no discriminating selection item. Treat that warning
as a request to add near-misses. When its hint starts "No near-miss can break", no
case can break the items it names: add the filtered cases it names, if any, and keep
the warning. If the rule lacks an item that the technique really has (an event type, a
provenance field), record that as a rule defect in `detections/RULE_DEFECTS.md`.

On a pull request, the `sufficiency-ratchet` job compares every rule with the base
branch. It fails on:

- a base rule that is gone from the head (deleted or renamed);
- a sidecar case of the base, of any kind, that is gone or whose kind, `breaks` or
  events changed (each case is compared by a digest of those three);
- a verified negative whose cloud fixture record is gone or changed;
- fewer verified negatives, a lost exercised item, fewer passing positives, a lost
  sidecar or a changed logsource;
- a rule with more benign-corpus hits than in the base branch's `scores.json`, even
  inside its budget.

Adding cases and rewording a case's `why` pass. So an edited or deleted case, a
moved or renamed rule, or a noisier rule goes to a human. The job does not compare
the rule's own detection: a broadened rule that keeps every case is left to its
near-miss cases and the benign comparison.

Never weaken a case, relabel its kind, or edit a rule's condition to make a check
pass. If a negative you believe is correct fires, the rule has a defect: fix the rule
and keep the case, or record it in `detections/RULE_DEFECTS.md` (rule, kind,
severity, evidence, proposed fix) and point the case's `why` at that entry.

## Reading a red run

The validators explain their failures item by item, so you should not have to guess
what broke. Fix the cause the output names:

- **Rule did not fire.** The output prints each block's and each item's match count
  over the events (or over the emulation's own events, for the cluster validators)
  and the nearest event, item by item, with the field values it carried. For
  example, `- afinet_raw_socket [FAILS]` over
  `no   a1  a1='2'  (rule wants: '3' or '803' or ...)` says the stimulus opened
  `SOCK_DGRAM`. "no event carries `requestObject.spec.hostPID`" means the telemetry
  never records that field: an audit-policy level, an audit rule, or a field
  name/casing problem, not a rule-logic problem.
- **No emulation event at all** (cluster validators): the emulation did not run,
  or its marker (name prefix, namespace) differs from the gate.
- **A control passed.** The output prints the events behind the unexpected hit
  (syscall, pid, comm, args) and which items held.
- **A Linux control is not held as declared.** The rule stayed quiet, but for
  another reason than the one in the `CONTROLS` row (or, for a re-run, than the
  allowlist filter): the control is graded `distant`, or on another item, or
  every call was rejected. The output prints what the control is built to break,
  its grade, and its nearest event, item by item. That control does not test
  what it claims, so the run fails. Correct the program or its row. Do not
  change the declared item to the grade only to get green.
- **Kernel probe.** Every Linux case prints its probe result. A miss is a SKIP only
  when the probe says the kernel lacks the feature.
- **Benign fixture hit** (cloud): the benign record index and the items that held
  on it.
- **Machine-readable.** Every validator takes `--json PATH`
  (`{rule, status, detail, explanation}`), so you can parse results rather than
  scrape logs.

## The benign corpus (scored false positives)

The hard gate proves the rule keys on the technique. The benign corpus
(`detections/benign/`, see its README) measures how often the rule fires on ordinary
operational activity: hits, rate per 10k events, and the distinct
processes/principals behind them. `detection-quality / benign-corpus` runs
`score_benign.py --check --enforce`:

- `--check` fails if `detections/benign/scores.json` is stale. After an intended
  change, run `python3 detections/score_benign.py --update` and commit the snapshot.
  The false-positive change is then visible in review.
- `--enforce` fails for an `enforce`-mode rule over its budget (the `budget` of its
  proof sidecar, `detections/proof/<technique>/<stem>.proof.yml`); shadow-mode
  overruns are warnings. With either flag, a rule that no slice reads fails unless
  its sidecar holds an `unscored` budget, and so does a stale `unscored` budget. Every
  run fails on a budget for a rule that does not exist, on a budget without an
  `owner` or with an `expires` date that is missing or has passed, on an `unscored`
  budget without a reason, and
  on a per-rule entry whose `why` does not start `documented noise:` or `rule defect,
  tracked in detections/RULE_DEFECTS.md <ID>:` (an ID the tracker lists). Every
  per-rule entry is `enforce` today. A budget is the most hits over eleven seeds, so
  it leaves headroom above the committed seed's hits: a rule that gets noisier fails
  `benign-corpus` only once it passes `max_hits`. On a pull request,
  `sufficiency-ratchet` fails any rise over the base branch's `scores.json`, even
  inside that headroom (`score_benign.py --baseline-scores`). Fewer hits pass.

When a new rule fires on the corpus, read the explained example hit first. A precise
rule firing on benign activity is a rule defect. A deliberately generic hunting rule
may need a budget: **propose** one (`enforce`) with a `why`, and say so in the PR. Base `max_hits` on
`score_benign.py --reseeds 10` (the most hits over ten reseeds of every synthetic
slice), not on one seed's count. A rule whose log source no slice reads is proposed
under `unscored` with a `why`. A precise rule that fires on benign activity goes in
`detections/RULE_DEFECTS.md`. Budget and corpus changes are not
content, so they need a human's approval before merge. Never
edit the corpus to silence a rule. You may propose new slices for realistic activity,
but a human decides what counts as benign enough.

## The pySigma backend and its gotchas

`detections/sigma_eval.py` compiles each rule with pySigma's SQLite backend and runs it
over events loaded into an in-memory table — so a rule passes only if its real Sigma
semantics match. Reproduce any behavior question with it directly:

```python
import sys, json; sys.path.insert(0, "detections"); import sigma_eval
q = sigma_eval.compile_rule("detections/sigma/<T...>/<rule>.yml")
ev = sigma_eval.flatten(json.loads(open("detections/cloud/fixtures/<trr>/attack.json").read())[0])
print(bool(sigma_eval.evaluate(q, [ev])))
```

- **`flatten()`**: nested dicts → dotted keys (`userIdentity.sessionContext.x`); lists →
  `json.dumps` text (so list contents are matchable with `|contains`); scalars kept
  (bools/ints preserved). An empty `{}` yields no key at all — so a rule keying on a field
  inside it simply does not match (this is how IRSA's non-empty `federatedProvider`
  excludes Pod Identity's empty `webIdFederationData`).
  That text is one of the texts that a store can give. Do not match a fixed white
  space at a `,` or a `:`, and do not rely on the key order of an object: write
  `\"action\"\s*:\s*\"ADD\"` (white space optional on each side of the colon), and one
  value for each order of the parts. For one element of a list, write two `|re`
  values: one with the JSON quotes of the element, for the list as text
  (`\"system:masters\"`), and one anchored with `^` and `$`, for a field with one
  value for each element (`^system:masters$`). Or write one value without JSON
  punctuation, when no other valid element can hold it as a part. Do not rely on the
  letter-case fold of `|contains` for a value whose letter case the sender chooses:
  write character classes in a `|re` value (`[hH][tT][tT][pP]`, `[aA][lL][lL]`).
  `check_variants.py` runs each case with the text without blanks, with sorted keys,
  with one value for each element, with a `LIKE` that does not fold letter case, and
  with RE2. `detections/SEMANTICS.md` says what the oracle decides and what other
  stores do (section 4 for lists).
- **`|cidr`** compiles to a textual `LIKE '<prefix>%'`. IPv4 CIDRs on octet boundaries are
  exact; IPv6 only matches the canonical compressed lowercase form on a nibble boundary —
  document that in any IPv6 allowlist.
- **`|re`** works (a `REGEXP` function is registered, with Python `re`). The oracle
  accepts look-around; `check_sigma_regex.py` does not: keep each value in the portable
  subset (`detections/SEMANTICS.md`, section 7).
- **`not` is two-valued here and three-valued on SQL backends.** The SQLite backend
  writes each negation as `NOT COALESCE(<test>, 0)`, so `not filter` keeps a record
  that lacks the filter's field (Sigma's meaning). ES|QL and other SQL backends read a
  test on a missing field as NULL and `NOT NULL` as NULL, so `and not filter` drops
  that record, and no validator sees it. Write every negation null-safe:
  - **guard**: a filter whose every map reads a field that a record can lack: OR it
    with a block of `field: null` items on that field,
    `(sel_no_dry_run_body or not filter_dry_run_delete_body)`. One guard can cover
    `not (filter_a or filter_b)` or `not 1 of filter_*` when every map of each filter
    reads its field (`T1552.007/k8s_secret_token_request.yml`). Name the field exactly
    as the filter does, in case too: a guard on another field is true on every record
    without it, so the filter never applies on a real backend. A guard covers only its
    own fields: any other field that the filter reads (`verb`) must be one the log
    source writes on every record the rule matches. Use one guard per field. A guard on
    several fields holds only where all are absent, so the check accepts it only when
    each map of the filter is one `field: '*'` item on one of them (the Lambda scope
    filter of `T1537/aws_resource_policy_made_public.yml`); for other filters, split the
    filter into one block per field and guard each one (De Morgan's laws).
  - **copy**: a filter whose maps read different fields: keep the filter, repeat each
    map as a block of its own, and read each copy only where every field it tests is
    present, with one guard per field:
    `not (filter_x and ((filter_x_a and not sel_no_a) or (filter_x_b and not sel_no_b)))`
    (`T1537/aws_eventbridge_bus_made_public.yml`); a map on two fields takes
    `(filter_x_a and not sel_no_a and not sel_no_kind)`. Each copy repeats its map
    exactly (YAML aliases help). Not `|exists: true`: the EQL backend cannot convert it.
  - a `not` over blocks on different fields: apply De Morgan's laws until each `not`
    takes blocks that one guard covers, then guard each one (the
    `T1098.001/aws_github_oidc_role_trust_*` rules).
  - no `|neq` on a field that a record can lack: it is a `not` inside the item, which
    a guard cannot reach. Write it as a filter block with a guard.
  - for a real record shape that lacks the field (a delete with no body, a call with no
    `errorCode`, the 401 record of a request that fails authentication, which has no
    `user.username`), add a positive case of that shape.

  Guards and copies are no items of the rule: the graders (`rule_cases.py`,
  `check_sufficiency.py`) grade the rule without them, so never name one in `breaks`
  (the case fails); name the filter's item. `python3 detections/check_null_safety.py`
  (CI: `null-safety`, fatal for every rule) runs each rule in both logics on every case
  and cloud fixture and names the negation whose operand is NULL. It also fails a guard
  on a near spelling of the filter's field (letter case or a typo), a guard on a field
  that only some maps of its filter read, a guard on several fields that the filter
  can leave NULL, a copy that does not repeat its filter's maps or that tests a field
  no guard of its term covers, and a rule field that the records carry only in another
  letter case (SQLite matches column names without regard to case; Lucene, Splunk and
  ES|QL do not). A `field: null` block that is a real selection, not a guard, needs no
  rewrite unless the check reads it as a broken guard; then write
  `sel and (sel_no_x or not filter)` as `sel and not (filter and not sel_no_x)`. For
  terms it reads as a broken copy, write each `sel_x and not sel_no_x` as
  `not (sel_no_x or not sel_x)`.
  `--absent` lists filter fields that no case drops. In Python,
  `sigma_eval.compile_rule(path, three_valued=True)` on
  `sigma_eval.EventTable(events, three_valued=True)` gives the three-valued hits.

**The Sigma-wildcard trap (has bitten this repo twice).** In a plain value or `|contains`,
`*` is a Sigma WILDCARD. `|contains: '"AWS":"*"'` compiles to `LIKE '%"AWS":"%"%'` and
matches ANY named principal — a false positive. To match a LITERAL asterisk (a public
principal), use `|re` with an escaped star, and cover the array form:
`|re: '"(?:Principal|AWS)"\s*:\s*\[?\s*"\*"'`. Pair a public-principal match with an
`Effect":"Allow"` guard so a deny-only policy doesn't fire.

**Presence vs. value.** `field: '*'` is a PRESENCE test and matches an empty string too;
for non-empty use `|re: '.+'`. A field the provider serializes as a string when you expect
an int is a silent dead rule against real logs — e.g. Azure `resultType` is `"0"` (string)
in the diagnostic stream; match `|re: '^0$'` to catch int or string. CloudTrail normalizes
`requestParameters`/`responseElements` to **lowerCamelCase** even though the API model is
PascalCase — match `subjectFromWebIdentityToken`, not `SubjectFromWebIdentityToken`.

## Reusable rule patterns

- **Off-egress "used from a source we don't own"** (TRR9011, TRR9022): match the trusted
  provenance marker, then `not filter_<owned>_source` where the filter is a
  `sourceIPAddress|cidr` allowlist (RFC1918 + CGNAT + the account's NAT/EIP + IPv6 egress,
  as documented placeholders the operator baselines).
- **AWS service-source guard (REQUIRED on any off-egress allowlist rule).** An AWS service
  acting on behalf of a session logs `sourceIPAddress` as a service DNS name
  (`athena.amazonaws.com`) or the literal `AWS Internal`, which is neither RFC1918 nor an
  egress CIDR and would bypass the allowlist. Add, and AND into the condition:
  ```yaml
  filter_service_source:
    sourceIPAddress|endswith: '.amazonaws.com'
  filter_internal_source:
    sourceIPAddress: 'AWS Internal'
  ```
  It can never suppress a true positive — a real attacker always presents a client IP.
- **`(sel_no_error_code or not filter_failed)`** (`filter_failed: errorCode: '*'`,
  `sel_no_error_code: errorCode: null`) to drop failed attempts where a successful
  action is the signal. CloudTrail writes `errorCode` only when a call returns an
  error, so a bare `not filter_failed` drops every successful call on a three-valued
  backend.
- **Provenance is not a detection.** Fields true of ~100% of benign activity (an
  `AssumedRole` type, a provider ARN) scope the rule; the discriminator is what fires it.
  Say which is which in the description.

## Fixtures and the validator MANIFEST

- Fixtures are schema-faithful recorded logs under `detections/cloud/fixtures/<trr>/`.
  Safe markers only: RFC 5737 TEST-NET IPs (`198.51.100.x` off-net, `203.0.113.0/24` as
  the allowlisted egress placeholder), RFC 2606 `example.com`, the AWS doc account
  `123456789012`, and `trr90NN-` resource names. The marker substring must appear in a
  field the rule's firing record carries.
- Register each rule with an entry of `evidence` in its proof sidecar,
  `detections/proof/<ATT&CK-ID>/<stem>.proof.yml` (the `MANIFEST` of
  `detections/validate_cloud_detections.py` is the list of these entries):

  ```yaml
  evidence:
  # why the fixtures and the marker are what they are
  - trr: TRR90NN
    provider: AWS            # AWS, Azure or GCP
    note: one line for the rows of the validator
    attack: ../../cloud/fixtures/trr90NN/attack.json
    benign: ../../cloud/fixtures/trr90NN/benign.json
    marker:
      value: trr90NN-
      fields:
      - userIdentity.arn
  ```

  A proof sidecar is not content for the merge policy, so the pull request waits for a
  human. The `marker` gate checks that at least one named flattened field of a firing attack
  record contains the substring. Add the entry in the change that adds the two fixtures:
  the validator has no pending state for a fixture, and a rule whose attack or benign
  fixture is missing fails the run.
- The Kubernetes API-server validator (`detections/validate_apiserver_detections.py`)
  registers `(folder, rulefile, source, label, note, gate)`, where `source` is `audit`,
  `cri` or `file` (a node file event, `linux/file_event`; its gate is built with
  `file_read(image, endswith, window)`). Its `gate` is either one callable (any marked
  record passes, as in the cloud validator) or a **list of `(procedure, gate)` pairs**:
  then the entry passes only when every procedure has a matching record of its own, so
  a procedure that fails silently — or whose write the API server refused — fails the
  entry (`--expect-miss` inverts this: any one procedure matching fails the negative
  control; the negative control also fails when a pre-emulation log is not given, does
  not exist or holds no record). Build each gate with
  `rec(verb, resource, sub, name|prefix, ns, user, also, code, window)`, or bind a precise
  helper gate (a body sentinel, a JSON-patch operation list) with `win(gate, window, code)`.
  Both require an accepted response (2xx, or 101 for a streaming upgrade) by default. A
  procedure that is meant to be refused states its expected `code`: TRR9009's denied
  impersonation probes require `403`, and TRR9026 C's kubelet-refused `nodes/proxy` GET
  takes any code (`code=None`, with a comment) until a live record pins it. The gate's
  `window=(trr, procedure)` keys the emulation ledger: run the validator with
  `--ledger $DETENG_LEDGER`, and each atomic must append one JSON line per procedure
  (`{"trr","procedure","start","end","exit","expect"}`, UTC microseconds) so a record is
  attributed to the procedure whose window brackets its `requestReceivedTimestamp` (an
  audit event) or its `Timestamp` (a node file event).
  Module-level `PROCEDURES` ({`(trr_id, LETTER)` → sorted rule paths}) is derived from
  these labels; it is the interface for the procedure coverage report. A documented gap is
  asserted with an `ABSENCE` entry (a rule that must match nothing from the gate's callers
  in a procedure's window; it fails when that procedure did not run or failed).
  A rule's dry-run filter is proven with a `MISS_MANIFEST` entry `(folder, rule, label,
  gate)`: each shape gate is built with `dry()` (`rec(..., dry_run=True)`) and bound to
  the `dryrun` control's ledger window; a shape needs at least one record, the rule must
  match none of them, and it must match at least one of them once the dry-run marker is
  removed. The name prefixes `trr9008-dryrun-`, `trr9010-dryrun-` and `trr9025-dryrun-`
  (`DRY_RUN_PREFIXES`) are reserved for dry-run controls: no positive gate selects a
  record whose object name or namespace begins with one, so never give a procedure's
  object such a name.
  Emulations are **fail-loud**: a `must`/`run_proc` helper block times each procedure,
  writes its ledger row, and makes `all` exit 1 naming any failed procedure. A skip
  returns 0 only for a lab condition that makes the action unsafe or impossible by design
  (for example a real cluster's own object); a read or write that errors is a failure.

## TRR README + DDMs (trr_lint)

`.github/scripts/trr_lint.py` (offline) enforces the tired-labs report shape. A README at
`research/trr<NNNN>/<platform>/README.md` must have, in order: `## Metadata` (table rows
ID, External IDs, Tactics, Platforms, Contributors; ID matches the folder),
`## Technique Overview`, `## Technical Background`, `## Procedures`,
`## Available Emulation Tests`, `## References`. (`Scope Statement`, `Detection Strategy`,
`Detections` are allowed extras.) Each procedure needs a `### ...` heading carrying a
`TRR<NNNN>.<PLATFORM>.<LETTER>` ID and a `#### Detection Data Model` subsection embedding a
`ddms/*.png`. `research/index.json` must have a matching entry (id + procedure keys).

**DDMs** are Arrows-app JSON (`ddms/<trr>_<plat>_<letter>.json`: `style`, `nodes` with
`position`/`caption`/`labels`/`properties`/`style`, `relationships`). Render with
`python3 research/tools/render_ddm.py <json...>` — it draws the PNG and stamps the JSON's
sha256 into it; `--check` verifies freshness without a browser (trr_lint runs `--check`).
Convention: green border = unlogged theft, blue border + yellow fill = the CloudTrail
chokepoint, black = outcome, grey = out-of-scope/gap.

## Atomics

The repo's `atomics/<T...>/` copy is det-eng staging shape: dry-by-default with a
`TRR90NN_LIVE=1` guard for the real (operator-account) run and a `--show-fixture` that
prints the committed fixture. ART format (`attack_technique`, `display_name`,
`atomic_tests[]` with `supported_platforms` `iaas:aws`/`iaas:azure`/`iaas:gcp`/`containers`,
`executor`). Keep GUIDs unique; `bash -n` clean. (The upstream-shaped copy differs — see
`references/upstream.md`.)

## CI wiring

These workflows run on every PR. The `main` ruleset requires only the validator,
`sigma-lint`, `markdown-links` and `trr-lint` checks, and GitHub's native auto-merge
waits only for those. The `automerge` workflow turns auto-merge on when its rails
hold and off when it sees a failed check on the head, but it sees a failed
`detection-quality` check only if that check has failed when an evaluation runs,
before the required checks finish; if they finish first, GitHub merges. So drive
every check green, not only the required ones, and never rely on the bot to stop a
PR whose `sufficiency-ratchet` or `benign-corpus` is red. GitHub also enables
auto-merge only while a required check has yet to pass: the `automerge` label (a
human's opt-in) must be on the PR before its required checks finish, and an
approval that lands after they have passed leaves the merge to a human (see
`detections/benign/README.md`, "Branch protection: what binds a manual merge"):

- `validate-detections.yml`: auditd loop + `sigma check` + `markdown-links`, runs on
  every PR. `markdown-links` also runs `k8s_platforms_md.py --anchors`.
- `validate-cloud-detections.yml`: the fixture loop, **path-filtered**. Add
  `detections/sigma/<T...>/**` and `atomics/<T...>/**` to the `push` `paths:` list,
  and add the directory prefixes `'detections/sigma/<T...>/'` and `'atomics/<T...>/'`
  (trailing slash, no `**`) to the `changes`-job pattern list. That job treats an
  entry ending in `/` as a prefix and any other entry as an exact path, so a glob
  there never matches, and the validator is skipped (which counts as success). The
  kind validators have the same two lists; `validate-apiserver-detections.yml` also
  has step `r` of the `changes` job (`validate-apiserver-recommended`), which needs
  the same two prefixes.
- The kind validators.
- `lint-trr.yml`.
- `detection-quality.yml`, on every PR:
  - `rule-cases` runs every sidecar.
  - `null-safety` runs every rule in two- and three-valued logic
    (`check_null_safety.py`).
  - `representation-variants` runs every rule on every case and cloud fixture under
    each variant (`check_variants.py --require-re2`): a list as JSON text without
    blanks, with sorted keys, as one value for each element; case-sensitive `LIKE`;
    RE2. A difference fails unless it is an entry of
    `expected_differences` in the proof sidecar of the rule (`detections/proof/`),
    with its `owner`. An entry is a human approval: propose it in
    the PR (`--propose` prints it in the form of the sidecar). Correct the rule first. The job also fails when
    the probe table of `detections/SEMANTICS.md` is not current (`--check-doc`; run
    `--write-doc` after a change to the golden probes).
  - `check-sufficiency` is the gate above.
  - `platform-coverage` (not required) replays every Kubernetes audit rule's cases as
    each lab and provider audit policy records them (`k8s_policy_coverage.py
    --self-test` and `--check`), and checks `detections/k8s/PLATFORMS.md`
    (`k8s_platforms_md.py --self-test`, then `--check`). After a change to a
    Kubernetes rule's detection, title or level, a sidecar, a lab policy, a kind config
    or a validator MANIFEST, run `--update` and commit
    `detections/k8s/policy_coverage.json`; then run
    `python3 detections/k8s_platforms_md.py --write` and commit
    `detections/k8s/PLATFORMS.md`.
  - `provider-mappings` (not required) proves the AKS and GKE pipelines on every
    Kubernetes case (`check_provider_mappings.py --check --require-re2` and both
    self-tests). After a Kubernetes rule or case change, run `--propose`, review each
    difference, then `--write`; a new difference needs an `EXPECTED_LOSS` or
    `NOT_PORTABLE` entry, which is a human approval.
  - `sufficiency-ratchet` (pull requests only) compares every rule with the base
    branch: its sufficiency report (cases, negatives, positives, logsource) and its
    benign-corpus hits. It also compares the expected differences of the proof sidecars with the
    base branch (`check_variants.py --baseline-expected`): a new or changed entry fails.
  - `benign-corpus` checks the FP snapshot and budgets, and smoke-tests the live
    capture split (`score_benign.py --extra-split-at`) on a constructed capture.
  - `benign-linux-live` is a shadow capture of a real runner workload.

Every validator also runs weekly on a schedule, so a rule re-proves itself after
unrelated changes (pySigma, runner image, kernel).

Run locally before pushing:
```bash
python3 detections/rule_cases.py detections/sigma/<T...>/<rule>.yml   # sidecar cases hold
python3 detections/check_null_safety.py detections/sigma/<T...>/<rule>.yml  # null-safe `not`
python3 detections/check_variants.py detections/sigma/<T...>/<rule>.yml     # same hits under each representation variant
python3 detections/check_sufficiency.py --rule detections/sigma/<T...>/<rule>.yml
python3 detections/k8s_policy_coverage.py --check          # Kubernetes: --update, then commit the JSON
python3 detections/check_provider_mappings.py --check      # Kubernetes: --propose, review, --write
python3 detections/k8s_platforms_md.py --write             # Kubernetes: after the two above, then commit detections/k8s/PLATFORMS.md
python3 detections/validate_cloud_detections.py            # attack fires + benign clean
python3 detections/score_benign.py --check --enforce       # FP snapshot current, budgets held
sigma check -x attacktag -x d3_fendtag -x cartag -x detection_tag detections/sigma/<T...>/
python3 .github/scripts/trr_lint.py
python3 .github/scripts/check_md_links.py
python3 detections/k8s_platforms_md.py --anchors          # anchors of links into detections/k8s/PLATFORMS.md
```
The `sigma check` exclusions matter: the egress proxy blocks the ATT&CK/D3FEND/CAR tag
downloads those validators need, so exclude them locally; they re-run server-side.

## Adversarial review

Before a PR is "done", run a skeptic pass — per rule, per fixture, per README — and
**reproduce every finding against `sigma_eval.py`** (a crafted variant event that should or
shouldn't fire). Fan out one dimension per subagent. This has repeatedly found real
defects in rules that already passed CI: a dead int-vs-string match, a Sigma-wildcard
false positive, a service-source bypass, an over-claimed novelty line. Fix the root cause,
re-validate, then push.

## Environment

A fresh container may lack pySigma. Install with:
```bash
pip install --quiet --ignore-installed PyYAML==6.0.3 pySigma==1.5.1 pySigma-backend-sqlite==2.0.0
pip install --quiet --ignore-installed sigma-cli    # for `sigma check`
```
Chromium for `render_ddm.py` is preinstalled (`PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`);
do not run `playwright install`.
