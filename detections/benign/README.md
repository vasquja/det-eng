# Benign corpus: the false-positive layer

The validators are the **hard gate**. A rule must fire on its own emulation and stay
silent on its broken variants: no-op runs, mutants, allowlisted names, near-miss
cases and hard benign fixtures. That gate is binary and strict, and it answers one
question: *does the rule key on the technique?*

It does not answer the question production asks: *how often does the rule fire on
ordinary operational activity?* A rule can catch its atomic, reject every mutant,
and still alert on every CI runner in the fleet. This corpus is the second, softer
layer that measures that.

| Layer | Question | Shape | Fails CI |
|-------|----------|-------|----------|
| Hard gate (validators, `rule_cases.py`, `check_sufficiency.py`) | Does the rule catch the technique and reject its near-misses? | binary, per rule | always |
| Benign corpus (`score_benign.py`) | How much does it fire on normal activity? | scored: hits, rate, actors | when `scores.json` is stale, a rule is unscored without an exemption, or an `enforce`-mode rule is over budget; on a pull request, also when a rule has more hits than in the base branch's `scores.json` |

## What is in it

Each slice is one JSON spec under [`slices/<family>/`](slices/). Its `logsource`
must match a rule's `logsource`, and the rule is then scored against every event in
the slice. The full spec format is documented in
[`../benign_corpus.py`](../benign_corpus.py). A spec, or a line of the JSONL of a
`recorded` slice, with an object that holds one key two times is an `ERROR` line
that names the file (and the line), and `score_benign.py` scores no rule: `json`
keeps only the last value, so the slice would not hold the events that its files
show.

Slices come in two fidelities:

- **`recorded`**: real telemetry, captured and sanitized, stored as JSONL next to
  the spec. This is the highest fidelity: real processes, real field values, real
  noise.
- **`synthetic`**: generated deterministically from weighted event templates that
  model documented real activity (admin, developer, CI/CD, service and controller
  traffic). Synthetic slices deliberately include **near-miss operational
  activity**: legitimate traffic that shares surface characteristics with the
  chokepoints the rules key on. Examples are a profiler calling `perf_event_open`,
  `tcpdump` opening an `AF_PACKET` socket, a GitOps controller writing RBAC, and
  Terraform sharing an AMI with a named DR account.

Every committed slice is synthetic today; the live captures below are the path to
the first recorded slice. Template weights deliberately over-sample the activity
next to each rule's chokepoint, so a rule's hits and rate on a slice are corpus
figures (presence indicators), not a production rate.

The same specs always expand to the same events, so the corpus is versioned data.
A slice's `version` changes when its content changes, and the snapshot records a
digest of every slice.

Two live captures are also scored in CI, in shadow mode only. Neither is committed:

- **kind bootstrap + operator workload.** In `validate-apiserver-detections`, the
  API server audit log captured before the emulation runs. It includes a fresh
  cluster's own traffic plus [`k8s/workload.sh`](k8s/workload.sh). Just before the
  workload starts, the job records `BENIGN_START` (UTC with microseconds, the format
  of the audit log's `requestReceivedTimestamp`). The kind node and the runner use
  one kernel clock, so the two times compare directly.
  `score_benign.py --extra-split-at "$BENIGN_START"` then scores two windows apart:
  - `kind-live-bootstrap`: the requests received before `BENIGN_START`. This is the
    cluster's own install traffic, for example the API server's
    `rbac/bootstrap-roles` hook (`system:apiserver`), kubeadm and the kind add-ons
    (`kubernetes-admin`, `kubernetes-super-admin`), and the first static and
    DaemonSet pods. It occurs once per cluster, so its rows are reported only.
    Each row shows the rule's corpus budget for reference only; no row is flagged
    or annotated.
  - `kind-live-workload`: the requests received at or after `BENIGN_START`, and any
    event with no usable `requestReceivedTimestamp` (missing, null, or not an
    RFC 3339 time with a zone), so such an event cannot be hidden in the bootstrap
    part. This is the operator workload plus the cluster's background traffic. Each
    row shows the rule's corpus budget (its `max_hits` for the whole committed
    corpus). A rule over it is flagged `OVER corpus budget` and annotated as a
    warning. Nothing is enforced. The window holds some hundreds of events and the
    corpus some thousands, so a row inside its budget is a coarse check, not a rate.

  A wrong split point can still move every hit into the bootstrap part, for
  example when `BENIGN_START` is later than the whole capture. So when either
  window holds no timed event, the run prints a `WARNING` that gives the cause and
  the times of the first and last event, annotates it, and writes it in the
  summary section of that window: the split then proves nothing. When
  `BENIGN_START` is empty or is not a UTC time in that format, the step warns and
  scores the capture unsplit, and every hit is annotated as before the split
  existed. This job runs only when its
  own paths change (they include `score_benign.py` and `benign_corpus.py`, but not
  the proof sidecars, which hold the budgets), weekly, or by hand. So the `benign-corpus` check in
  `detection-quality` runs
  [`smoke_live_split.py`](../../.github/scripts/smoke_live_split.py) on every
  change. It scores a constructed capture in which one rule is over its corpus
  budget in both windows, and fails unless only the workload row is flagged and
  annotated (in the text, the JSON and the markdown).

  The bootstrap window does not belong in the benign corpus: install-once traffic
  would be most of a rule's hits and rate. A sanitized workload window can become a
  recorded `kubernetes/audit` slice (there is none today). That is a corpus change
  for a human to decide, because the existing budgets then apply to it.
- **Ubuntu runner workload.** The `benign-linux-live` job in `detection-quality`
  records [`linux/workload.sh`](linux/workload.sh) under the det-eng audit rules
  with [`linux/capture.py`](linux/capture.py) and uploads the capture as an
  artifact.

A human can sanitize a live capture and promote it into a `recorded` slice.

`score_benign.py --extra-slice` reads a live capture with its own loader, not with
the reader of the Kubernetes validators (see
[`../README.md`](../README.md#a-record-of-each-log)). It reads JSON lines or a file
that is one JSON array, and logsources whose records have no definition there
(`linux/auditd`), so it does not judge if an object is a record of its log. A line
ends at a line break of the file (a line feed, or a carriage return alone), as the
reader of the Kubernetes validators reads it: U+2028, U+2029 and U+0085 in a JSON
string are characters of the line. A capture can cut only its last line, at its end:
the text after the last line break is skipped when it is cut JSON (the start of one
JSON object without its end, after the white space at the start of the line; also
when the cut splits a character of UTF-8 at its end: the gate drops only the bytes of
that character, and then reads the capture as it reads a cut on another byte), as the
reader of the Kubernetes validators skips it. Each of these ends the run with exit 1 and one `ERROR` line that
names the capture (and the first such line, or element), and no rule is scored on
the capture:

- a capture that is a directory, or that the run cannot read;
- another line that json refuses (NUL bytes or U+200B in an event, an event with
  more text after it on its line, a cut line before other lines or with a line end). When no line before it is JSON, the capture is one document,
  and the line names the place of the error of the document;
- a line with bytes that are not UTF-8 (the line names the first such byte and its
  character in the line);
- the byte order mark of UTF-8 (`EF BB BF`) at the start of a line;
- a line, or an element of the array, that is JSON and not an object (`[]`);
- a line, or an element of the array, with an object that holds one key two times
  (`json` keeps only the last value, so the gate would score another event than the
  capture shows);
- JSON that the gate cannot read: nesting too deep for `json` or for `flatten()`, or a
  number with more digits than Python reads, in a line or in a file that is one JSON
  document;
- an event that one event table cannot hold: two keys of the event that give one
  field (`{"a": {"b": 1}, "a.b": 2}`: `flatten()` keeps only one value), two keys of
  the event that differ only in the letter case of their ASCII letters (`verb`, `Verb`), a key that SQLite reads
  as `rowid` or `_rowid`, a key with a NUL or a lone surrogate, or a value that SQLite
  does not hold as it is (an integer outside 64 bits, `NaN` or `Infinity`, a text with
  a lone surrogate; see "Field names" in
  [`../SEMANTICS.md`](../SEMANTICS.md#2-the-record)). Two events whose keys differ
  only in letter case are no problem: their keys share one column.

```text
ERROR: the live capture /tmp/pre-emulation-audit.log, line 429: JSON that is not an object (a list). No rule is scored on the live capture.
```

The shadow step of the API server lab fails no job; the negative control of that job
reads the same log and names such a line too.

## What is measured

For every rule, [`../score_benign.py`](../score_benign.py) reports:

- **hits**: alerts raised on benign activity (one per matching event, or one per
  correlation alert);
- **rate per 10k**: hits per 10,000 events of the rule's logsource, so slices of
  different sizes compare;
- **actors**: who is behind the hits: the distinct processes (auditd `exe`, else
  `comm`; node file events the process `Image`) or principals (Kubernetes audit
  `user.username`; CloudTrail the session
  issuer's role ARN, else `userIdentity.arn`, so one role counts once across its
  sessions; the Azure and GCP caller or principal fields). For the Kubernetes CRI
  log it is the pod's namespace, not a principal. One noisy actor is an allowlist
  candidate; fifty distinct actors means the rule is too broad;
- **slices**: which slices the hits came from;
- an **explained example hit** per rule: which items of the rule held on the
  benign event, so the cause is visible without reproducing it.

A plain "zero hits" bar gets brittle once the corpus grows. Counts, rates and
actors show *how* a rule is noisy, and the committed snapshot tracks that over time.

## Budgets, shadow mode and enforcement

The `budget` of the proof sidecar of a rule
([`../proof/<technique>/<stem>.proof.yml`](../proof/), the format of
[detproof](../README.md)) sets how many benign hits are acceptable (`max_hits`) and
what happens when the rule goes over:

- **`enforce`**: the overrun fails the `benign-corpus` check.
- **`shadow`**: the overrun is a CI warning (an annotation on the run), never a
  failure. It is for a rule a human accepts while its corpus is not yet trusted. No
  entry uses it today.

A rule with no budget gets the default (`DEFAULT` of `score_benign.py`), which is **enforce at 0 hits**: a new rule must
stay silent on the corpus, or a human approves a budget for it. Every per-rule entry
must carry a `why` that starts `documented noise:` (a deliberately generic or hunting
rule, or a falsepositives class the rule names) or `rule defect, tracked in
detections/RULE_DEFECTS.md <ID>:`, naming an entry of
[`../RULE_DEFECTS.md`](../RULE_DEFECTS.md). `score_benign.py` fails on any other
`why`, on a cited ID that the tracker's summary table does not list, on a mode other
than `enforce` or `shadow`, on an `unscored` budget without a reason, and on a
budget in a sidecar that names no rule.

A budget is a decision of a person, so it also names its `owner` and its `expires`
date, the last day on which it holds. `score_benign.py` fails on a budget without an
owner or a date, and on a budget whose date has passed: a person renews it (a new
`expires`), or the rule gets quiet. The owner of this repository holds each budget
for 12 months; one pull request renews them before the dates pass.

Today every per-rule entry is `enforce`. Its `max_hits` is the most hits the rule
raised over the committed seed and ten reseeds of every synthetic slice
(`score_benign.py --reseeds 10` prints that figure), not one seed's exact count, so a
routine version bump of a slice does not trip it. That leaves headroom: most budgets
sit above the rule's hits at the committed seed. Two checks cover a rule that gets
noisier on the committed corpus:

- a rise past `max_hits` fails `benign-corpus` (`--check --enforce`) on every run,
  until a human raises the budget or the rule is fixed;
- on a pull request, any rise over the base branch's committed `scores.json`, even
  inside the headroom, fails `sufficiency-ratchet` (see
  [Tracking it over time](#tracking-it-over-time)), so that a human decides. That
  check is not required, so it stops `automerge` only if it has failed when an
  evaluation runs, before the required checks finish; if they finish first, GitHub
  merges (see
  [Branch protection](#branch-protection-what-binds-a-manual-merge)).

Fewer hits pass both, so a rule fix that makes the rule quieter passes; lower the
budget in the same pull request.

A rule that no slice reads is not scored. A slice reads a rule when it has the
rule's product and service; category counts only when neither names a service.
`--check`/`--enforce` fail for an unscored rule unless the `budget` of its proof
sidecar is `unscored: <the reason>` (with an owner and a date), and a stale entry
fails too. That stops a rule from
leaving scoring by moving to a log source no slice reads. A rule that moves to a log
source another slice reads stays scored, but its hits can drop to zero, while the
compiled query, which ignores the log source, still passes the validators. `check_sufficiency.py`
(R1) fails such a move for every rule a validator registers, because the rule's log
source must name the log its validator proves it on. R1 cannot see two moves: a cloud
validator entry names only the provider, so a cloud rule could move between the
services of one provider (Azure `activitylogs`, `auditlogs`, `signinlogs`); and a
rule with a `compile_only` waiver has no validator log to compare. The `sufficiency-ratchet` check
covers both on a pull request: it fails when a rule that exists on the base branch
changes its logsource (or a correlation base's), so the move goes to a human.

The node file-event slice (`linux` / `file_event`, no service) is read by category, so
it scores only the two node file-event rules (`linux_static_pod_manifest_write`,
`linux_k8s_sa_token_read`), and the auditd slice reads neither of them. It models an
open-capable sensor (Falco, Tetragon, or auditd `open`/`openat`), which also reports
reads. Both rules fire on routine reads there; the rule defects are tracked as
[`L15` and `L16`](../RULE_DEFECTS.md#linux-auditd-and-node-file-events).

A slice can hold real multi-event behaviour as a **sequence** template, sharing one
draw of the variables with per-step delays: runc's memfd re-exec, or a namespace
deletion and its controller's cleanup. Events drawn independently almost never line
up inside a correlation window. SQLite folds the ASCII letters of a column name, so
keys that differ only in letter case (`requestId` and `RequestID`) are one column of
the table of a slice: two events of a slice can hold them, and a rule reads both. One
event cannot hold both: `score_benign.py` tests each event of each slice before it
scores (also of a slice that no rule reads), names the slice, the event and the two
keys, and scores no rule.

The three synthetic `kubernetes/audit` slices (`k8s-audit-control-plane`,
`k8s-audit-gitops-ci`, `k8s-audit-human-operators`) say that their levels follow
[`../k8s/audit-policy-apiserver.yaml`](../k8s/audit-policy-apiserver.yaml), but they
predate its Request-level rule for pod, Event, namespace and workload deletes: their
45 deletes and deletecollections of those resources are at Metadata, with no
DeleteOptions body. Moved to Request with a DeleteOptions body (propagationPolicy, no
dryRun), they change no rule's hit count. The slice version that gives each actor its
real body (the kubelet, the garbage collector, kubectl, the namespace controller) is a
corpus change that a human approves.

## Tracking it over time

[`scores.json`](scores.json) is the committed snapshot of every rule's score
(hits, rate, distinct actors, per-slice hits) and of the corpus digest. The
`benign-corpus` check runs `score_benign.py --check --enforce`; `--check` fails when
a rule's score or the corpus digest differs from the snapshot. So any change that
moves a rule's false-positive count (a rule edit, a new rule, a corpus change) must
commit the new snapshot. The change then appears in the pull-request diff, and the
file's git history is the trend. The per-slice summary (each slice's version,
fidelity and event count) is informational: it is compared only when the corpus
digest changes, and `_doc` never is, so a hand edit there alone passes `--check`.

`--check` asks only whether the snapshot is current, so a pull request can make a
rule noisier and commit the new snapshot. On a pull request, `sufficiency-ratchet`
therefore also runs the head's `score_benign.py --baseline-scores` against the base
branch's committed `scores.json`. It scores the head's rules on the head's corpus
and compares each rule scored in both with the base snapshot:

- more hits fails, with `RISE <rule>: hits B -> H (budget M)` and the new or grown
  actors, so that a human decides (the failure stops `automerge` only if it has
  failed before the required checks finish; see
  [Branch protection](#branch-protection-what-binds-a-manual-merge));
- fewer or equal hits pass;
- a rule absent from the base snapshot is new, and its budget alone governs it;
- a rule in the base snapshot that is no longer scored is not compared.

When the corpus digest differs from the base's, it prints a note, and a rise that a
corpus or slice change causes fails too. This step reads the base snapshot as data
and runs no code from the base. It is skipped, with a notice, when the base has no
`scores.json`, and it fails on one it cannot read or that is not a scores snapshot.

```bash
python3 detections/score_benign.py              # report (with an explained example hit per rule)
python3 detections/score_benign.py --check      # is scores.json current?
python3 detections/score_benign.py --update     # rewrite scores.json after an intended change
python3 detections/score_benign.py --check --enforce   # what CI runs
python3 detections/score_benign.py --reseeds 10 # most hits over 10 reseeds: the basis for max_hits
python3 detections/score_benign.py --baseline-scores base-scores.json  # fail on any rule noisier than that snapshot
python3 detections/score_benign.py --extra-slice capture.jsonl \
    --extra-logsource linux/auditd --extra-label my-host   # score a live capture (shadow)
python3 detections/score_benign.py --extra-slice node-file-events.jsonl \
    --extra-logsource linux/file_event --extra-label my-node  # node file events, read by category
python3 detections/score_benign.py --extra-slice audit.log --extra-label kind-live \
    --extra-split-at 2026-10-20T18:01:25.454000Z  # Kubernetes audit: bootstrap and workload apart
```

Write `--extra-logsource` as the slice listing prints a slice: `product/service`, or
`product/category` for a logsource with no service. The scorer reads the second part
as a service, unless no rule reads it as a service and some rule reads it as a
category (`linux/file_event`). `product/category=NAME` is always a category. When no
scored rule reads the logsource, the capture scores nothing, so the scorer prints a
`WARNING`, annotates it as a warning and writes it to the markdown report. A wrong
logsource cannot quietly score nothing.

## Maintaining the corpus

Treat the corpus like test data:

- **Version it.** Bump a slice's `version` when you change it, and say in the pull
  request what activity it now represents.
- **Document it.** `represents`, `provenance` and `adjacent_to` must stay true.
  A synthetic slice states what its shapes are based on.
- **Grow it from reality.** When a rule false-positives in staging or production,
  add a sanitized slice (or templates) for that activity, so the regression stays
  fixed.
- **Keep it benign.** A slice holds only activity that is genuinely benign. If an
  event's benignity is in doubt, leave it out.
- **Never tune the corpus to silence a rule.** If a rule fires on realistic benign
  activity, fix the rule (record the defect in
  [`../RULE_DEFECTS.md`](../RULE_DEFECTS.md) until the fix lands), document the
  noise, or set a budget. Do not edit the corpus to hide the hit.

**A human signs off on what counts as benign enough, and on everything the gates
run.** An agent may propose new slices, templates and budget changes. The
`automerge` workflow, though, turns on GitHub's native auto-merge for a pull request
without a human only when *every* changed path is content:

- rules and their `.cases.jsonl` under `detections/sigma/T<id>/`;
- cloud fixtures;
- this directory's `scores.json` (derived: the benign-corpus check proves every
  rule's score and the corpus digest current, and `sufficiency-ratchet` fails a
  rule with more hits than on the base branch);
- `research/` (no `*.py`, nothing under `research/tools/`), `docs/` (except
  `docs/CODEOWNERS`), `upstream/`;
- Markdown outside `.github/`, any `.claude` entry (at the root or nested, such as
  `research/<trr>/.claude/skills/`) and `research/tools/`, except agent instruction
  files: `CLAUDE.md`, `CLAUDE.local.md` and `AGENTS.md` in any directory, matched in
  any letter case (as are `.github/`, `.claude` and `docs/CODEOWNERS`).

Anything else needs an approving review on the exact head commit. That includes
the proof sidecars (`detections/proof/`, which hold the budgets), `slices/`, the live workloads, every `*.py` (the gate scripts,
`sigma_eval.py`, the validators), the workflows, `atomics/` other than Markdown
(the validator jobs compile, run or `kubectl apply` the atomics in the same job and
workspace as the validator, the Linux one as root, so an atomic could rewrite its
own gate), `docs/CODEOWNERS` (GitHub reads it when neither `.github/` nor the root
has one), a `.claude` entry at any depth, whether a directory or a symlink (an agent
loads a nested `.claude/skills/` for work under that directory), and every
new-technique pull request (it edits a validator `MANIFEST`, the workflow path
filters and its atomics). The approver must be a human (not a bot) with write,
maintain or admin permission who is neither the pull request's author nor an author
or committer of any of its commits, and the approval must be that reviewer's latest
decision and must have been submitted after the pull request's last base change: a
review records the head commit but not the base, so an approval given while the
pull request targeted another branch does not survive a retarget to `main`. A push
after the approval moves the head, so `automerge` disables the auto-merge it
enabled until a human approves the new head.

A commit's author and committer are e-mail addresses written by whoever made it, and
GitHub links them to an account without checking unless the commit carries a
verified signature. So a commit without a verified signature, or whose author or
committer is linked to no GitHub account, is unattributed. A pull request that needs
an approval and contains one is held for a human to merge by hand: no approval can be
shown to be independent of that commit.

Sidecar cases are content, so deleting or editing one does not need an approval by
path. The `sufficiency-ratchet` check catches it instead. The base branch's report
holds a digest of every sidecar case (its kind, `breaks` and events) and of every
verified negative, so the check fails when a case of any kind (positive, near-miss,
filtered, confounder or benign) is gone or changed, when a verified negative's cloud
fixture record is gone or changed, when a rule of the base is deleted or renamed,
and when a rule has fewer verified negatives, exercised items or passing positives
than on the base branch. Adding a case, or rewording a case's `why`, passes. The
check does not compare the rule's own detection: a broadened rule that keeps every
case passes it, and is left to its near-miss cases and the benign-hits comparison
above. `automerge` disables auto-merge on a pull request with a failed check on its
head commit, but `sufficiency-ratchet` is not a required check, so its failure stops
the bot's merge only if it has failed when an evaluation runs, before the required
checks finish. If the required checks finish first, GitHub merges (see
[Branch protection](#branch-protection-what-binds-a-manual-merge)).

An approval re-runs `automerge`: every review submitted, dismissed or edited starts
[`automerge-review-relay`](../../.github/workflows/automerge-review-relay.yml), and
its completion re-runs `automerge` from `main`'s copy. If the required checks have
already passed by then, GitHub will not enable auto-merge (there is nothing left to
wait for), the run logs a warning, and a human merges the pull request; the bot
never merges directly. Approvals usually come after the checks are green, so expect
to merge an approved pull request by hand. GitHub may also refuse to merge a pull
request that changes `.github/workflows/` under the bot's token, which has no
`workflows` permission; a human merges that one.

### Branch protection: what binds a manual merge

This rail binds only the `automerge` bot. A human with write access can still merge
a pull request by hand, or enable auto-merge on it themselves (`automerge` disables
only an auto-merge that it enabled), and only the repository's branch rules bind
that merge. The same rules decide what holds the bot's own merge: `automerge` only
turns GitHub's native auto-merge on and off, and GitHub merges as soon as the
required checks pass. `automerge` disables auto-merge when it sees a failed check
on the head commit, but it looks only when an evaluation runs (a label change, a
push, a review, or the completion of a CI workflow; a failed `detection-quality` job
is seen once that whole workflow, or another CI workflow, completes). So a check
that is not required holds the merge only if it has failed when an evaluation runs,
before the required checks finish. If the required checks finish first, GitHub
merges, and the failure comes too late.

#### With a single maintainer

This repository has one maintainer, and the agent opens its pull requests under that
maintainer's account. GitHub does not let anyone approve their own pull request, so
the bot's approval rail can never be met on these pull requests. That is the intended
outcome:

- A content-only pull request (rules, cases, fixtures, docs) auto-merges once its
  required checks pass, if it carries the `automerge` label.
- Any other pull request (Python, workflows, budgets, waivers, the corpus, atomics)
  never auto-merges. It waits for the maintainer to merge it by hand, and that merge
  is the sign-off.

Configure the `Main` ruleset for this:

1. **Require no approving review**, and no Code Owner review or most-recent-push
   approval. A maintainer cannot approve their own pull request, so a required
   approval would block every pull request. A `CODEOWNERS` file adds nothing with one
   owner.
2. **Require `rule-cases`, `check-sufficiency` and `benign-corpus`** as status checks,
   with the validator checks already required. GitHub's native auto-merge waits only
   for required checks, so without these a content-only pull request could auto-merge
   before a failing case, gate or budget check finished. `null-safety` (the
   three-valued logic gate) is a candidate for this list, and the maintainer decides:
   until it is required, such a pull request can auto-merge with it red.
   `representation-variants` (the representation gate, `check_variants.py`) is a
   candidate in the same way.
3. **Leave `sufficiency-ratchet` not required.** It fails by design on a change the
   maintainer may accept (an edited or relabelled case, a deliberate rise in benign
   hits with a raised budget). Made required, with no bypass actors, it would block
   such a pull request for everyone. Left out, it still holds the bot's merge when it
   fails before the required checks finish, and a maintainer merging by hand sees it
   red and decides.
4. Keep the ruleset free of bypass actors.

#### With a second approver

To put a second signature on record, open the agent's pull requests from a separate
account (a GitHub App or a machine user) so that the maintainer can approve them.
Then the bot's rail applies as written above: a non-content pull request auto-merges
only after the maintainer approves its head commit. To make the same rule bind a
manual merge, add `.github/CODEOWNERS` naming the approvers for every non-content
path, and turn on "Require review from Code Owners" and "Require approval of the most
recent reviewable push" in the ruleset. Keep the approval count at 0: 1 or more makes
every pull request wait for a human, content included, which ends content-only
auto-merge.
